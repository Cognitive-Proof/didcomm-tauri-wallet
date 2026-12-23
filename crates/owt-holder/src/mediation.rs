//! Using a mediator: Coordinate Mediation 2.0 (grant, keylist) and Message Pickup 4.0 (pickup, live delivery).
//!
//! With a mediator, each new DID of ours names the mediator's routing DID as its service endpoint. Senders wrap
//! their messages in forwards to the mediator, which queues them until we pick them up, or pushes them over our
//! WebSocket at once in live delivery mode.

use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use owt_didcomm::did::same_did;
use owt_didcomm::message::now_seconds;
use owt_didcomm::Message;
use serde_json::Value;

use crate::agent::{Agent, AgentEvent, OutOfBandInvitation};
use crate::error::{AgentError, Result};
use crate::protocols::{self, *};
use crate::store::Mediation;

/// How many messages to ask for in one delivery.
const PICKUP_BATCH: u64 = 20;

fn reply_error(context: &str, reply: &Message) -> AgentError {
    if reply.type_ == MEDIATE_DENY {
        return AgentError::Send(format!("{context}: the mediator denied mediation"));
    }
    AgentError::Send(format!("{context}: the mediator answered {} {}", reply.type_, reply.body))
}

/// What happened to each connection when we moved them to a mediator.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Migration {
    pub moved: Vec<String>,
    /// Connections that could not move (the peer did not answer, say), with why. They keep their DID.
    pub failed: Vec<(String, String)>,
}

impl Agent {
    pub fn mediation(&self) -> Option<Mediation> {
        self.store().data.mediation.clone()
    }

    pub(crate) fn is_any_mediator_connection(&self, connection_id: &str) -> bool {
        self.store().mediation_mut(connection_id).is_some()
    }

    fn mediator_connection_id(&self) -> Result<String> {
        self.store()
            .data
            .mediation
            .as_ref()
            .map(|m| m.connection_id.clone())
            .ok_or_else(|| AgentError::NotFound("mediation: no mediator is set up".into()))
    }

    /// Connect to a mediator from its out-of-band 2.0 invitation and ask it to mediate (Coordinate Mediation 2.0).
    /// From then on our new DIDs are reachable through it, and our existing connections move to DIDs that are:
    /// connections from before we had a mediator, or on the mediator this one replaces. The replaced mediator is
    /// kept, retired, while it still holds DIDs of ours that something uses.
    pub async fn connect_mediator(&self, invitation: &str) -> Result<(Mediation, Migration)> {
        let invitation = OutOfBandInvitation::parse(invitation)?;
        // Our DID for the mediator has no endpoint: the mediator answers on the same exchange (return routing)
        let own = self.create_did_with_service(None).await?;
        let connection = self.connect_and_wait(&invitation, own).await?;

        let grant = self.send_and_wait(&connection.id, protocols::mediate_request()).await?;
        if grant.type_ != MEDIATE_GRANT {
            return Err(reply_error("mediate-request", &grant));
        }
        let routing_did = grant
            .body_str("routing_did")
            .ok_or_else(|| AgentError::Send("mediate-grant without routing_did".into()))?
            .to_string();
        // The routing DID becomes our endpoint: it must resolve to an endpoint and a key agreement key
        let routing_doc = owt_didcomm::did::resolve_local(&routing_did)?;
        if routing_doc.x25519_key_agreements().is_empty() || routing_doc.didcomm_v2_services().is_empty() {
            return Err(AgentError::Send(format!("the routing DID {routing_did} has no key agreement key or endpoint")));
        }

        // The mediator this one replaces stops pushing to us; we pick up from it until we leave it
        if self.mediation().is_some_and(|m| m.live_delivery) {
            if let Err(error) = self.stop_live_delivery().await {
                tracing::warn!(%error, "could not stop live delivery at the replaced mediator");
            }
        }
        let mediation = Mediation {
            connection_id: connection.id,
            routing_did: routing_did.clone(),
            recipient_dids: vec![],
            live_delivery: false,
            granted_at: now_seconds(),
        };
        {
            let mut store = self.store();
            if let Some(old) = store.data.mediation.replace(mediation.clone()) {
                store.data.retired_mediations.push(old);
            }
            store.save()?;
        }
        self.emit(AgentEvent::MediationGranted { routing_did });
        let migration = self.move_connections_to_mediator().await?;
        Ok((self.mediation().unwrap_or(mediation), migration))
    }

    /// Rotate each connection whose DID of ours does not route through the current mediator onto one that does,
    /// then let go of the DIDs that left behind.
    pub async fn move_connections_to_mediator(&self) -> Result<Migration> {
        let to_move: Vec<String> = {
            let store = self.store();
            let routing_did = store
                .data
                .mediation
                .as_ref()
                .map(|m| m.routing_did.clone())
                .ok_or_else(|| AgentError::NotFound("mediation: no mediator is set up".into()))?;
            let data = &store.data;
            let mediator_connections: Vec<&str> =
                data.mediation.iter().chain(data.retired_mediations.iter()).map(|m| m.connection_id.as_str()).collect();
            data.connections
                .iter()
                .filter(|c| !mediator_connections.contains(&c.id.as_str()))
                .filter(|c| store.own_did(&c.our_did).is_some_and(|d| d.service.as_deref() != Some(routing_did.as_str())))
                .map(|c| c.id.clone())
                .collect()
        };
        let mut migration = Migration::default();
        for connection_id in to_move {
            let old_did = self.connection(&connection_id)?.our_did;
            match self.rotate_did(&connection_id).await {
                Ok(_) => {
                    migration.moved.push(connection_id);
                    if let Err(error) = self.release_did(&old_did).await {
                        tracing::warn!(%error, did = %old_did, "could not take a DID off the old mediator's keylist");
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, %connection_id, "could not move a connection to the mediator");
                    migration.failed.push((connection_id, error.to_string()));
                }
            }
        }
        Ok(migration)
    }

    /// Take our DID `did` off the keylists of the mediators that hold it, when nothing uses it any more, after
    /// picking up what waits there. A retired mediator left with no DIDs of ours is forgotten.
    pub(crate) async fn release_did(&self, did: &str) -> Result<()> {
        let holders: Vec<String> = {
            let store = self.store();
            if store.did_in_use(did) {
                return Ok(());
            }
            let data = &store.data;
            data.mediation
                .iter()
                .chain(data.retired_mediations.iter())
                .filter(|m| m.recipient_dids.iter().any(|d| same_did(d, did)))
                .map(|m| m.connection_id.clone())
                .collect()
        };
        for mediator in holders {
            self.pickup_from(&mediator).await?;
            self.keylist_update(&mediator, did, "remove").await?;
        }
        let mut store = self.store();
        store.data.retired_mediations.retain(|m| !m.recipient_dids.is_empty());
        store.save()?;
        Ok(())
    }

    /// Tell the mediator to take messages for one of our DIDs.
    pub(crate) async fn mediator_keylist_add(&self, did: &str) -> Result<()> {
        let connection_id = self.mediator_connection_id()?;
        self.keylist_update(&connection_id, did, "add").await
    }

    /// Add our DID to, or remove it from, the keylist of the mediator we reach over `connection_id`.
    async fn keylist_update(&self, connection_id: &str, did: &str, action: &str) -> Result<()> {
        let mut reply = self.send_and_wait(connection_id, protocols::keylist_update(&[(did, action)])).await?;
        // Private route-proof extension. Only answer for the locally requested DID and
        // the mediator connection we initiated this exchange with. Never sign supplied content.
        if action == "add" && reply.type_ == KEYLIST_UPDATE_RESPONSE {
            let update = &reply.body["updated"][0];
            if let Some(nonce) = update["challenge"].as_str() {
                if nonce.len() != 36 || update["recipient_did"] != did || update["action"] != "add" {
                    return Err(AgentError::Protocol("invalid route challenge".into()));
                }
                let proof = {
                    let store = self.store();
                    let connection = store.connection(connection_id)?;
                    let own = store.own_did(did).ok_or_else(|| AgentError::NotFound("local route".into()))?;
                    let mediator = &connection.their_did;
                    if own.did != did || own.service.as_ref() != Some(mediator) || reply.from.as_ref() != Some(mediator) {
                        return Err(AgentError::Protocol("route challenge for a different mediator".into()));
                    }
                    let mut proof = Message::new(
                        "https://cognitive-proof.org/route-proof/1.0/add",
                        serde_json::json!({"nonce": nonce, "controller": connection.our_did}),
                    );
                    proof.from = Some(did.to_owned());
                    proof.to = Some(vec![mediator.clone()]);
                    owt_didcomm::pack_authcrypt(
                        &proof, &own.key_agreement_kid(), &own.key_agreement,
                        &owt_didcomm::did::resolve_local(mediator)?,
                    )?
                };
                let mut retry = protocols::keylist_update(&[(did, action)]);
                retry.body["updates"][0]["proof"] = proof;
                reply = self.send_and_wait(connection_id, retry).await?;
            }
        }
        if reply.type_ != KEYLIST_UPDATE_RESPONSE {
            return Err(reply_error("keylist-update", &reply));
        }
        let ok = reply.body.get("updated").and_then(Value::as_array).is_some_and(|updated| {
            !updated.is_empty()
                && updated.iter().all(|u| matches!(u.get("result").and_then(Value::as_str), Some("success" | "no_change")))
        });
        if !ok {
            return Err(reply_error("keylist-update", &reply));
        }
        let mut store = self.store();
        if let Some(mediation) = store.mediation_mut(connection_id) {
            mediation.recipient_dids.retain(|d| !same_did(d, did));
            if action == "add" {
                mediation.recipient_dids.push(did.to_string());
            }
        }
        store.save()?;
        Ok(())
    }

    /// The DIDs the current mediator takes messages for, as it says (keylist-query).
    pub async fn mediator_keylist(&self) -> Result<Vec<String>> {
        let connection_id = self.mediator_connection_id()?;
        let mut dids = Vec::new();
        loop {
            let reply = self.send_and_wait(&connection_id, protocols::keylist_query(dids.len() as u64, 100)).await?;
            if reply.type_ != KEYLIST {
                return Err(reply_error("keylist-query", &reply));
            }
            let keys = reply.body.get("keys").and_then(Value::as_array).cloned().unwrap_or_default();
            dids.extend(keys.iter().filter_map(|k| k.get("recipient_did").and_then(Value::as_str)).map(str::to_string));
            let remaining = reply.body.pointer("/pagination/remaining").and_then(Value::as_u64).unwrap_or(0);
            if keys.is_empty() || remaining == 0 {
                return Ok(dids);
            }
        }
    }

    /// Fetch and process what our mediators queued for us (Message Pickup 4.0): the current one and any retired
    /// one. Returns how many messages came.
    pub async fn pickup(&self) -> Result<usize> {
        let mediators: Vec<String> = {
            let data = &self.store().data;
            data.mediation.iter().chain(data.retired_mediations.iter()).map(|m| m.connection_id.clone()).collect()
        };
        if mediators.is_empty() {
            return Err(AgentError::NotFound("mediation: no mediator is set up".into()));
        }
        let mut total = 0;
        for mediator in mediators {
            total += self.pickup_from(&mediator).await?;
        }
        Ok(total)
    }

    /// The mediator connection to poll for replies on `connection_id`: the one our DID of it routes through,
    /// unless that mediator pushes messages to us.
    pub(crate) fn polled_mediator_for(&self, connection_id: &str) -> Option<String> {
        let store = self.store();
        let connection = store.connection(connection_id).ok()?;
        let routing_did = store.own_did(&connection.our_did)?.service.clone()?;
        let data = &store.data;
        let mediation = data.mediation.iter().chain(data.retired_mediations.iter()).find(|m| m.routing_did == routing_did)?;
        let pushes = data.mediation.as_ref().is_some_and(|m| m.connection_id == mediation.connection_id && m.live_delivery);
        (!pushes).then(|| mediation.connection_id.clone())
    }

    /// Pick up from the mediator we reach over `connection_id`.
    pub(crate) async fn pickup_from(&self, connection_id: &str) -> Result<usize> {
        let connection_id = connection_id.to_string();
        let mut total = 0;
        let mut checked_routes = false;
        loop {
            let status = self.send_and_wait(&connection_id, protocols::pickup_status_request()).await?;
            if status.type_ != PICKUP_STATUS {
                return Err(reply_error("status-request", &status));
            }
            // The mediator may quarantine pre-upgrade routes. Only re-prove routes
            // already recorded for this connection. Bound work per poll.
            if !checked_routes {
                checked_routes = true;
                if let Some(routes) = status.body.get("reverify_routes").and_then(Value::as_array) {
                    let known = self.store().mediation_mut(&connection_id)
                        .map(|m| m.recipient_dids.clone()).unwrap_or_default();
                    let mut updated = false;
                    for did in routes.iter().take(4).filter_map(Value::as_str) {
                        if known.iter().any(|d| d == did) {
                            self.keylist_update(&connection_id, did, "add").await?;
                            updated = true;
                        }
                    }
                    if updated {
                        continue;
                    }
                }
            }
            let count = status.body.get("message_count").and_then(Value::as_u64).unwrap_or(0);
            if count == 0 {
                break;
            }
            let delivery =
                self.send_and_wait(&connection_id, protocols::pickup_delivery_request(count.min(PICKUP_BATCH))).await?;
            if delivery.type_ != PICKUP_DELIVERY {
                return Err(reply_error("delivery-request", &delivery));
            }
            let delivered = self.process_delivery(&connection_id, &delivery).await?;
            total += delivered;
            if delivered == 0 {
                break;
            }
        }
        Ok(total)
    }

    /// Process the messages of a delivery, in order, then tell the mediator it can drop them.
    pub(crate) async fn process_delivery(&self, connection_id: &str, delivery: &Message) -> Result<usize> {
        let mut ids = Vec::new();
        let mut messages = Vec::new();
        for attachment in delivery.attachments.iter().flatten() {
            let bytes = if let Some(json) = attachment.data.get("json") {
                serde_json::to_vec(json).unwrap()
            } else if let Some(b64) = attachment.data.get("base64").and_then(Value::as_str) {
                STANDARD
                    .decode(b64)
                    .or_else(|_| URL_SAFE.decode(b64))
                    .or_else(|_| URL_SAFE_NO_PAD.decode(b64))
                    .map_err(|e| AgentError::Send(format!("delivery attachment: {e}")))?
            } else {
                continue;
            };
            if let Some(id) = &attachment.id {
                ids.push(id.clone());
            }
            messages.push(bytes);
        }
        let count = messages.len();
        for message in messages {
            self.inner.base.clone().receive_owned(message).await;
        }
        if !ids.is_empty() {
            self.send(connection_id, protocols::pickup_messages_received(&ids).thid(delivery.thread_id())).await?;
        }
        if count > 0 {
            self.emit(AgentEvent::MessagesDelivered { count });
        }
        Ok(count)
    }

    /// A saved live preference alone does not mean the connection is usable.
    pub fn live_delivery_connected(&self) -> bool {
        let Some(m) = self.mediation().filter(|m| m.live_delivery) else { return false };
        if self.has_connection_socket(&m.connection_id) {
            return true;
        }
        owt_didcomm::did::resolve_local(&m.routing_did).is_ok_and(|doc| {
            doc.didcomm_v2_services().iter().any(|s| self.has_socket(&s.uri))
        })
    }

    /// Restore a persisted live session after opening the wallet. Poll over HTTPS
    /// while waiting for a fresh authenticated socket.
    pub async fn resume_live_delivery(&self) {
        if self.mediation().is_some_and(|m| m.live_delivery) && self.start_live_delivery().await.is_err() {
            self.restart_live_delivery();
        }
    }

    /// Ask the mediator to push messages over our WebSocket as they arrive (Message Pickup 4.0 live delivery).
    /// An HTTPS mediator can provide an encrypted ticket for a same-endpoint WSS upgrade.
    pub async fn start_live_delivery(&self) -> Result<()> {
        let connection_id = self.mediator_connection_id()?;
        let mut request = protocols::pickup_live_delivery_change(true);
        let connection = self.connection(&connection_id)?;
        let doc = owt_didcomm::did::resolve_local(&connection.their_did)?;
        let endpoint = doc.didcomm_v2_services().first().map(|s| s.uri.clone()).unwrap_or_default();
        let ticketed = crate::transport::is_http(&endpoint);
        if ticketed && !self.has_connection_socket(&connection_id) {
            request.body["request_socket"] = Value::Bool(true);
            let offer = self.send_and_wait(&connection_id, request).await?;
            let invalid = || AgentError::Send("mediator does not offer ticketed live delivery".into());
            if offer.type_ != PICKUP_STATUS || offer.from.as_ref() != Some(&connection.their_did) {
                return Err(invalid());
            }
            let ticket = offer.body_str("socket_ticket").filter(|v| v.len() == 43).ok_or_else(invalid)?;
            let nonce = offer.body_str("socket_nonce").filter(|v| v.len() == 36).ok_or_else(invalid)?;
            self.open_connection_socket(&connection_id, &endpoint, ticket).await?;
            request = protocols::pickup_live_delivery_change(true);
            request.body["socket_nonce"] = Value::String(nonce.to_owned());
        }
        let status = match self.send_and_wait(&connection_id, request).await {
            Ok(status) => status,
            Err(e) => {
                self.close_connection_socket(&connection_id);
                return Err(e);
            }
        };
        if status.type_ != PICKUP_STATUS || status.body.get("live_delivery").and_then(Value::as_bool) != Some(true) {
            self.close_connection_socket(&connection_id);
            return Err(reply_error("live-delivery-change", &status));
        }
        {
            let mut store = self.store();
            if let Some(mediation) = store.data.mediation.as_mut() {
                mediation.live_delivery = true;
            }
            store.save()?;
        }
        // Whatever queued up before live delivery started
        self.pickup_from(&connection_id).await?;
        Ok(())
    }

    pub async fn stop_live_delivery(&self) -> Result<()> {
        let connection_id = self.mediator_connection_id()?;
        {
            let mut store = self.store();
            if let Some(mediation) = store.data.mediation.as_mut() {
                mediation.live_delivery = false;
            }
            store.save()?;
        }
        let result = self.send_and_wait(&connection_id, protocols::pickup_live_delivery_change(false)).await;
        self.close_connection_socket(&connection_id);
        result?;
        Ok(())
    }

    /// When live delivery is on, reopen its WebSocket and ask again, with backoff.
    pub(crate) fn restart_live_delivery(&self) {
        let live = self.store().data.mediation.as_ref().is_some_and(|m| m.live_delivery);
        if !live || self.inner.reconnecting.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = std::sync::Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let mut delay = Duration::from_secs(1);
            loop {
                tokio::time::sleep(delay).await;
                let Some(inner) = weak.upgrade() else { return };
                let agent = Agent { inner };
                let still_live = agent.store().data.mediation.as_ref().is_some_and(|m| m.live_delivery);
                if !still_live {
                    break;
                }
                match agent.start_live_delivery().await {
                    Ok(()) => break,
                    Err(error) => {
                        tracing::warn!(%error, "could not restart live delivery");
                        delay = (delay * 2).min(Duration::from_secs(60));
                    }
                }
            }
            if let Some(inner) = weak.upgrade() {
                inner.reconnecting.store(false, Ordering::SeqCst);
            }
        });
    }
}
