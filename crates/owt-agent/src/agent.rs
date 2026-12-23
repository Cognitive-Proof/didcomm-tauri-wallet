//! The wallet agent: DIDs, connections over out-of-band 2.0, and message handling.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use owt_didcomm::did::peer::{create_peer4, peer4_input_doc, peer4_short_form};
use owt_didcomm::did::{did_of, same_did, DidDoc, DidResolver};
use owt_didcomm::encoding::{b64url_decode, b64url_encode};
use owt_didcomm::envelope::{pack_authcrypt, unpack, wrap_in_forwards};
use owt_didcomm::message::{now_seconds, PLAINTEXT_MEDIA_TYPE};
use owt_didcomm::{Ed25519KeyPair, Message, X25519KeyPair, DIDCOMM_ENCRYPTED_MEDIA_TYPE};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, oneshot};

use crate::error::{AgentError, Result};
use crate::protocols::{self, *};
use crate::store::{BasicMessageRecord, Connection, ConnectionRole, ConnectionState, Invitation, OwnDid, Store};
use crate::transport::{is_http, is_websocket, WsPool};
use crate::vault::{SlotKind, Unlock};

/// How long to wait for the reply to a request (mediation, pickup).
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Where to keep the wallet, encrypted. None keeps it in memory.
    pub data_file: Option<PathBuf>,
    /// How to open (or create) the wallet file. None: the OS keychain.
    pub unlock: Option<Unlock>,
    /// The URL peers send messages to. None: set by `start_http_inbound`, or no endpoint (messages to us then
    /// need a mediator or return routing).
    pub endpoint: Option<String>,
    /// The base of invitation URLs we make (`<base>?_oob=…`).
    pub invitation_base_url: String,
    /// Published hosts served on this machine instead (local runs).
    pub hosts: crate::web::Hosts,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self { data_file: None, unlock: None, endpoint: None, invitation_base_url: "https://owt.invalid/".into(), hosts: Default::default() }
    }
}

/// What the agent tells the app.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AgentEvent {
    ConnectionCreated { connection: Connection },
    ConnectionUpdated { connection: Connection },
    BasicMessageReceived { message: BasicMessageRecord },
    TrustPingReceived { connection_id: String, id: String },
    TrustPingResponseReceived { connection_id: String, thid: String },
    FeaturesDisclosed { connection_id: String, disclosures: Value },
    ProblemReport { connection_id: Option<String>, body: Value },
    MediationGranted { routing_did: String },
    /// We moved a connection to a new DID of ours (`from_prior`).
    DidRotated { connection_id: String, from: String, to: String },
    ConnectionDeleted { connection_id: String },
    /// A credential offer waits for `accept_credential_offer` or `decline_credential_offer`.
    CredentialOffered { exchange: crate::store::CredentialExchange },
    CredentialExchangeUpdated { exchange: crate::store::CredentialExchange },
    CredentialReceived { credential: crate::credentials::CredentialSummary },
    /// A held credential's status changed (it was revoked, suspended, or valid again).
    CredentialStatusChanged { credential: crate::credentials::CredentialSummary },
    /// What trust registries say about a held credential's issuer changed (see [`crate::trqp`]).
    CredentialIssuerChecked { credential: crate::credentials::CredentialSummary },
    /// An OpenID4VCI offer came in or changed (as [`crate::oid4vci::OpenIdOffer::public`] shows it).
    OpenIdOfferUpdated { offer: Value },
    /// An OpenID4VP request came in or changed (as [`crate::oid4vp::OpenIdRequest::public`] shows it).
    OpenIdRequestUpdated { request: Value, can_answer: bool },
    /// A proof request waits for `accept_proof_request` or `decline_proof_request`; `can_answer` says whether the
    /// wallet holds what it asks for.
    ProofRequested { exchange: crate::store::ProofExchange, can_answer: bool },
    ProofExchangeUpdated { exchange: crate::store::ProofExchange },
    /// A CAWG certificate enrollment changed (as [`crate::cawg::Enrollment::public`] shows it).
    EnrollmentUpdated { enrollment: Value },
    /// A CAWG sign-off changed (as [`crate::signoff::Signoff::public`] shows it): a request to approve, or progress.
    SignoffUpdated { signoff: Value },
    /// A delegation we granted changed: a notice of an asset signed under it, or a revocation.
    GrantUpdated { grant: Value },
    /// Messages a mediator delivered (picked up or live).
    MessagesDelivered { count: usize },
    TransportClosed { uri: String },
    Unhandled { connection_id: Option<String>, message: Value },
    Error { error: String },
}

pub(crate) struct Inner {
    store: Mutex<Store>,
    endpoint: RwLock<Option<String>>,
    invitation_base_url: String,
    pub(crate) http: reqwest::Client,
    /// For what an issuer publishes on its own host.
    pub(crate) web: crate::web::Web,
    pub(crate) ws: WsPool,
    events: broadcast::Sender<AgentEvent>,
    /// Requests waiting for their reply, by thread id.
    pending: Mutex<HashMap<String, oneshot::Sender<Message>>>,
    /// Whether a task is reopening live delivery.
    pub(crate) reconnecting: std::sync::atomic::AtomicBool,
    /// Credential status lists fetched lately.
    pub(crate) status_lists: crate::status::StatusListCache,
    /// Connections whose messages go only over the peer's WebSocket, which must stay open (CAWG enrollments).
    pub(crate) websocket_only: Mutex<std::collections::HashSet<String>>,
}

#[derive(Clone)]
pub struct Agent {
    pub(crate) inner: Arc<Inner>,
}

/// A parsed out-of-band 2.0 invitation.
#[derive(Clone, Debug)]
pub struct OutOfBandInvitation {
    pub id: String,
    pub from: String,
    pub goal: Option<String>,
    pub goal_code: Option<String>,
    pub accept: Vec<String>,
    pub raw: Value,
}

impl OutOfBandInvitation {
    /// Parse an invitation URL (`?_oob=` or `?oob=`) or invitation JSON.
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        let raw: Value = if input.starts_with('{') {
            serde_json::from_str(input).map_err(|e| AgentError::Invitation(e.to_string()))?
        } else {
            let url = url::Url::parse(input).map_err(|e| AgentError::Invitation(e.to_string()))?;
            let encoded = url
                .query_pairs()
                .find(|(k, _)| k == "_oob" || k == "oob")
                .map(|(_, v)| v.into_owned())
                .ok_or_else(|| AgentError::Invitation("the URL has no _oob parameter".into()))?;
            serde_json::from_slice(&b64url_decode(&encoded)?).map_err(|e| AgentError::Invitation(e.to_string()))?
        };
        let s = |k: &str| raw.get(k).and_then(Value::as_str).map(str::to_string);
        if s("type").as_deref() != Some(OOB_INVITATION) {
            return Err(AgentError::Invitation(format!("not an out-of-band 2.0 invitation: type {:?}", s("type"))));
        }
        let body = raw.get("body").cloned().unwrap_or(json!({}));
        let accept: Vec<String> = body
            .get("accept")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        Ok(Self {
            id: s("id").ok_or_else(|| AgentError::Invitation("no id".into()))?,
            from: s("from").ok_or_else(|| AgentError::Invitation("no from".into()))?,
            goal: body.get("goal").and_then(Value::as_str).map(str::to_string),
            goal_code: body.get("goal_code").and_then(Value::as_str).map(str::to_string),
            accept,
            raw,
        })
    }
}

/// Where a message to a peer goes.
struct Route {
    /// The transport URI (http, https, ws, wss).
    uri: String,
    /// Mediators' keys, first hop first.
    routing_keys: Vec<String>,
}

/// Find the transport endpoint and routing keys of a DID document's DIDComm v2 services. A service whose URI is
/// a DID (a mediator's routing DID) routes through that DID: its endpoint, with its key agreement key as the
/// first routing key.
fn route_to(doc: &DidDoc, resolver: &dyn DidResolver, websocket_only: bool) -> Result<Route> {
    let transport = |uri: &str| is_websocket(uri) || (!websocket_only && is_http(uri));
    for service in doc.didcomm_v2_services() {
        if service.uri.starts_with("did:") {
            let Ok(mediator) = resolver.resolve(&service.uri) else { continue };
            let Some(key) = mediator.x25519_key_agreements().first().map(|vm| vm.id.clone()) else { continue };
            if let Some(mediator_service) = mediator.didcomm_v2_services().into_iter().find(|s| transport(&s.uri)) {
                let mut routing_keys = vec![key];
                routing_keys.extend(mediator_service.routing_keys.iter().cloned());
                routing_keys.extend(service.routing_keys.iter().cloned());
                return Ok(Route { uri: mediator_service.uri.clone(), routing_keys });
            }
        } else if transport(&service.uri) {
            return Ok(Route { uri: service.uri.clone(), routing_keys: service.routing_keys.clone() });
        }
    }
    Err(AgentError::Send(format!("{} has no reachable DIDComm v2 endpoint", doc.id)))
}

impl Agent {
    pub fn open(config: AgentConfig) -> Result<Self> {
        let store = match &config.data_file {
            Some(path) => Store::open(path, &config.unlock.clone().unwrap_or_else(Unlock::os_keychain))?,
            None => Store::in_memory(),
        };
        let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?;
        let (events, _) = broadcast::channel(256);
        Ok(Self {
            inner: Arc::new(Inner {
                store: Mutex::new(store),
                endpoint: RwLock::new(config.endpoint),
                invitation_base_url: config.invitation_base_url,
                http,
                web: crate::web::Web::new(config.hosts)?,
                ws: WsPool::default(),
                events,
                pending: Mutex::new(HashMap::new()),
                reconnecting: Default::default(),
                status_lists: Default::default(),
                websocket_only: Default::default(),
            }),
        })
    }

    /// The ways the wallet file opens: the keychain, a passphrase, or both (none for a wallet in memory).
    pub fn unlock_methods(&self) -> Vec<SlotKind> {
        self.inner.store.lock().unwrap().unlock_methods()
    }

    /// Lets `unlock` open the wallet too. With a passphrase this sets or changes it; with a key store (the OS
    /// keychain) it puts the wallet key there.
    pub fn add_unlock(&self, unlock: &Unlock) -> Result<()> {
        self.inner.store.lock().unwrap().add_unlock(unlock)
    }

    /// Stops `kind` from opening the wallet: the other way must remain.
    pub fn remove_unlock(&self, kind: SlotKind) -> Result<()> {
        self.inner.store.lock().unwrap().remove_unlock(kind)
    }

    /// Whether opening found a plaintext wallet from an earlier version and encrypted it.
    pub fn migrated_from_plaintext(&self) -> bool {
        self.inner.store.lock().unwrap().migrated_from_plaintext()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AgentEvent> {
        self.inner.events.subscribe()
    }

    pub fn endpoint(&self) -> Option<String> {
        self.inner.endpoint.read().unwrap().clone()
    }

    pub(crate) fn emit(&self, event: AgentEvent) {
        tracing::debug!(?event, "agent event");
        let _ = self.inner.events.send(event);
    }

    pub(crate) fn store(&self) -> MutexGuard<'_, Store> {
        self.inner.store.lock().expect("store lock poisoned")
    }

    /// Listen for DIDComm messages over HTTP on `bind`. Sets our endpoint to it when none was configured.
    pub async fn start_http_inbound(&self, bind: SocketAddr) -> Result<SocketAddr> {
        let (addr, _task) = crate::transport::serve_http(self.clone(), bind).await?;
        let mut endpoint = self.inner.endpoint.write().unwrap();
        if endpoint.is_none() {
            // An unspecified bind address (0.0.0.0) is no address a peer can use: advertise loopback, and leave
            // anything else to an explicit endpoint
            let host = if addr.ip().is_unspecified() { std::net::Ipv4Addr::LOCALHOST.into() } else { addr.ip() };
            *endpoint = Some(format!("http://{}", SocketAddr::new(host, addr.port())));
        }
        Ok(addr)
    }

    pub fn connections(&self) -> Vec<Connection> {
        self.store().data.connections.clone()
    }

    pub fn connection(&self, id: &str) -> Result<Connection> {
        self.store().connection(id).cloned()
    }

    pub fn basic_messages(&self, connection_id: Option<&str>) -> Vec<BasicMessageRecord> {
        self.store()
            .data
            .basic_messages
            .iter()
            .filter(|m| connection_id.is_none_or(|id| m.connection_id == id))
            .cloned()
            .collect()
    }

    pub fn invitations(&self) -> Vec<Invitation> {
        self.store().data.invitations.clone()
    }

    /// A new did:peer:4 of ours with `service` (a URL, or a mediator's routing DID) as its DIDComm v2 endpoint.
    pub(crate) fn create_did_with_service(&self, store: &mut Store, service: Option<&str>) -> Result<OwnDid> {
        let authentication = Ed25519KeyPair::generate();
        let key_agreement = X25519KeyPair::generate();
        let doc = peer4_input_doc(&authentication.public(), &key_agreement.public(), service, &[]);
        let (did, short_did) = create_peer4(&doc)?;
        let own = OwnDid {
            did,
            short_did,
            authentication,
            key_agreement,
            service: service.map(str::to_string),
            created_at: now_seconds(),
        };
        store.data.dids.push(own.clone());
        Ok(own)
    }

    /// A new DID for a connection: reachable through our mediator when we have one (which is then told about it),
    /// else at our endpoint.
    async fn create_did(&self) -> Result<OwnDid> {
        let (own, mediated) = {
            let mut store = self.store();
            let routing_did = store.data.mediation.as_ref().map(|m| m.routing_did.clone());
            let service = routing_did.clone().or_else(|| self.endpoint());
            let own = self.create_did_with_service(&mut store, service.as_deref())?;
            store.save()?;
            (own, routing_did.is_some())
        };
        if mediated {
            self.mediator_keylist_add(&own.did).await?;
        }
        Ok(own)
    }

    /// Make an out-of-band 2.0 invitation. Whoever accepts it connects with its first message.
    pub async fn create_invitation(&self, goal: Option<&str>, goal_code: Option<&str>, reusable: bool) -> Result<Invitation> {
        let own = self.create_did().await?;
        let id = uuid::Uuid::new_v4().to_string();
        let mut body = json!({ "accept": ["didcomm/v2"] });
        if let Some(goal) = goal {
            body["goal"] = json!(goal);
        }
        if let Some(goal_code) = goal_code {
            body["goal_code"] = json!(goal_code);
        }
        let invitation = json!({ "typ": PLAINTEXT_MEDIA_TYPE, "type": OOB_INVITATION, "id": id, "from": own.did, "body": body });
        let url = format!("{}?_oob={}", self.inner.invitation_base_url, b64url_encode(serde_json::to_vec(&invitation).unwrap()));
        let record =
            Invitation { id, did: own.did, reusable, used: false, goal: goal.map(str::to_string), url, created_at: now_seconds() };
        let mut store = self.store();
        store.data.invitations.push(record.clone());
        store.save()?;
        Ok(record)
    }

    /// Accept an out-of-band 2.0 invitation (URL or JSON): make a DID for the connection and send a trust ping,
    /// which makes the connection on the inviter's side.
    pub async fn accept_invitation(&self, invitation: &str) -> Result<Connection> {
        let invitation = OutOfBandInvitation::parse(invitation)?;
        // Connecting would use up the CA's single-use invitation
        if invitation.goal_code.as_deref() == Some(crate::cawg::GOAL_CODE) {
            return Err(AgentError::Invitation("this is a CA's certificate enrollment invitation: enroll with it (Certificates) instead".into()));
        }
        if matches!(invitation.goal_code.as_deref(), Some(crate::signoff::GOAL_SIGNOFF | crate::signoff::GOAL_DELEGATE)) {
            return Err(AgentError::Invitation("this is a CAWG sign-off invitation: open it as a sign-off request instead".into()));
        }
        let own = self.create_did().await?;
        self.connect(&invitation, own).await
    }

    /// Make the connection for an invitation, with our DID `own`, and send the first message.
    async fn connect(&self, invitation: &OutOfBandInvitation, own: OwnDid) -> Result<Connection> {
        let (connection, ping) = self.start_connection(invitation, own)?;
        self.send(&connection.id, ping).await?;
        Ok(connection)
    }

    /// `connect`, waiting for the answer to our first message.
    pub(crate) async fn connect_and_wait(&self, invitation: &OutOfBandInvitation, own: OwnDid) -> Result<Connection> {
        let (connection, ping) = self.start_connection(invitation, own)?;
        self.send_and_wait(&connection.id, ping).await?;
        self.connection(&connection.id)
    }

    /// Record the connection for an invitation and build the first message (a trust ping).
    fn start_connection(&self, invitation: &OutOfBandInvitation, own: OwnDid) -> Result<(Connection, Message)> {
        if !invitation.accept.is_empty() && !invitation.accept.iter().any(|a| a == "didcomm/v2") {
            return Err(AgentError::Invitation(format!("the inviter does not accept didcomm/v2: {:?}", invitation.accept)));
        }
        let connection = {
            let mut store = self.store();
            // The inviter's DID must resolve, and its long form is what later short forms refer to
            let doc = owt_didcomm::did::resolve_local(&invitation.from)?;
            route_to(&doc, &*store, false).map_err(|e| AgentError::Invitation(e.to_string()))?;
            store.remember_did(&invitation.from);
            let connection = Connection {
                id: uuid::Uuid::new_v4().to_string(),
                our_did: own.did,
                their_did: invitation.from.clone(),
                previous_their_dids: vec![],
                previous_our_dids: vec![],
                pending_from_prior: None,
                role: ConnectionRole::Invitee,
                state: ConnectionState::Requested,
                invitation_id: Some(invitation.id.clone()),
                label: invitation.goal.clone(),
                created_at: now_seconds(),
            };
            store.data.connections.push(connection.clone());
            store.save()?;
            connection
        };
        self.emit(AgentEvent::ConnectionCreated { connection: connection.clone() });
        // Out-of-band 2.0 has no handshake: our first message, which names the invitation as its parent thread,
        // makes the connection on the inviter's side
        let ping = protocols::trust_ping(true).pthid(invitation.id.clone());
        Ok((connection, ping))
    }

    pub async fn send_basic_message(&self, connection_id: &str, content: &str) -> Result<BasicMessageRecord> {
        let message = protocols::basic_message(content);
        let record = BasicMessageRecord {
            id: message.id.clone(),
            connection_id: connection_id.to_string(),
            sent: true,
            content: content.to_string(),
            created_time: message.created_time,
            thid: message.thid.clone(),
        };
        self.send(connection_id, message).await?;
        let mut store = self.store();
        store.data.basic_messages.push(record.clone());
        store.save()?;
        Ok(record)
    }

    /// Send a trust ping; returns its id, the thid of the response.
    pub async fn send_ping(&self, connection_id: &str) -> Result<String> {
        let ping = protocols::trust_ping(true);
        let id = ping.id.clone();
        self.send(connection_id, ping).await?;
        Ok(id)
    }

    /// Ask which protocols the peer supports (`*` matches any run of characters).
    pub async fn query_features(&self, connection_id: &str, pattern: &str) -> Result<String> {
        let query = protocols::features_query(pattern);
        let id = query.id.clone();
        self.send(connection_id, query).await?;
        Ok(id)
    }

    /// Send `message` and wait for the message that answers it (same thread). When the answer will wait at a
    /// mediator that does not push it to us, pick it up from there meanwhile.
    ///
    /// A boxed `Send` future: waiting can pick up, which waits for replies, and the explicit type breaks that cycle.
    pub fn send_and_wait<'a>(
        &'a self,
        connection_id: &'a str,
        message: Message,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Message>> + Send + 'a>> {
        Box::pin(self.send_and_wait_inner(connection_id, message))
    }

    async fn send_and_wait_inner(&self, connection_id: &str, message: Message) -> Result<Message> {
        let thid = message.thread_id().to_string();
        let (tx, mut rx) = oneshot::channel();
        self.inner.pending.lock().unwrap().insert(thid.clone(), tx);
        let result = async {
            self.send(connection_id, message).await?;
            let deadline = tokio::time::Instant::now() + REPLY_TIMEOUT;
            let poll_at = self.polled_mediator_for(connection_id);
            loop {
                let wait = if poll_at.is_some() { Duration::from_millis(300) } else { REPLY_TIMEOUT };
                match tokio::time::timeout_at(deadline.min(tokio::time::Instant::now() + wait), &mut rx).await {
                    Ok(Ok(reply)) => return Ok(reply),
                    Ok(Err(_)) => break,
                    Err(_) if tokio::time::Instant::now() >= deadline => break,
                    Err(_) => {
                        if let Some(mediator) = &poll_at {
                            if let Err(error) = self.pickup_from(mediator).await {
                                tracing::warn!(%error, "pickup while waiting for a reply failed");
                            }
                        }
                    }
                }
            }
            Err(AgentError::Send(format!("no reply to {thid} within {}s", REPLY_TIMEOUT.as_secs())))
        }
        .await;
        self.inner.pending.lock().unwrap().remove(&thid);
        result
    }

    /// The mediator connection to poll for replies on `connection_id`: the one our DID of it routes through,
    /// unless that mediator pushes messages to us.
    fn polled_mediator_for(&self, connection_id: &str) -> Option<String> {
        let store = self.store();
        let connection = store.connection(connection_id).ok()?;
        let routing_did = store.own_did(&connection.our_did)?.service.clone()?;
        let data = &store.data;
        let mediation = data.mediation.iter().chain(data.retired_mediations.iter()).find(|m| m.routing_did == routing_did)?;
        let pushes = data.mediation.as_ref().is_some_and(|m| m.connection_id == mediation.connection_id && m.live_delivery);
        (!pushes).then(|| mediation.connection_id.clone())
    }

    /// Move a connection to a new DID of ours, reachable as new DIDs are (through our current mediator, or at our
    /// endpoint). The peer learns it from the `from_prior` our messages carry until it writes to the new DID; a trust
    /// ping carries it now, and its answer confirms it.
    pub async fn rotate_did(&self, connection_id: &str) -> Result<Connection> {
        let new = self.create_did().await?;
        let (connection, old) = {
            let mut store = self.store();
            let old_did = store.connection(connection_id)?.our_did.clone();
            let old = store.own_did(&old_did).cloned().ok_or_else(|| AgentError::NotFound(format!("our DID {old_did}")))?;
            let from_prior = owt_didcomm::envelope::sign_from_prior(&old.authentication_kid(), &old.authentication, &new.did)?;
            let c = store.connection_mut(connection_id)?;
            c.previous_our_dids.push(std::mem::replace(&mut c.our_did, new.did.clone()));
            c.pending_from_prior = Some(from_prior);
            let connection = c.clone();
            store.save()?;
            (connection, old)
        };
        self.emit(AgentEvent::DidRotated { connection_id: connection.id.clone(), from: old.did.clone(), to: new.did.clone() });
        self.send_and_wait(connection_id, protocols::trust_ping(true)).await?;
        let connection = self.connection(connection_id)?;
        if connection.pending_from_prior.is_some() {
            return Err(AgentError::Send(format!("the peer of {connection_id} answered, but not to our new DID")));
        }
        Ok(connection)
    }

    /// Forget a connection. Our DID of it, if nothing else uses it, comes off our mediators' keylists.
    pub async fn delete_connection(&self, connection_id: &str) -> Result<()> {
        let our_dids = {
            let mut store = self.store();
            let index = store
                .data
                .connections
                .iter()
                .position(|c| c.id == connection_id)
                .ok_or_else(|| AgentError::NotFound(format!("connection {connection_id}")))?;
            let connection = store.data.connections.remove(index);
            store.data.basic_messages.retain(|m| m.connection_id != connection_id);
            store.save()?;
            std::iter::once(connection.our_did).chain(connection.previous_our_dids).collect::<Vec<_>>()
        };
        self.emit(AgentEvent::ConnectionDeleted { connection_id: connection_id.to_string() });
        for did in our_dids {
            if let Err(error) = self.release_did(&did).await {
                tracing::warn!(%error, %did, "could not take a DID off the mediator's keylist");
            }
        }
        Ok(())
    }

    /// Authcrypt `message` from our DID of the connection to the peer's, and deliver it to the peer's endpoint,
    /// through the peer's mediator when it has one.
    pub async fn send(&self, connection_id: &str, mut message: Message) -> Result<()> {
        let (route, packed) = {
            let store = self.store();
            let connection = store.connection(connection_id)?;
            let own = store
                .own_did(&connection.our_did)
                .ok_or_else(|| AgentError::NotFound(format!("our DID {}", connection.our_did)))?;
            let their_doc = store.resolve(&connection.their_did)?;
            let route = route_to(&their_doc, &*store, self.websocket_only(&store, connection_id))?;
            message.from = Some(own.did.clone());
            message.to = Some(vec![connection.their_did.clone()]);
            if message.from_prior.is_none() {
                message.from_prior = connection.pending_from_prior.clone();
            }
            // Ask for replies on this exchange when our DID has no endpoint (as with the mediator), or over a
            // WebSocket, which stays open for them
            if message.return_route.is_none() && (own.service.is_none() || is_websocket(&route.uri)) {
                message.return_route = Some("all".into());
            }
            let packed = pack_authcrypt(&message, &own.key_agreement_kid(), &own.key_agreement, &their_doc)?;
            let packed = if route.routing_keys.is_empty() {
                packed
            } else {
                wrap_in_forwards(packed, &their_doc.id, &route.routing_keys, &*store)?
            };
            (route, packed)
        };
        tracing::debug!(r#type = %message.type_, uri = %route.uri, hops = route.routing_keys.len(), "sending DIDComm v2 message");
        let payload = serde_json::to_string(&packed).unwrap();
        if matches!(message.type_.as_str(), PICKUP_STATUS_REQUEST | PICKUP_DELIVERY_REQUEST | PICKUP_MESSAGES_RECEIVED | PICKUP_LIVE_DELIVERY_CHANGE) {
            if let Some(tx) = self.inner.ws.pickup(connection_id) {
                return tx.try_send(payload).map_err(|_| AgentError::Send("mediator WebSocket unavailable".into()));
            }
            if message.body.get("socket_nonce").is_some() {
                return Err(AgentError::Send("mediator WebSocket disconnected".into()));
            }
        }
        self.deliver(&route.uri, payload).await
    }

    /// Put an encrypted message on the wire to `uri`.
    async fn deliver(&self, uri: &str, payload: String) -> Result<()> {
        if is_websocket(uri) {
            return self.inner.ws.send(self, uri, payload).await;
        }
        let response = self
            .inner
            .http
            .post(uri)
            .header(reqwest::header::CONTENT_TYPE, DIDCOMM_ENCRYPTED_MEDIA_TYPE)
            .body(payload)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AgentError::Send(format!("{uri} answered {status}: {text}")));
        }
        // A reply on the same exchange (return routing)
        let body = response.bytes().await?;
        if !body.is_empty() && body.first() == Some(&b'{') {
            tokio::spawn(self.clone().receive_owned(body.to_vec()));
        }
        Ok(())
    }

    /// `receive` as a boxed `Send` future: sending can receive a reply (return routing) and receiving can send,
    /// and the explicit type breaks that cycle for the compiler.
    pub fn receive_owned(self, raw: Vec<u8>) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move { self.receive(&raw).await })
    }

    /// Process a received message. Errors are reported as events, not returned.
    pub async fn receive(&self, raw: &[u8]) {
        if let Err(error) = self.process(raw).await {
            tracing::warn!(%error, "could not process a received message");
            self.emit(AgentEvent::Error { error: error.to_string() });
        }
    }

    async fn process(&self, raw: &[u8]) -> Result<()> {
        let mut events = Vec::new();
        let (unpacked, connection_id) = {
            let mut store = self.store();
            let unpacked = unpack(raw, &*store, &*store)?;
            let message = &unpacked.message;
            tracing::debug!(r#type = %message.type_, from = ?message.from, "received DIDComm v2 message");
            let our_did = unpacked
                .metadata
                .recipient_kid
                .as_deref()
                .and_then(|kid| store.own_did(did_of(kid)))
                .map(|d| d.did.clone());
            let from = message.from.clone().filter(|_| unpacked.metadata.authenticated);
            if let Some(from) = &from {
                store.remember_did(from);
            }

            let mut connection_id = None;
            if let (Some(our_did), Some(from)) = (&our_did, &from) {
                // A peer that rotated its DID names the old one in from_prior
                if let Some(rotation) = &unpacked.metadata.from_prior {
                    if let Some(c) =
                        store.data.connections.iter_mut().find(|c| c.is_ours(our_did) && same_did(&c.their_did, &rotation.iss))
                    {
                        let old = std::mem::replace(&mut c.their_did, rotation.sub.clone());
                        c.previous_their_dids.push(old);
                        events.push(AgentEvent::ConnectionUpdated { connection: c.clone() });
                    }
                }
                connection_id = store
                    .data
                    .connections
                    .iter()
                    .find(|c| c.is_ours(our_did) && same_did(&c.their_did, from))
                    .map(|c| c.id.clone());

                // The first message from someone who accepted one of our invitations
                if connection_id.is_none() {
                    let invitation = store.data.invitations.iter_mut().find(|i| same_did(&i.did, our_did) && (i.reusable || !i.used));
                    if let Some(invitation) = invitation {
                        invitation.used = true;
                        let connection = Connection {
                            id: uuid::Uuid::new_v4().to_string(),
                            our_did: invitation.did.clone(),
                            their_did: from.clone(),
                            previous_their_dids: vec![],
                            previous_our_dids: vec![],
                            pending_from_prior: None,
                            role: ConnectionRole::Inviter,
                            state: ConnectionState::Active,
                            invitation_id: Some(invitation.id.clone()),
                            label: None,
                            created_at: now_seconds(),
                        };
                        connection_id = Some(connection.id.clone());
                        store.data.connections.push(connection.clone());
                        events.push(AgentEvent::ConnectionCreated { connection });
                    }
                }
                // Hearing back makes a connection we requested active
                if let Some(id) = &connection_id {
                    let c = store.connection_mut(id)?;
                    if c.state == ConnectionState::Requested {
                        c.state = ConnectionState::Active;
                        events.push(AgentEvent::ConnectionUpdated { connection: c.clone() });
                    }
                    // Writing to our new DID: the peer took our rotation
                    if c.pending_from_prior.is_some() && same_did(&c.our_did, our_did) {
                        c.pending_from_prior = None;
                        events.push(AgentEvent::ConnectionUpdated { connection: c.clone() });
                    }
                }
            }
            store.save()?;
            (unpacked, connection_id)
        };
        for event in events {
            self.emit(event);
        }
        // A reply someone is waiting for
        if connection_id.is_some() {
            // A problem report names the thread it ends as its parent
            let message = &unpacked.message;
            let threads = [message.thid.clone(), message.pthid.clone().filter(|_| message.type_ == PROBLEM_REPORT)];
            for thid in threads.into_iter().flatten() {
                let waiting = self.inner.pending.lock().unwrap().remove(&thid);
                if let Some(waiting) = waiting {
                    let _ = waiting.send(unpacked.message);
                    return Ok(());
                }
            }
        }
        self.dispatch(unpacked.message, connection_id).await
    }

    async fn dispatch(&self, message: Message, connection_id: Option<String>) -> Result<()> {
        let Some(connection_id) = connection_id else {
            // Messages without an authenticated peer: nothing here needs one yet
            self.emit(AgentEvent::Unhandled { connection_id: None, message: serde_json::to_value(&message).unwrap() });
            return Ok(());
        };
        match message.type_.as_str() {
            TRUST_PING => {
                self.emit(AgentEvent::TrustPingReceived { connection_id: connection_id.clone(), id: message.id.clone() });
                if message.body.get("response_requested").and_then(Value::as_bool) != Some(false) {
                    self.send(&connection_id, protocols::trust_ping_response(&message)).await?;
                }
            }
            TRUST_PING_RESPONSE => self.emit(AgentEvent::TrustPingResponseReceived {
                connection_id,
                thid: message.thid.clone().unwrap_or_default(),
            }),
            BASIC_MESSAGE => {
                let record = BasicMessageRecord {
                    id: message.id.clone(),
                    connection_id,
                    sent: false,
                    content: message.body_str("content").unwrap_or_default().to_string(),
                    created_time: message.created_time,
                    thid: message.thid.clone(),
                };
                {
                    let mut store = self.store();
                    store.data.basic_messages.push(record.clone());
                    store.save()?;
                }
                self.emit(AgentEvent::BasicMessageReceived { message: record });
            }
            DISCOVER_FEATURES_QUERIES => self.send(&connection_id, protocols::features_disclose(&message)).await?,
            DISCOVER_FEATURES_DISCLOSE => self.emit(AgentEvent::FeaturesDisclosed {
                connection_id,
                disclosures: message.body.get("disclosures").cloned().unwrap_or(json!([])),
            }),
            // Live delivery from our mediator
            PICKUP_DELIVERY if self.is_any_mediator_connection(&connection_id) => {
                self.process_delivery(&connection_id, &message).await?;
            }
            PICKUP_STATUS if self.is_any_mediator_connection(&connection_id) => {}
            ISSUE_CREDENTIAL_OFFER | ISSUE_CREDENTIAL_ISSUE | ISSUE_CREDENTIAL_PROBLEM_REPORT => {
                self.handle_credential_message(&connection_id, &message).await?;
            }
            PRESENT_PROOF_REQUEST | PRESENT_PROOF_ACK | PRESENT_PROOF_PROBLEM_REPORT => {
                self.handle_proof_message(&connection_id, &message).await?;
            }
            t if crate::signoff::is_signoff(t) => {
                if !self.handle_signoff_message(&connection_id, &message).await? {
                    self.emit(AgentEvent::Unhandled { connection_id: Some(connection_id), message: serde_json::to_value(&message).unwrap() });
                }
            }
            PROBLEM_REPORT if self.handle_signoff_message(&connection_id, &message).await? => {}
            t if crate::cawg::is_cawg(t) => {
                if !self.handle_enrollment_message(&connection_id, &message).await? {
                    self.emit(AgentEvent::Unhandled { connection_id: Some(connection_id), message: serde_json::to_value(&message).unwrap() });
                }
            }
            // The end of an enrollment
            PROBLEM_REPORT if self.handle_enrollment_message(&connection_id, &message).await? => {}
            PROBLEM_REPORT | PICKUP_PROBLEM_REPORT => {
                self.emit(AgentEvent::ProblemReport { connection_id: Some(connection_id), body: message.body.clone() })
            }
            _ => self.emit(AgentEvent::Unhandled {
                connection_id: Some(connection_id),
                message: serde_json::to_value(&message).unwrap(),
            }),
        }
        Ok(())
    }

    /// The short form of a did:peer:4, for display.
    pub fn short_did(did: &str) -> String {
        peer4_short_form(did).unwrap_or_else(|| did.to_string())
    }
}
