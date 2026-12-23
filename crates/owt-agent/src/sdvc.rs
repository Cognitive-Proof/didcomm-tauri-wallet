//! Selective-disclosure W3C credentials, as holder: Issue Credential 2.0 and Present Proof 2.0 with Utopia World's
//! `utopia/sd-…@v1` attachments (`utopia-world/docs/phase-4-contracts.md`; the credentials are [`owt_vc::sdvc`]).
//!
//! These credentials are bound to one standing did:key of the wallet ([`crate::store::WalletData::sd_holder_key_id`]),
//! not to a key each: a presentation has one signer, the holder of every credential in it, and an issuer that reads a
//! card gives its own credential to that card's holder.
//!
//! An offer or a request is only kept until the user answers. Nothing is fetched for it before that, and what is
//! shown to the user is what is then sent: the credential must be the one offered, and a presentation is checked
//! field by field against the request.

use std::collections::BTreeMap;

use owt_didcomm::did::did_of;
use owt_didcomm::did::key::did_key_url;
use owt_didcomm::did::{DidDoc, DidResolver};
use owt_didcomm::message::now_seconds;
use owt_didcomm::{Attachment, Ed25519KeyPair, Message};
use owt_vc::sdvc::{self, QueryItem, VerifiedSdCredential};
use owt_vc::status::{self, Status, StatusReference};
use serde_json::{json, Value};

use crate::agent::{Agent, AgentEvent};
use crate::credentials::{attachment_json, format_attachment, format_json, problem, SharedCredential};
use crate::error::{AgentError, Result};
use crate::ld::ld_loader;
use crate::protocols::*;
use crate::store::{
    CredentialExchange, CredentialExchangeState, CredentialFormat, CredentialRecord, HolderKey, ProofExchange, ProofExchangeState,
    ProofFormat, Store, StoredCredential,
};
use crate::web::{authority, did_web_host};

/// The fewest entries a status list may have: a shorter one narrows down whose credential is being checked.
const MIN_LIST_ENTRIES: u64 = 131_072;
const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;
/// How long an issuer's list is kept when it doesn't say.
const LIST_TTL: u64 = 300;
const MAX_QUERY_ITEMS: usize = 16;

/// A non-empty string of an attachment.
fn text<'a>(data: &'a Value, name: &str) -> Result<&'a str> {
    data.get(name).and_then(Value::as_str).filter(|s| !s.trim().is_empty()).ok_or_else(|| problem(format!("the attachment has no {name}")))
}

fn wrong(error: owt_vc::Error) -> AgentError {
    problem(error.to_string())
}

fn check_offer(offer: &Value) -> Result<()> {
    text(offer, "challenge")?;
    text(offer, "domain")?;
    sdvc::check_offer(offer.get("credential").unwrap_or(&Value::Null), now_seconds()).map(|_| ()).map_err(wrong)
}

fn query_of(request: &Value) -> Result<Vec<QueryItem>> {
    text(request, "challenge")?;
    text(request, "domain")?;
    let query = sdvc::parse_query(request.get("query").unwrap_or(&Value::Null)).map_err(wrong)?;
    if query.len() > MAX_QUERY_ITEMS {
        return Err(problem("the request asks for too many credentials"));
    }
    Ok(query)
}

/// The name of an item of a query, in previews and in what the user chose. In the query's order when sorted.
fn item_name(index: usize) -> String {
    format!("{index:02}")
}

/// Resolves one issuer, whose document was just fetched, and the DIDs the wallet resolves by itself.
struct WithIssuer<'a>(&'a DidDoc, &'a Store);

impl DidResolver for WithIssuer<'_> {
    fn resolve(&self, did: &str) -> owt_didcomm::Result<DidDoc> {
        if did_of(did) == self.0.id { Ok(self.0.clone()) } else { self.1.resolve(did) }
    }
}

/// The credential that answers each item of a query: the one chosen, or the newest that can be used.
fn select<'a>(store: &'a Store, query: &[QueryItem], chosen: &BTreeMap<String, String>) -> Result<Vec<(&'a CredentialRecord, &'a VerifiedSdCredential)>> {
    let now = now_seconds();
    let answer = |(i, item): (usize, &QueryItem)| {
        let newest_first = store.data.credentials.iter().rev().filter_map(|c| match &c.credential {
            StoredCredential::Sd(vc) => Some((c, vc)),
            _ => None,
        });
        let mut usable = newest_first.filter(|(c, vc)| vc.type_id == item.type_id && c.is_usable() && !vc.is_expired(now));
        match chosen.get(&item_name(i)) {
            Some(id) => usable.find(|(c, _)| &c.id == id),
            None => usable.next(),
        }
        .ok_or_else(|| problem(format!("no {} in this wallet that can be used", item.type_id)))
    };
    query.iter().enumerate().map(answer).collect()
}

impl Agent {
    /// The did:key selective-disclosure credentials are bound to, once there is one.
    pub fn sd_holder_did(&self) -> Option<String> {
        let store = self.store();
        let id = store.data.sd_holder_key_id.as_ref()?;
        store.data.holder_keys.iter().find(|k| &k.id == id)?.kid.as_deref().map(|kid| did_of(kid).to_string())
    }

    /// The standing holder key (its record's id, DID URL and key), made the first time it is needed.
    fn sd_holder_key(&self) -> Result<(String, String, Ed25519KeyPair)> {
        let mut store = self.store();
        if store.data.sd_holder_key_id.is_none() {
            let key = Ed25519KeyPair::generate();
            let record =
                HolderKey { id: uuid::Uuid::new_v4().to_string(), kid: Some(did_key_url(&key.public())), jwk: None, key: key.into(), created_at: now_seconds() };
            store.data.sd_holder_key_id = Some(record.id.clone());
            store.data.holder_keys.push(record);
            store.save()?;
        }
        let id = store.data.sd_holder_key_id.clone().unwrap_or_default();
        let record = store.data.holder_keys.iter().find(|k| k.id == id).ok_or_else(|| problem("the wallet's holder key is missing"))?;
        let key = record.key.ed25519().ok_or_else(|| problem("the wallet's holder key is not Ed25519"))?;
        Ok((id, record.kid.clone().unwrap_or_default(), key.clone()))
    }

    // --- Issue Credential 2.0 -------------------------------------------------------------------------------------

    pub(crate) async fn receive_sd_offer(&self, connection_id: &str, message: &Message, attachment: &Attachment) -> Result<()> {
        let thid = message.thread_id().to_string();
        // Delivered twice (a mediator may): the first one counts
        if self.credential_exchange_by_thread(connection_id, &thid).is_some() {
            return Ok(());
        }
        let offer = match attachment_json(attachment).and_then(|offer| check_offer(&offer).map(|_| offer)) {
            Ok(offer) => offer,
            Err(error) => {
                let report = v1_problem_report(ISSUE_CREDENTIAL_PROBLEM_REPORT, &thid, "issuance-abandoned", &error.to_string());
                self.send(connection_id, report).await?;
                return Err(error);
            }
        };
        let exchange = CredentialExchange {
            id: uuid::Uuid::new_v4().to_string(),
            thid,
            connection_id: connection_id.to_string(),
            format: CredentialFormat::SdVc,
            state: CredentialExchangeState::OfferReceived,
            comment: message.body_str("comment").map(str::to_string),
            offer,
            holder_key_id: None,
            credential_id: None,
            error: None,
            created_at: now_seconds(),
        };
        {
            let mut store = self.store();
            store.data.credential_exchanges.push(exchange.clone());
            store.save()?;
        }
        self.emit(AgentEvent::CredentialOffered { exchange });
        Ok(())
    }

    /// Ask for the offered credential, proving control of the holder's did:key over the offer's challenge.
    pub(crate) async fn accept_sd_offer(&self, exchange: CredentialExchange) -> Result<CredentialExchange> {
        let (key_id, kid, key) = self.sd_holder_key()?;
        let request = {
            let store = self.store();
            sdvc::sign_presentation(vec![], &kid, &key, text(&exchange.offer, "challenge")?, text(&exchange.offer, "domain")?, now_seconds(), &ld_loader(&store))
                .map_err(wrong)?
        };
        let mut message = Message::new(ISSUE_CREDENTIAL_REQUEST, json!({})).thid(exchange.thid.clone());
        message.attachments = Some(vec![format_json(&uuid::Uuid::new_v4().to_string(), FORMAT_UTOPIA_REQUEST, request)]);
        // Before sending: the credential can be back before `send` is
        let sent = self.move_credential_exchange(&exchange.id, CredentialExchangeState::OfferReceived, |e| {
            e.state = CredentialExchangeState::RequestSent;
            e.holder_key_id = Some(key_id);
        })?;
        if let Err(error) = self.send(&exchange.connection_id, message).await {
            let _ = self.move_credential_exchange(&exchange.id, CredentialExchangeState::RequestSent, |e| e.state = CredentialExchangeState::OfferReceived);
            return Err(error);
        }
        Ok(sent)
    }

    /// Change an exchange that is still in state `from`.
    fn move_credential_exchange(&self, id: &str, from: CredentialExchangeState, change: impl FnOnce(&mut CredentialExchange)) -> Result<CredentialExchange> {
        let mut state = from;
        let exchange = self.update_credential_exchange(id, |e| {
            state = e.state;
            if state == from {
                change(e);
            }
        })?;
        if state == from { Ok(exchange) } else { Err(problem(format!("the exchange is {state:?}, not {from:?}"))) }
    }

    fn move_proof_exchange(&self, id: &str, from: ProofExchangeState, change: impl FnOnce(&mut ProofExchange)) -> Result<ProofExchange> {
        let mut state = from;
        let exchange = self.update_proof_exchange(id, |e| {
            state = e.state;
            if state == from {
                change(e);
            }
        })?;
        if state == from { Ok(exchange) } else { Err(problem(format!("the exchange is {state:?}, not {from:?}"))) }
    }

    pub(crate) async fn receive_sd_credential(&self, connection_id: &str, message: &Message, exchange: CredentialExchange) -> Result<()> {
        let checked = async {
            let attachment = format_attachment(message, FORMAT_UTOPIA_CREDENTIAL).ok_or_else(|| problem(format!("no {FORMAT_UTOPIA_CREDENTIAL} credential")))?;
            let credential = attachment_json(attachment)?;
            let holder = self.sd_holder_did().ok_or_else(|| problem("the wallet's holder key is missing"))?;
            sdvc::check_issued(&credential, &exchange.offer["credential"], &holder).map_err(wrong)?;
            self.ensure_contexts(&credential).await?;
            let issuer = self.inner.web.did_web(credential["issuer"].as_str().unwrap_or_default()).await?;
            let loader = ld_loader(&self.store());
            blocking(move || sdvc::verify_base(&credential, &issuer, &loader, now_seconds()).map_err(wrong)).await
        }
        .await;
        let vc = match checked {
            Ok(vc) => vc,
            Err(error) => {
                let reason = error.to_string();
                self.update_credential_exchange(&exchange.id, |e| {
                    e.state = CredentialExchangeState::Abandoned;
                    e.error = Some(reason.clone());
                })?;
                let report = v1_problem_report(ISSUE_CREDENTIAL_PROBLEM_REPORT, &exchange.thid, "issuance-abandoned", &reason);
                self.send(connection_id, report).await?;
                return Err(error);
            }
        };
        let record = CredentialRecord {
            id: uuid::Uuid::new_v4().to_string(),
            connection_id: Some(connection_id.to_string()),
            exchange_id: Some(exchange.id.clone()),
            holder_key_id: exchange.holder_key_id.clone(),
            credential: StoredCredential::Sd(vc),
            received_at: now_seconds(),
            status: None,
            issuer_trust: None,
        };
        self.store_credential(connection_id, &exchange, record).await
    }

    // --- Present Proof 2.0 ----------------------------------------------------------------------------------------

    pub(crate) async fn receive_sd_request(&self, connection_id: &str, message: &Message, attachment: &Attachment) -> Result<()> {
        let thid = message.thread_id().to_string();
        if self.store().data.proof_exchanges.iter().any(|e| e.connection_id == connection_id && e.thid == thid) {
            return Ok(());
        }
        let request = match attachment_json(attachment).and_then(|request| query_of(&request).map(|_| request)) {
            Ok(request) => request,
            Err(error) => {
                let report = v1_problem_report(PRESENT_PROOF_PROBLEM_REPORT, &thid, "abandoned", &error.to_string());
                self.send(connection_id, report).await?;
                return Err(error);
            }
        };
        let exchange = ProofExchange {
            id: uuid::Uuid::new_v4().to_string(),
            thid,
            connection_id: connection_id.to_string(),
            format: ProofFormat::SdVp,
            state: ProofExchangeState::RequestReceived,
            comment: message.body_str("comment").map(str::to_string),
            request,
            shared: None,
            error: None,
            created_at: now_seconds(),
        };
        {
            let mut store = self.store();
            store.data.proof_exchanges.push(exchange.clone());
            store.save()?;
        }
        let can_answer = self.sd_preview(&exchange, &BTreeMap::new()).is_ok();
        self.emit(AgentEvent::ProofRequested { exchange, can_answer });
        Ok(())
    }

    /// What answering a request would show: every field with its value, those shown with any presentation, and those
    /// asked for that the credential doesn't have.
    pub(crate) fn sd_preview(&self, exchange: &ProofExchange, chosen: &BTreeMap<String, String>) -> Result<BTreeMap<String, SharedCredential>> {
        let query = query_of(&exchange.request)?;
        let store = self.store();
        let selection = select(&store, &query, chosen)?;
        Ok(selection.into_iter().zip(&query).enumerate().map(|(i, ((record, vc), item))| {
            let shown = sdvc::disclosure(vc, &item.reveal);
            (item_name(i), SharedCredential {
                credential_id: record.id.clone(),
                credential_type: vc.name().to_string(),
                issuer: vc.issuer.clone(),
                disclosed: shown.chosen,
                reason: Some(item.reason.clone()),
                always: shown.always,
                missing: shown.missing,
            })
        }).collect())
    }

    /// Present what [`Self::sd_preview`] says, signed for the request's challenge and domain.
    pub(crate) async fn accept_sd_request(&self, exchange: ProofExchange, chosen: &BTreeMap<String, String>) -> Result<ProofExchange> {
        let query = query_of(&exchange.request)?;
        let preview = self.sd_preview(&exchange, chosen)?;
        let (kid, key, credentials, loader) = {
            let store = self.store();
            // Those of the preview, even if a newer one has come in since
            let shown: BTreeMap<String, String> = preview.iter().map(|(name, s)| (name.clone(), s.credential_id.clone())).collect();
            let credentials: Vec<VerifiedSdCredential> = select(&store, &query, &shown)?.into_iter().map(|(_, vc)| vc.clone()).collect();
            let holder = &credentials[0].holder;
            if credentials.iter().any(|c| c.holder != *holder) {
                return Err(problem("the credentials are bound to different keys: they cannot be presented together"));
            }
            let record = store.data.holder_keys.iter().find(|k| k.kid.as_deref().is_some_and(|kid| did_of(kid) == holder));
            let record = record.ok_or_else(|| problem("the credential is bound to a key this wallet doesn't have"))?;
            let key = record.key.ed25519().ok_or_else(|| problem("the wallet's holder key is not Ed25519"))?;
            (record.kid.clone().unwrap_or_default(), key.clone(), credentials, ld_loader(&store))
        };
        let (challenge, domain) = (text(&exchange.request, "challenge")?.to_string(), text(&exchange.request, "domain")?.to_string());
        let presentation = blocking(move || {
            let derived = credentials.iter().zip(&query).map(|(vc, item)| sdvc::derive(vc, &item.reveal, &loader)).collect::<owt_vc::Result<Vec<_>>>();
            derived.and_then(|derived| sdvc::sign_presentation(derived, &kid, &key, &challenge, &domain, now_seconds(), &loader)).map_err(wrong)
        })
        .await?;
        let mut message = Message::new(PRESENT_PROOF_PRESENTATION, json!({})).thid(exchange.thid.clone());
        message.attachments = Some(vec![format_json(&uuid::Uuid::new_v4().to_string(), FORMAT_UTOPIA_PRESENTATION, presentation)]);
        let shared = serde_json::to_value(&preview).unwrap_or_default();
        // Before sending: the verifier's answer can be back before `send` is
        let sent = self.move_proof_exchange(&exchange.id, ProofExchangeState::RequestReceived, |e| {
            e.state = ProofExchangeState::PresentationSent;
            e.shared = Some(shared);
        })?;
        if let Err(error) = self.send(&exchange.connection_id, message).await {
            let _ = self.move_proof_exchange(&exchange.id, ProofExchangeState::PresentationSent, |e| {
                e.state = ProofExchangeState::RequestReceived;
                e.shared = None;
            });
            return Err(error);
        }
        Ok(sent)
    }

    // --- Status ---------------------------------------------------------------------------------------------------

    /// Reads a credential's entry in its issuer's status list. The list must be on the issuer's own host, name its own
    /// URL, be long enough to hide which credential is checked, and be signed by the issuer.
    pub(crate) async fn read_sd_status(&self, vc: &VerifiedSdCredential, reference: &StatusReference) -> Result<Status> {
        let url = reference.list_url();
        let host = url::Url::parse(url).map(|u| authority(&u)).unwrap_or_default();
        if host != did_web_host(&vc.issuer)? {
            return Err(problem(format!("the status list {url} is not on its issuer's host")));
        }
        let now = now_seconds();
        let body = match self.kept_status_list(url) {
            Some(body) => body,
            None => self.inner.web.get(url, "application/vc, application/ld+json, application/json", MAX_LIST_BYTES).await?,
        };
        let document: Value = serde_json::from_slice(&body).map_err(|_| problem(format!("the status list at {url} is not JSON")))?;
        if document.get("id").and_then(Value::as_str) != Some(url) {
            return Err(problem(format!("the status list at {url} doesn't name itself")));
        }
        self.ensure_contexts(&document).await?;
        let issuer = self.inner.web.did_web(&vc.issuer).await?;
        let list = {
            let store = self.store();
            owt_vc::w3c::verify_credential(&document, &WithIssuer(&issuer, &store), &ld_loader(&store), now).map_err(|e| problem(format!("the status list at {url}: {e}")))?
        };
        // Reading the last entry it must have says whether it is long enough
        if let StatusReference::Bitstring { list: at, purpose, .. } = reference {
            let last = StatusReference::Bitstring { list: at.clone(), index: MIN_LIST_ENTRIES - 1, purpose: purpose.clone(), size: 1 };
            status::read_bitstring_status(&list, &last, &vc.issuer).map_err(|e| problem(format!("the status list at {url}: {e}")))?;
        }
        let status = status::read_bitstring_status(&list, reference, &vc.issuer).map_err(wrong)?;
        self.keep_status_list(url, body, now + status::bitstring_ttl(&list).unwrap_or(LIST_TTL));
        Ok(status)
    }
}

/// Runs work that takes a while off the async threads.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work).await.map_err(|e| problem(format!("the credential could not be processed: {e}")))?
}
