//! Credentials, as holder: Issue Credential 2.0 with SD-JWT VC (`dc+sd-jwt`, Aries RFC 0884) or W3C JSON-LD
//! (Aries RFC 0593, in [`crate::ld`]), and Present Proof 2.0 with DCQL or DIF Presentation Exchange. No AnonCreds.
//!
//! An offer waits for [`Agent::accept_credential_offer`] (or [`Agent::decline_credential_offer`]); a proof request
//! waits for [`Agent::accept_proof_request`] (or [`Agent::decline_proof_request`]), and
//! [`Agent::proof_request_preview`] says beforehand what would be shared. Each credential is bound to a fresh key of
//! its own (a did:key, or a JWK when the issuer takes one), so presentations of two credentials don't share a key.

use std::collections::{BTreeMap, BTreeSet};

use owt_didcomm::did::key::did_key_url;
use owt_didcomm::did::{did_of, same_did};
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{Attachment, Ed25519KeyPair, Message};
use owt_vc::dcql::{Candidate, DcqlQuery, SD_JWT_VC_FORMAT};
use owt_vc::sdjwt::{SdJwt, TYP};
use owt_vc::{ClaimPath, VerifiedSdJwt};
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::agent::{Agent, AgentEvent};
use crate::chip::CredentialKey;
use crate::error::{AgentError, Result};
use crate::protocols::*;
use crate::store::{
    CredentialExchange, CredentialExchangeState, CredentialFormat, CredentialRecord, HolderKey, ProofExchange,
    ProofExchangeState, ProofFormat, Store, StoredCredential,
};

/// Claims an issuer may set beyond what it offered (RFC 0884): the issuance time, validity, and the identifiers
/// and status it left to issuance.
const ISSUER_SET_CLAIMS: &[&str] = &["iat", "nbf", "exp"];
const ISSUER_MAY_ADD_CLAIMS: &[&str] = &["iss", "sub", "vct#integrity", "status"];

/// A credential, as the app shows it.
#[derive(Clone, Debug, Serialize)]
pub struct CredentialSummary {
    pub id: String,
    pub connection_id: Option<String>,
    pub format: CredentialFormat,
    /// SD-JWT VC: the `vct`. JSON-LD: the most specific `type`.
    pub credential_type: String,
    pub issuer: String,
    /// SD-JWT VC: every claim. JSON-LD: the `credentialSubject`.
    pub claims: Map<String, Value>,
    pub received_at: u64,
    /// Whether it names a status list (it can be revoked or suspended).
    pub has_status: bool,
    /// Its last status check.
    pub status: Option<crate::status::CredentialStatus>,
    /// What trust registries said about its issuer.
    pub issuer_trust: Option<crate::trqp::IssuerTrust>,
    /// How many copies of it there are, and how many of those no verifier has seen (counted only if there are
    /// several: see [`crate::store::CredentialRecord::copies`]).
    pub copies: usize,
    pub unused_copies: usize,
    /// Whether it can't be used, as its key is not on this device (see [`crate::chip`]): get it again.
    pub key_lost: bool,
}

impl StoredCredential {
    pub fn format(&self) -> CredentialFormat {
        match self {
            StoredCredential::Mdoc(_) => CredentialFormat::Mdoc,
            StoredCredential::SdJwt(_) => CredentialFormat::SdJwtVc,
            StoredCredential::JsonLd(_) => CredentialFormat::JsonLd,
            StoredCredential::Sd(_) => CredentialFormat::SdVc,
        }
    }

    pub fn credential_type(&self) -> String {
        match self {
            StoredCredential::Mdoc(doc) => doc.doc_type.clone(),
            StoredCredential::SdJwt(vc) => vc.vct.clone(),
            StoredCredential::JsonLd(vc) => {
                vc.types.iter().rev().find(|t| *t != "VerifiableCredential").cloned().unwrap_or_else(|| "VerifiableCredential".into())
            }
            StoredCredential::Sd(vc) => vc.name().to_string(),
        }
    }

    pub fn issuer(&self) -> &str {
        match self {
            StoredCredential::Mdoc(doc) => &doc.issuer,
            StoredCredential::SdJwt(vc) => &vc.iss,
            StoredCredential::JsonLd(vc) => &vc.issuer,
            StoredCredential::Sd(vc) => &vc.issuer,
        }
    }

    pub fn claims(&self) -> Map<String, Value> {
        match self {
            StoredCredential::Mdoc(doc) => doc.claims.clone(),
            StoredCredential::SdJwt(vc) => vc.claims.clone(),
            StoredCredential::JsonLd(vc) => match vc.credential.get("credentialSubject") {
                Some(Value::Object(subject)) => subject.clone(),
                Some(other) => Map::from_iter([("credentialSubject".to_string(), other.clone())]),
                None => Map::new(),
            },
            StoredCredential::Sd(vc) => vc.claims(),
        }
    }
}

impl From<&CredentialRecord> for CredentialSummary {
    fn from(r: &CredentialRecord) -> Self {
        Self {
            id: r.id.clone(),
            connection_id: r.connection_id.clone(),
            format: r.credential.format(),
            credential_type: r.credential.credential_type(),
            issuer: r.credential.issuer().to_string(),
            claims: r.credential.claims(),
            received_at: r.received_at,
            has_status: crate::status::references(&r.credential).is_ok_and(|refs| !refs.is_empty()),
            status: r.status.clone(),
            issuer_trust: r.issuer_trust.clone(),
            copies: 1 + r.copies.len(),
            unused_copies: usize::from(r.uses == 0) + r.copies.iter().filter(|c| c.uses == 0).count(),
            key_lost: r.key_lost,
        }
    }
}

/// What a presentation would share, for one Credential Query (DCQL) or input descriptor (Presentation Exchange).
#[derive(Clone, Debug, Default, Serialize)]
pub struct SharedCredential {
    pub credential_id: String,
    pub credential_type: String,
    pub issuer: String,
    /// The claims revealed, by path, with their values: for SD-JWT VC the selectively disclosable claims
    /// disclosed; a JSON-LD credential is shared whole, so all of its subject's claims.
    pub disclosed: Vec<(ClaimPath, Value)>,
    /// Why the verifier asks, in its words, when the request says it for each credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Shown with any presentation of this credential, asked for or not (issuer, dates, status, holder).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub always: Vec<(ClaimPath, Value)>,
    /// Asked for, but not in the credential.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    /// Which of the request's transactions the holder agrees to with this credential, by their place in
    /// [`crate::OpenIdRequest::transactions`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub agrees_to: Vec<usize>,
}

/// What Key Binding JWTs are made for.
pub(crate) struct Binding<'a> {
    pub audience: &'a str,
    pub nonce: &'a str,
    /// The algorithms the verifier takes; empty if it doesn't say.
    pub algs: &'a [String],
    /// The transaction data to agree to, by the Credential Query whose credential does.
    pub transactions: &'a BTreeMap<String, Vec<String>>,
}

/// That an answer uses the credentials `chosen` for its queries, and no other: a request with alternatives may be
/// answered another way once a chosen credential can't be used, which the person has not agreed to.
pub(crate) fn only_chosen<'a>(answer: impl Iterator<Item = (&'a String, &'a String)>, chosen: &'a BTreeMap<String, String>) -> Result<()> {
    if answer.eq(chosen) {
        return Ok(());
    }
    Err(problem("the credentials chosen are not what would be shared now: look at the request again"))
}

/// The credentials of a preview by query, which are those `chosen` unless the wallet was to pick (`chosen` is empty).
pub(crate) fn as_chosen(preview: &BTreeMap<String, SharedCredential>, chosen: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    let shown = preview.iter().map(|(query, shared)| (query.clone(), shared.credential_id.clone())).collect();
    if !chosen.is_empty() {
        only_chosen(BTreeMap::iter(&shown), chosen)?;
    }
    Ok(shown)
}

/// The JSON of a format attachment (`data.json`, or base64 of JSON).
pub(crate) fn attachment_json(attachment: &Attachment) -> Result<Value> {
    Ok(attachment.json_data()?)
}

pub(crate) fn format_attachment<'a>(message: &'a Message, format: &str) -> Option<&'a Attachment> {
    message.attachments.iter().flatten().find(|a| a.format.as_deref() == Some(format))
}

pub(crate) fn format_json(id: &str, format: &str, json: Value) -> Attachment {
    let mut attachment = Attachment::json(id, json);
    attachment.format = Some(format.to_string());
    attachment
}

pub(crate) use crate::error::problem;

/// Check what an issuer sent against its offer: the claims (RFC 0884: what was offered, plus what an issuer sets),
/// the claims it promised to make selectively disclosable, and the holder binding.
fn check_against_offer(vc: &VerifiedSdJwt, offer: &Value, holder: Option<&HolderKey>) -> Result<()> {
    let offered = offer.get("credential").and_then(Value::as_object).ok_or_else(|| problem("the offer has no credential"))?;
    if offered.get("iss").and_then(Value::as_str).is_some_and(|iss| !same_did(iss, &vc.iss)) {
        return Err(problem(format!("issued by {}, offered by {:?}", vc.iss, offered.get("iss"))));
    }
    let mut issued = vc.claims.clone();
    let cnf = issued.remove("cnf");
    let mut expected = offered.clone();
    for claim in ISSUER_MAY_ADD_CLAIMS {
        if !offered.contains_key(*claim) {
            if let Some(value) = issued.get(*claim) {
                expected.insert(claim.to_string(), value.clone());
            }
        }
    }
    for claim in ISSUER_SET_CLAIMS {
        if let Some(value) = issued.get(*claim) {
            expected.insert(claim.to_string(), value.clone());
        }
    }
    // A status mechanism the offer left empty is filled at issuance
    if let (Some(Value::Object(offered_status)), Some(issued_status)) = (offered.get("status"), issued.get("status")) {
        if offered_status.values().any(|v| v.as_object().is_some_and(Map::is_empty)) {
            expected.insert("status".into(), issued_status.clone());
        }
    }
    if Value::Object(issued) != Value::Object(expected) {
        return Err(problem("the claims of the credential are not those offered"));
    }
    for pointer in offer.get("selectively_disclosable_claims").and_then(Value::as_array).into_iter().flatten() {
        let path: ClaimPath = serde_json::from_value(pointer.clone()).map_err(|_| problem("a malformed claims path in the offer"))?;
        if !vc.disclosure_paths.contains(&path) {
            return Err(problem(format!("claim {pointer} was offered as selectively disclosable but is not")));
        }
    }
    match (holder, cnf) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(problem("the credential is bound to a key we did not offer")),
        (Some(_), None) => Err(problem("the credential is not bound to our key")),
        (Some(holder), Some(cnf)) => {
            let bound = match (&holder.kid, &holder.jwk) {
                (Some(kid), _) => cnf.get("kid").and_then(Value::as_str) == Some(kid.as_str()),
                (None, Some(jwk)) => cnf.get("jwk").is_some_and(|c| c.get("x") == jwk.get("x") && c.get("crv") == jwk.get("crv")),
                (None, None) => false,
            };
            if bound {
                Ok(())
            } else {
                Err(problem("the credential is bound to another key than ours"))
            }
        }
    }
}

impl Agent {
    pub fn credentials(&self) -> Vec<CredentialSummary> {
        self.store().data.credentials.iter().map(CredentialSummary::from).collect()
    }

    /// The credential as issued: the SD-JWT with every disclosure.
    pub fn credential_sd_jwt(&self, id: &str) -> Result<String> {
        match self.store().data.credentials.iter().find(|c| c.id == id).map(|c| &c.credential) {
            Some(StoredCredential::SdJwt(vc)) => Ok(vc.compact.clone()),
            _ => Err(problem(format!("credential {id} is not an SD-JWT VC"))),
        }
    }

    /// The credential as issued: an SD-JWT VC as its compact string (with every disclosure), a JSON-LD credential
    /// as its JSON with the proof, or an mdoc as its base64url IssuerSigned.
    pub fn credential_document(&self, id: &str) -> Result<Value> {
        self.store()
            .data
            .credentials
            .iter()
            .find(|c| c.id == id)
            .map(|c| match &c.credential {
                StoredCredential::Mdoc(doc) => Value::String(doc.compact.clone()),
                StoredCredential::SdJwt(vc) => Value::String(vc.compact.clone()),
                StoredCredential::JsonLd(vc) => vc.credential.clone(),
                StoredCredential::Sd(vc) => vc.base_credential.clone(),
            })
            .ok_or_else(|| AgentError::NotFound(format!("credential {id}")))
    }

    pub fn delete_credential(&self, id: &str) -> Result<()> {
        let mut store = self.store();
        let index = store
            .data
            .credentials
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(|| AgentError::NotFound(format!("credential {id}")))?;
        let record = store.data.credentials.remove(index);
        // The key of selective-disclosure credentials outlives them: others, now or later, are bound to it
        let kept = store.data.sd_holder_key_id.clone();
        let (needed, over) = std::mem::take(&mut store.data.holder_keys)
            .into_iter()
            .partition(|k| Some(&k.id) == kept.as_ref() || !record.holder_key_ids().any(|id| id == &k.id));
        store.data.holder_keys = needed;
        store.save()?;
        drop(store);
        self.forget_keys(&over);
        Ok(())
    }

    pub fn credential_exchanges(&self) -> Vec<CredentialExchange> {
        self.store().data.credential_exchanges.clone()
    }

    pub fn proof_exchanges(&self) -> Vec<ProofExchange> {
        self.store().data.proof_exchanges.clone()
    }

    pub(crate) fn credential_exchange(&self, id: &str) -> Result<CredentialExchange> {
        self.store()
            .data
            .credential_exchanges
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| AgentError::NotFound(format!("credential exchange {id}")))
    }

    pub(crate) fn proof_exchange(&self, id: &str) -> Result<ProofExchange> {
        self.store()
            .data
            .proof_exchanges
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| AgentError::NotFound(format!("proof exchange {id}")))
    }

    pub(crate) fn update_credential_exchange(&self, id: &str, change: impl FnOnce(&mut CredentialExchange)) -> Result<CredentialExchange> {
        let exchange = {
            let mut store = self.store();
            let exchange = store
                .data
                .credential_exchanges
                .iter_mut()
                .find(|e| e.id == id)
                .ok_or_else(|| AgentError::NotFound(format!("credential exchange {id}")))?;
            change(exchange);
            let exchange = exchange.clone();
            store.save()?;
            exchange
        };
        self.emit(AgentEvent::CredentialExchangeUpdated { exchange: exchange.clone() });
        Ok(exchange)
    }

    pub(crate) fn update_proof_exchange(&self, id: &str, change: impl FnOnce(&mut ProofExchange)) -> Result<ProofExchange> {
        let exchange = {
            let mut store = self.store();
            let exchange = store
                .data
                .proof_exchanges
                .iter_mut()
                .find(|e| e.id == id)
                .ok_or_else(|| AgentError::NotFound(format!("proof exchange {id}")))?;
            change(exchange);
            let exchange = exchange.clone();
            store.save()?;
            exchange
        };
        self.emit(AgentEvent::ProofExchangeUpdated { exchange: exchange.clone() });
        Ok(exchange)
    }

    // --- Issue Credential 2.0 -------------------------------------------------------------------------------------

    pub(crate) async fn handle_credential_message(&self, connection_id: &str, message: &Message) -> Result<()> {
        match message.type_.as_str() {
            ISSUE_CREDENTIAL_OFFER => self.receive_credential_offer(connection_id, message).await,
            ISSUE_CREDENTIAL_ISSUE => self.receive_credential(connection_id, message).await,
            ISSUE_CREDENTIAL_PROBLEM_REPORT => {
                if let Some(exchange) = self.credential_exchange_by_thread(connection_id, message.thread_id()) {
                    let reason = problem_report_text(message);
                    self.update_credential_exchange(&exchange.id, |e| {
                        e.state = CredentialExchangeState::Abandoned;
                        e.error = Some(reason);
                    })?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn credential_exchange_by_thread(&self, connection_id: &str, thid: &str) -> Option<CredentialExchange> {
        self.store().data.credential_exchanges.iter().find(|e| e.connection_id == connection_id && e.thid == thid).cloned()
    }

    async fn receive_credential_offer(&self, connection_id: &str, message: &Message) -> Result<()> {
        if format_attachment(message, FORMAT_SD_JWT_OFFER).is_none() {
            if let Some(attachment) = format_attachment(message, FORMAT_UTOPIA_OFFER) {
                return self.receive_sd_offer(connection_id, message, attachment).await;
            }
            if let Some(attachment) = format_attachment(message, FORMAT_LD_DETAIL) {
                return self.receive_ld_offer(connection_id, message, attachment).await;
            }
        }
        let thid = message.thread_id().to_string();
        let offer = match format_attachment(message, FORMAT_SD_JWT_OFFER) {
            Some(attachment) => attachment_json(attachment).and_then(|offer| {
                let credential = offer.get("credential").and_then(Value::as_object).ok_or_else(|| problem("no credential"))?;
                if !credential.get("vct").is_some_and(Value::is_string) {
                    return Err(problem("the offered credential has no vct"));
                }
                if credential.contains_key("cnf") {
                    return Err(problem("the offered credential has a cnf"));
                }
                Ok(offer)
            }),
            None => Err(problem("no dc+sd-jwt, JSON-LD or selective-disclosure offer: the credential formats this wallet takes")),
        };
        let offer = match offer {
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
            format: CredentialFormat::SdJwtVc,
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

    /// Ask for the offered credential, bound to a new key of ours.
    pub async fn accept_credential_offer(&self, exchange_id: &str) -> Result<CredentialExchange> {
        let exchange = self.credential_exchange(exchange_id)?;
        if exchange.state != CredentialExchangeState::OfferReceived {
            return Err(problem(format!("the exchange is {:?}, not waiting on an offer", exchange.state)));
        }
        if exchange.format == CredentialFormat::JsonLd {
            return self.accept_ld_offer(exchange).await;
        }
        if exchange.format == CredentialFormat::SdVc {
            return self.accept_sd_offer(exchange).await;
        }
        let required = exchange.offer.get("binding_required").and_then(Value::as_bool).unwrap_or(false);
        let method = exchange.offer.pointer("/binding_method/didcomm_signed_attachment");
        let mut attachments = Vec::new();
        let mut request = json!({});
        let mut holder_key = None;
        if let Some(method) = method {
            let list = |name: &str| -> Vec<String> {
                method.get(name).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
            };
            let nonce = method.get("nonce").and_then(Value::as_str).ok_or_else(|| problem("binding method without nonce"))?;
            let eddsa = list("algs_supported").iter().any(|a| a == "EdDSA");
            let by_did = list("did_methods_supported").iter().any(|m| m == "key");
            let by_jwk = method.get("jwk_supported").and_then(Value::as_bool).unwrap_or(false);
            if eddsa && (by_did || by_jwk) {
                let key = Ed25519KeyPair::generate();
                let (kid, jwk) = if by_did { (Some(did_key_url(&key.public())), None) } else { (None, Some(key.public().to_jwk())) };
                let mut protected = json!({ "alg": "EdDSA" });
                match (&kid, &jwk) {
                    (Some(kid), _) => protected["kid"] = json!(kid),
                    (_, Some(jwk)) => protected["jwk"] = jwk.clone(),
                    _ => unreachable!(),
                }
                let protected_b64 = b64url_encode(serde_json::to_vec(&protected).unwrap());
                let payload_b64 = b64url_encode(serde_json::to_vec(&json!({ "nonce": nonce })).unwrap());
                let signature = b64url_encode(key.sign(format!("{protected_b64}.{payload_b64}").as_bytes()));
                let binding_id = uuid::Uuid::new_v4().to_string();
                let mut binding = Attachment::json(binding_id.clone(), Value::Null);
                binding.data = json!({ "base64": payload_b64, "jws": { "protected": protected_b64, "signature": signature } });
                attachments.push(binding);
                request = json!({ "binding_proof": { "didcomm_signed_attachment": { "attachment_id": binding_id } } });
                holder_key = Some(HolderKey { id: uuid::Uuid::new_v4().to_string(), kid, jwk, key: key.into(), created_at: now_seconds() });
            } else if required {
                return Err(problem("the issuer requires a key binding this wallet cannot make (it needs EdDSA with did:key or a JWK)"));
            }
        } else if required {
            return Err(problem("binding is required, but the offer has no binding method"));
        }
        attachments.insert(0, format_json(&uuid::Uuid::new_v4().to_string(), FORMAT_SD_JWT_REQUEST, request));
        let mut message = Message::new(ISSUE_CREDENTIAL_REQUEST, json!({})).thid(exchange.thid.clone());
        message.attachments = Some(attachments);

        let holder_key_id = holder_key.as_ref().map(|k| k.id.clone());
        if let Some(key) = holder_key {
            let mut store = self.store();
            store.data.holder_keys.push(key);
            store.save()?;
        }
        self.send_credential_request(&exchange, message, holder_key_id).await
    }

    /// Send the request that answers an offer. The exchange says so before it is sent: the credential can be back before
    /// `send` is.
    pub(crate) async fn send_credential_request(&self, exchange: &CredentialExchange, message: Message, holder_key_id: Option<String>) -> Result<CredentialExchange> {
        let sent = self.move_credential_exchange(&exchange.id, CredentialExchangeState::OfferReceived, |e| {
            e.state = CredentialExchangeState::RequestSent;
            e.holder_key_id = holder_key_id;
        })?;
        if let Err(error) = self.send(&exchange.connection_id, message).await {
            let _ = self.move_credential_exchange(&exchange.id, CredentialExchangeState::RequestSent, |e| {
                e.state = CredentialExchangeState::OfferReceived;
                e.holder_key_id = exchange.holder_key_id.clone();
            });
            return Err(error);
        }
        Ok(sent)
    }

    /// Send the presentation that answers a request, showing what `preview` says. As with
    /// [`Self::send_credential_request`], the answer can be back before `send` is.
    pub(crate) async fn send_presentation(&self, exchange: &ProofExchange, message: Message, preview: &impl Serialize) -> Result<ProofExchange> {
        let shared = serde_json::to_value(preview).unwrap_or_default();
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

    pub async fn decline_credential_offer(&self, exchange_id: &str, reason: Option<&str>) -> Result<CredentialExchange> {
        let exchange = self.credential_exchange(exchange_id)?;
        let report = v1_problem_report(
            ISSUE_CREDENTIAL_PROBLEM_REPORT,
            &exchange.thid,
            "issuance-abandoned",
            reason.unwrap_or("The holder declined the offer"),
        );
        self.send(&exchange.connection_id, report).await?;
        self.update_credential_exchange(exchange_id, |e| e.state = CredentialExchangeState::Declined)
    }

    async fn receive_credential(&self, connection_id: &str, message: &Message) -> Result<()> {
        let Some(exchange) = self.credential_exchange_by_thread(connection_id, message.thread_id()) else {
            return Err(problem("a credential for no exchange of ours"));
        };
        if exchange.state != CredentialExchangeState::RequestSent {
            return Err(problem(format!("a credential for an exchange that is {:?}", exchange.state)));
        }
        if exchange.format == CredentialFormat::JsonLd {
            return self.receive_ld_credential(connection_id, message, exchange).await;
        }
        if exchange.format == CredentialFormat::SdVc {
            return self.receive_sd_credential(connection_id, message, exchange).await;
        }
        let checked = (|| {
            let attachment = format_attachment(message, FORMAT_SD_JWT_CREDENTIAL).ok_or_else(|| problem("no dc+sd-jwt credential"))?;
            let compact = attachment_json(attachment)?
                .get("credential")
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| problem("the credential is not a string"))?;
            if !compact.ends_with('~') {
                return Err(problem("the credential must be an SD-JWT without a Key Binding JWT"));
            }
            let sd_jwt = SdJwt::parse(&compact).map_err(|e| problem(e.to_string()))?;
            if sd_jwt.jwt.header.get("typ").and_then(Value::as_str) != Some(TYP) {
                return Err(problem(format!("the SD-JWT VC typ must be '{TYP}'")));
            }
            let issuer_anchors = self.trust_anchors(crate::oid4vp::TrustUse::Issuers);
            let store = self.store();
            let vc = crate::status::verify_issued(&sd_jwt, &store, &issuer_anchors)?;
            let holder = exchange.holder_key_id.as_ref().and_then(|id| store.data.holder_keys.iter().find(|k| &k.id == id));
            check_against_offer(&vc, &exchange.offer, holder)?;
            Ok(vc)
        })();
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
            credential: StoredCredential::SdJwt(vc),
            received_at: now_seconds(),
            status: None,
            issuer_trust: None,
            copies: Vec::new(),
            uses: 0,
            key_lost: false,
        };
        self.store_credential(connection_id, &exchange, record).await
    }

    /// Keep a credential an exchange brought, finish the exchange, and acknowledge it.
    pub(crate) async fn store_credential(&self, connection_id: &str, exchange: &CredentialExchange, mut record: CredentialRecord) -> Result<()> {
        record.status = self.status_of(&record).await;
        record.issuer_trust = self.issuer_trust_of(&record).await;
        {
            let mut store = self.store();
            store.data.credentials.push(record.clone());
            store.save()?;
        }
        self.update_credential_exchange(&exchange.id, |e| {
            e.state = CredentialExchangeState::Done;
            e.credential_id = Some(record.id.clone());
        })?;
        self.emit(AgentEvent::CredentialReceived { credential: CredentialSummary::from(&record) });
        let ack = Message::new(ISSUE_CREDENTIAL_ACK, json!({ "status": "OK" })).thid(exchange.thid.clone());
        // The credential is here, whether or not its issuer still wants to hear so
        if let Err(error) = self.send(connection_id, ack).await {
            tracing::warn!(%error, "could not acknowledge a credential");
        }
        Ok(())
    }

    // --- Present Proof 2.0 ----------------------------------------------------------------------------------------

    pub(crate) async fn handle_proof_message(&self, connection_id: &str, message: &Message) -> Result<()> {
        let exchange = self.store().data.proof_exchanges.iter().find(|e| e.connection_id == connection_id && e.thid == message.thread_id()).cloned();
        match message.type_.as_str() {
            PRESENT_PROOF_REQUEST => self.receive_proof_request(connection_id, message).await,
            PRESENT_PROOF_ACK => {
                if let Some(exchange) = exchange {
                    self.update_proof_exchange(&exchange.id, |e| e.state = ProofExchangeState::Done)?;
                }
                Ok(())
            }
            PRESENT_PROOF_PROBLEM_REPORT => {
                if let Some(exchange) = exchange {
                    let reason = problem_report_text(message);
                    self.update_proof_exchange(&exchange.id, |e| {
                        e.state = ProofExchangeState::Abandoned;
                        e.error = Some(reason);
                    })?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn receive_proof_request(&self, connection_id: &str, message: &Message) -> Result<()> {
        if format_attachment(message, FORMAT_DCQL_REQUEST).is_none() {
            if let Some(attachment) = format_attachment(message, FORMAT_UTOPIA_PRESENTATION_REQUEST) {
                return self.receive_sd_request(connection_id, message, attachment).await;
            }
            if let Some(attachment) = format_attachment(message, FORMAT_PEX_REQUEST) {
                return self.receive_pex_request(connection_id, message, attachment).await;
            }
        }
        let thid = message.thread_id().to_string();
        let request = (|| {
            let attachment = format_attachment(message, FORMAT_DCQL_REQUEST)
                .ok_or_else(|| problem("no DCQL, Presentation Exchange or selective-disclosure request: the proof formats this wallet answers"))?;
            let request = attachment_json(attachment)?;
            let nonce = request.get("nonce").and_then(Value::as_str).ok_or_else(|| problem("the DCQL request has no nonce"))?;
            if nonce.is_empty() || !nonce.chars().all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c)) {
                return Err(problem("the DCQL request nonce is not URL safe"));
            }
            // The audience binds our presentation to this verifier: it must be the peer of the connection
            let audience = request.get("audience").and_then(Value::as_str).ok_or_else(|| problem("the DCQL request has no audience"))?;
            let audience_did = audience.strip_prefix("didcomm:").ok_or_else(|| problem("the DCQL audience must start with 'didcomm:'"))?;
            let connection = self.connection(connection_id)?;
            let is_peer = std::iter::once(&connection.their_did).chain(&connection.previous_their_dids).any(|d| same_did(d, did_of(audience_did)));
            if !is_peer || did_of(audience_did) != audience_did {
                return Err(problem(format!("the DCQL audience {audience} is not the verifier of this connection")));
            }
            DcqlQuery::parse(request.get("dcql_query").unwrap_or(&Value::Null)).map_err(|e| problem(e.to_string()))?;
            Ok(request)
        })();
        let request = match request {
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
            format: ProofFormat::Dcql,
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
        let can_answer = self.proof_request_preview(&exchange.id, &BTreeMap::new()).is_ok();
        self.emit(AgentEvent::ProofRequested { exchange, can_answer });
        Ok(())
    }

    /// Which credential would answer each Credential Query of a proof request, and which claims of it would be
    /// shared. `chosen` picks a credential (by id) for a query; otherwise the first that answers it.
    pub fn proof_request_preview(&self, exchange_id: &str, chosen: &BTreeMap<String, String>) -> Result<BTreeMap<String, SharedCredential>> {
        let exchange = self.proof_exchange(exchange_id)?;
        if exchange.format == ProofFormat::PresentationExchange {
            return self.pex_preview(&exchange, chosen);
        }
        if exchange.format == ProofFormat::SdVp {
            return self.sd_preview(&exchange, chosen);
        }
        let query = DcqlQuery::parse(&exchange.request["dcql_query"]).map_err(|e| problem(e.to_string()))?;
        self.dcql_preview(&query, chosen, false, &[])
    }

    /// `algs`: those the verifier takes a Key Binding JWT by. A credential bound to another key doesn't answer it.
    fn dcql_selection(store: &Store, query: &DcqlQuery, chosen: &BTreeMap<String, String>, mdoc: bool, algs: &[String])
        -> Result<BTreeMap<String, owt_vc::dcql::Match>> {
        let fits = |id: &Option<String>| store.data.holder_keys.iter().find(|k| Some(&k.id) == id.as_ref()).is_none_or(|k| k.key.fits(algs));
        let records: Vec<_> = store.data.credentials.iter().filter(|c| c.is_usable()).filter_map(|c| {
            let (format, vct, bound) = match &c.credential {
                StoredCredential::SdJwt(vc) if fits(&c.holder_key_id) => (SD_JWT_VC_FORMAT, &vc.vct, vc.cnf().is_some()),
                StoredCredential::Mdoc(doc) if mdoc => ("mso_mdoc", &doc.doc_type, true),
                _ => return None,
            };
            Some((c, format, vct, bound, Value::Object(c.credential.claims())))
        }).collect();
        let candidates: Vec<_> = records.iter().map(|(c, format, vct, bound, claims)| Candidate {
            id: &c.id, format, vct, claims, holder_bound: c.holder_key_id.is_some() && *bound,
        }).collect();
        query.select(&candidates, chosen).map_err(|e| problem(e.to_string()))
    }

    pub(crate) fn dcql_preview(&self, query: &DcqlQuery, chosen: &BTreeMap<String, String>, mdoc: bool, algs: &[String])
        -> Result<BTreeMap<String, SharedCredential>> {
        let store = self.store();
        let selection = Self::dcql_selection(&store, query, chosen, mdoc, algs).map_err(|error| {
            match Self::dcql_selection(&store, query, chosen, mdoc, &[]) {
                Ok(_) => problem(format!("the credential asked for is bound to a key of a kind that this verifier doesn't take: it takes {}", algs.join(", "))),
                Err(_) => error,
            }
        })?;
        Ok(selection
            .into_iter()
            .map(|(query_id, m)| {
                let vc = &store.data.credentials.iter().find(|c| c.id == m.credential_id).unwrap().credential;
                let claims = Value::Object(vc.claims());
                let paths = match vc {
                    StoredCredential::SdJwt(sd) => sd.disclosures_for(&m.disclose).into_iter().map(|i| sd.disclosure_paths[i].clone()).collect(),
                    _ => m.disclose,
                };
                let disclosed = paths.into_iter()
                    .map(|path| {
                        let value = owt_vc::path::select(&claims, &path).first().map(|(_, v)| (*v).clone()).unwrap_or(Value::Null);
                        (path, value)
                    })
                    .collect();
                (
                    query_id,
                    SharedCredential { credential_id: m.credential_id, credential_type: vc.credential_type(), issuer: vc.issuer().into(), disclosed, ..Default::default() },
                )
            })
            .collect())
    }

    /// Present the credentials that answer the request (as [`Self::proof_request_preview`] says), each with only
    /// the claims asked for and a Key Binding JWT for this verifier and nonce.
    ///
    /// With `chosen` empty, the wallet picks. Otherwise it names all that may be shared (see [`SharedCredential`]'s
    /// `credential_id`): if the answer now needs anything else, nothing is sent.
    pub async fn accept_proof_request(&self, exchange_id: &str, chosen: &BTreeMap<String, String>) -> Result<ProofExchange> {
        let exchange = self.proof_exchange(exchange_id)?;
        if exchange.state != ProofExchangeState::RequestReceived {
            return Err(problem(format!("the exchange is {:?}, not waiting on a request", exchange.state)));
        }
        if exchange.format == ProofFormat::PresentationExchange {
            return self.accept_pex_request(exchange, chosen).await;
        }
        if exchange.format == ProofFormat::SdVp {
            return self.accept_sd_request(exchange, chosen).await;
        }
        let preview = self.proof_request_preview(exchange_id, chosen)?;
        let shown = as_chosen(&preview, chosen)?;
        let query = DcqlQuery::parse(&exchange.request["dcql_query"]).map_err(|e| problem(e.to_string()))?;
        let nonce = exchange.request["nonce"].as_str().unwrap_or_default().to_string();
        let audience = exchange.request["audience"].as_str().unwrap_or_default().to_string();
        let vp_token = self.dcql_vp_token(&query, &shown, &Binding { audience: &audience, nonce: &nonce, algs: &[], transactions: &BTreeMap::new() }, None).await?;
        // The person may have declined instead of approving the signature
        if self.proof_exchange(exchange_id)?.state != exchange.state {
            return Err(problem("the request was answered meanwhile"));
        }
        let mut message = Message::new(PRESENT_PROOF_PRESENTATION, json!({})).thid(exchange.thid.clone());
        message.attachments =
            Some(vec![format_json(&uuid::Uuid::new_v4().to_string(), FORMAT_DCQL_PRESENTATION, json!({ "vp_token": vp_token }))]);
        self.send_presentation(&exchange, message, &preview).await
    }

    /// A DCQL `vp_token`: for each Credential Query, the chosen credential (`chosen` names them all) with only the claims asked for, and a
    /// Key Binding JWT when it is bound to a key of ours.
    pub(crate) async fn dcql_vp_token(&self, query: &DcqlQuery, chosen: &BTreeMap<String, String>, binding: &Binding<'_>,
        response: Option<(&str, Option<&Value>)>) -> Result<Map<String, Value>> {
        let mut vp_token = Map::new();
        for (query_id, prepared) in self.prepare_dcql(query, chosen, binding, response)? {
            let presentation = match prepared {
                Prepared::Bearer(presentation) => presentation,
                Prepared::Bound(key, unsigned) => self.sign_with(&key, unsigned).await?,
            };
            vp_token.insert(query_id, json!([presentation]));
        }
        Ok(vp_token)
    }

    fn prepare_dcql(&self, query: &DcqlQuery, chosen: &BTreeMap<String, String>, binding: &Binding<'_>,
        response: Option<(&str, Option<&Value>)>) -> Result<Vec<(String, Prepared)>> {
        let Binding { audience, nonce, algs, transactions } = *binding;
        let anchors = self.trust_anchors(crate::oid4vp::TrustUse::Issuers);
        let mut store = self.store();
        let selection = Self::dcql_selection(&store, query, chosen, response.is_some(), algs)?;
        only_chosen(selection.iter().map(|(id, m)| (id, &m.credential_id)), chosen)?;
        let mut all = Vec::new();
        let mut presented = BTreeSet::new();
        for (query_id, m) in selection {
            let record = store.data.credentials.iter().find(|c| c.id == m.credential_id).unwrap();
            let holder = record.holder_key_id.as_ref().and_then(|id| store.data.holder_keys.iter().find(|k| &k.id == id));
            let agreed = transactions.get(&query_id).map(Vec::as_slice).unwrap_or_default();
            if !agreed.is_empty() && (holder.is_none() || !matches!(record.credential, StoredCredential::SdJwt(_) | StoredCredential::Mdoc(_))) {
                return Err(problem("the credential can't sign what is agreed to with it"));
            }
            let bound = |unsigned| Prepared::Bound(holder.expect("a holder key").key.clone(), unsigned);
            let prepared = match &record.credential {
                StoredCredential::SdJwt(vc) => match holder {
                    Some(holder) => vc.prepare_presentation(&m.disclose, audience, nonce, holder.key.alg_among(algs), agreed).map(bound),
                    None => vc.present(&m.disclose, None).map(Prepared::Bearer),
                },
                StoredCredential::Mdoc(doc) => {
                    let (uri, encryption) = response.ok_or_else(|| problem("mdoc requires OpenID4VP"))?;
                    let key = &holder.ok_or_else(|| problem("missing device key"))?.key;
                    let verified = owt_vc::mdoc::VerifiedMdoc::verify(&doc.compact, &doc.doc_type, &key.public(), &anchors, now_seconds())
                        .map_err(|e| problem(e.to_string()))?;
                    let handover = owt_vc::mdoc::Handover { client_id: audience, nonce, response_uri: uri, encryption_key: encryption };
                    verified.prepare_presentation(key.alg(), &m.disclose, &handover, agreed).map(bound)
                }
                _ => unreachable!(),
            }.map_err(|e| problem(e.to_string()))?;
            all.push((query_id, prepared));
            presented.insert(m.credential_id);
        }
        // The next verifier gets another copy, whether or not this one says it got the presentation
        let mut moved_on = false;
        for record in store.data.credentials.iter_mut().filter(|c| presented.contains(&c.id) && !c.copies.is_empty()) {
            record.presented();
            moved_on = true;
        }
        if moved_on {
            store.save()?;
        }
        Ok(all)
    }

    pub async fn decline_proof_request(&self, exchange_id: &str, reason: Option<&str>) -> Result<ProofExchange> {
        let exchange = self.proof_exchange(exchange_id)?;
        let report = v1_problem_report(PRESENT_PROOF_PROBLEM_REPORT, &exchange.thid, "abandoned", reason.unwrap_or("The holder declined the request"));
        self.send(&exchange.connection_id, report).await?;
        // Terms that were not agreed to are of no use
        self.forget_declined_terms(&exchange)?;
        self.update_proof_exchange(exchange_id, |e| e.state = ProofExchangeState::Declined)
    }
}

/// A presentation: ready, or to be signed with the credential's key.
enum Prepared {
    Bearer(String),
    Bound(CredentialKey, owt_vc::signing::Unsigned<String>),
}

fn problem_report_text(message: &Message) -> String {
    let description = message.body.get("description");
    let code = description.and_then(|d| d.get("code")).and_then(Value::as_str).unwrap_or("unknown");
    let text = description.and_then(|d| d.get("en")).and_then(Value::as_str).or_else(|| message.body_str("comment")).unwrap_or("");
    format!("{code}: {text}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vc(claims: Value, sd: Vec<ClaimPath>) -> VerifiedSdJwt {
        VerifiedSdJwt {
            compact: String::new(),
            vct: "v".into(),
            iss: "did:key:z6Mk".into(),
            issuer_kid: String::new(),
            issuer_x5c: vec![],
            claims: claims.as_object().unwrap().clone(),
            disclosure_paths: sd,
        }
    }

    #[test]
    fn credential_must_match_offer() {
        let key = HolderKey { id: "k".into(), kid: Some("did:key:zH#zH".into()), jwk: None, key: Ed25519KeyPair::generate().into(), created_at: 0 };
        let offer = json!({ "credential": { "iss": "did:key:z6Mk", "vct": "v", "name": "Ann" }, "selectively_disclosable_claims": [["name"]] });
        let name = vec![owt_vc::PathElement::Key("name".into())];
        let good = vc(json!({ "iss": "did:key:z6Mk", "vct": "v", "name": "Ann", "iat": 1, "cnf": { "kid": "did:key:zH#zH" } }), vec![name.clone()]);
        check_against_offer(&good, &offer, Some(&key)).unwrap();

        let changed = vc(json!({ "iss": "did:key:z6Mk", "vct": "v", "name": "Bob", "cnf": { "kid": "did:key:zH#zH" } }), vec![name.clone()]);
        assert!(check_against_offer(&changed, &offer, Some(&key)).is_err());
        let extra = vc(json!({ "iss": "did:key:z6Mk", "vct": "v", "name": "Ann", "age": 3, "cnf": { "kid": "did:key:zH#zH" } }), vec![name.clone()]);
        assert!(check_against_offer(&extra, &offer, Some(&key)).is_err());
        let not_sd = vc(json!({ "iss": "did:key:z6Mk", "vct": "v", "name": "Ann", "cnf": { "kid": "did:key:zH#zH" } }), vec![]);
        assert!(check_against_offer(&not_sd, &offer, Some(&key)).is_err());
        let other_key = vc(json!({ "iss": "did:key:z6Mk", "vct": "v", "name": "Ann", "cnf": { "kid": "did:key:zX#zX" } }), vec![name]);
        assert!(check_against_offer(&other_key, &offer, Some(&key)).is_err());
    }
}
