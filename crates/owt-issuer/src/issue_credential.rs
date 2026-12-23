//! Issue Credential 2.0 over DIDComm v2, as issuer: SD-JWT VCs (Aries RFC 0884) and JSON-LD credentials (RFC 0593).
//!
//! An SD-JWT VC is bound to the key that signed the session's nonce. A JSON-LD credential is about the subject it was
//! offered for: that this is a DID of the holder's is for the service to know, or for the holder to say in a proposal.
//! Without a subject it is good for whoever has it.

use std::sync::Arc;

use async_trait::async_trait;
use owt_agent::error::problem;
use owt_agent::protocols::{
    v1_problem_report, FORMAT_LD_CREDENTIAL, FORMAT_LD_DETAIL, FORMAT_SD_JWT_CREDENTIAL, FORMAT_SD_JWT_OFFER, FORMAT_SD_JWT_REQUEST,
    ISSUE_CREDENTIAL_ACK, ISSUE_CREDENTIAL_ISSUE, ISSUE_CREDENTIAL_OFFER, ISSUE_CREDENTIAL_PROBLEM_REPORT, ISSUE_CREDENTIAL_PROPOSE,
    ISSUE_CREDENTIAL_REQUEST,
};
use owt_agent::storage::Stored;
use owt_agent::{Agent, AgentError, Inbound, Outcome, Protocol, Result};
use owt_didcomm::encoding::b64url_decode;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{Attachment, Message, PublicKey};
use owt_vc::ldp::{supported_proof_type, ASSERTION_METHOD};
use serde_json::{json, Map, Value};

use crate::credential::{hidden, Holder, Issuance};
use crate::kinds::{CredentialKind, Format, StatusPolicy};
use crate::session::{brief, random, Order, Session, SessionRecord, SessionState, Via};
use crate::{is_fault, Inner, Issuer};

pub(crate) struct IssueCredential(pub Arc<Inner>);

fn attach(format: &str, content: Value) -> Attachment {
    let mut attachment = Attachment::json(uuid::Uuid::new_v4().to_string(), content);
    attachment.format = Some(format.into());
    attachment
}

fn attached(message: &Message, format: &str) -> Result<Value> {
    let attachment = message.attachments.iter().flatten().find(|a| a.format.as_deref() == Some(format));
    Ok(attachment.ok_or_else(|| problem(format!("nothing attached as {format}")))?.json_data()?)
}

fn ld_detail(proof_type: &str, credential: &Value) -> Value {
    json!({ "credential": credential, "options": { "proofType": proof_type, "proofPurpose": ASSERTION_METHOD } })
}

impl Issuer {
    /// Offer the peer of a connection a credential: an SD-JWT VC, or a JSON-LD credential with an `Ed25519Signature2018` or
    /// `Ed25519Signature2020` proof. `comment` is for the holder to read.
    pub async fn offer_by_didcomm(&self, connection_id: &str, order: Order, comment: Option<&str>) -> Result<Session> {
        let (session, message) = self.didcomm_offer(connection_id, order, comment).await?;
        self.send_offer(connection_id, &session, message).await?;
        Ok(session)
    }

    /// As [`Self::offer_by_didcomm`], but leaves it to the caller to send the offer: as the reply to a message, say, where
    /// the peer can't be reached otherwise.
    pub async fn didcomm_offer(&self, connection_id: &str, order: Order, comment: Option<&str>) -> Result<(Session, Message)> {
        self.agent.connection(connection_id).await?;
        let thread = uuid::Uuid::new_v4().to_string();
        let via = Via::DidComm { connection_id: connection_id.into(), thread, nonce: random() };
        let record = SessionRecord::new(vec![order], via, SessionState::Offered, self.inner.config.lifetime);
        self.make_offer(Stored::new(record), false, comment).await
    }

    /// Offer what a peer proposed ([`SessionState::Proposed`]), with the claims of `order`: those of the proposal, or as
    /// much of them as is right. They must be about the proposal's subject, that alone is known to be the peer's.
    pub async fn offer_as_proposed(&self, id: &str, order: Order, comment: Option<&str>) -> Result<Session> {
        let mut stored: Stored<SessionRecord> =
            self.agent.storage().load(id).await?.ok_or_else(|| AgentError::NotFound(format!("issuance session {id}")))?;
        let SessionState::Proposed { credential } = &stored.value.state else { return Err(problem("this session is not a proposal")) };
        if stored.value.is_over() {
            return Err(problem("this proposal has expired"));
        }
        let subject = |credential: &Value| credential.pointer("/credentialSubject/id").cloned();
        let ours = subject(order.given()?);
        if ours.is_none() || ours != subject(credential) {
            return Err(problem("the credential is not about the subject of the proposal"));
        }
        stored.value.lines = vec![order.into()];
        stored.value.state = SessionState::Offered;
        stored.value.expires_at = now_seconds() + self.inner.config.lifetime.as_secs();
        let Via::DidComm { connection_id, .. } = stored.value.via.clone() else { return Err(problem("not made over DIDComm")) };
        let (session, message) = self.make_offer(stored, true, comment).await?;
        self.send_offer(&connection_id, &session, message).await?;
        Ok(session)
    }

    /// Take an offer back, or turn a proposal down, if no credential was asked for yet; or don't issue what was deferred. A
    /// peer on a connection is told, and so is a wallet that comes back for a deferred credential.
    pub async fn withdraw(&self, id: &str, reason: &str) -> Result<Session> {
        let withdraw = |record: &mut SessionRecord| {
            let may = match record.state {
                SessionState::Proposed { .. } | SessionState::Offered => record.lines.iter().all(|line| !line.taken),
                // What else was offered may have been issued
                SessionState::Deferred => true,
                _ => false,
            };
            if !may {
                return Err(problem("it is too late to withdraw this offer"));
            }
            record.state = SessionState::Failed { reason: reason.into() };
            record.forget_claims();
            Ok(())
        };
        let record = self.inner.change(&self.agent, id, withdraw).await?.0;
        if let Via::DidComm { connection_id, thread, .. } = &record.via {
            self.agent.send(connection_id, v1_problem_report(ISSUE_CREDENTIAL_PROBLEM_REPORT, thread, "issuance-abandoned", reason)).await?;
        }
        Ok(record.session())
    }

    async fn send_offer(&self, connection_id: &str, session: &Session, message: Message) -> Result<()> {
        let sent = self.agent.send(connection_id, message).await;
        if let Err(error) = &sent {
            self.inner.end(&self.agent, &session.id, SessionState::Failed { reason: format!("could not send the offer: {error}") }).await?;
        }
        sent
    }

    /// Store a session of one order with its offer. If the peer `proposed` it, theirs is the thread.
    async fn make_offer(&self, session: Stored<SessionRecord>, proposed: bool, comment: Option<&str>) -> Result<(Session, Message)> {
        let (inner, now) = (&self.inner, now_seconds());
        let order = session.value.lines[0].order.clone();
        let Via::DidComm { thread, nonce, .. } = session.value.via.clone() else { return Err(problem("not made over DIDComm")) };
        let kind = inner.kind(&order.kind)?;
        let claims = order.given()?;
        inner.check_claims(kind, claims)?;
        let attachment = match &kind.format {
            Format::SdJwt { disclosable, .. } => {
                let offer = sd_jwt_offer(kind, disclosable, inner.sd_jwt_claims(kind, claims, now)?, claims, &nonce)?;
                self.agent.storage().commit(vec![session.put()?]).await?;
                attach(FORMAT_SD_JWT_OFFER, offer)
            }
            Format::JsonLd { proof_type, .. } if supported_proof_type(proof_type) => {
                // The holder is to get exactly what was offered: so its status list entries are taken now
                let offered = std::sync::Mutex::new(Value::Null);
                let make = |mut copies: Vec<Vec<crate::lists::Place>>| {
                    let places = copies.remove(0);
                    let made = inner.complete(kind, claims, None, &places, now);
                    async move { Ok((made?, Issuance::new(kind, places.into_iter().map(|place| place.entry).collect()))) }
                };
                let record = |(credential, issuance): &(Value, Issuance)| {
                    let mut session = session.clone();
                    session.value.lines[0].order.claims = Some(credential.clone());
                    session.value.lines[0].issuances = vec![issuance.id.clone()];
                    *offered.lock().unwrap() = credential.clone();
                    Ok(vec![session.put()?, Stored::new(issuance.clone()).put()?])
                };
                inner.with_entries(&self.agent, kind, 1, make, record).await?;
                attach(FORMAT_LD_DETAIL, ld_detail(proof_type, &offered.into_inner().unwrap()))
            }
            _ => return Err(problem(format!("'{}' can't be issued over DIDComm", kind.id))),
        };
        let mut body = json!({ "will_confirm": true });
        if let Some(comment) = comment {
            body["comment"] = json!(comment);
        }
        let mut message = Message::new(ISSUE_CREDENTIAL_OFFER, body).expires_time(session.value.expires_at).attach(attachment);
        match proposed {
            true => message = message.thid(thread),
            // The offer starts the thread
            false => message.id = thread,
        }
        Ok((session.value.session(), message))
    }
}

fn sd_jwt_offer(kind: &CredentialKind, disclosable: &crate::Disclosable, mut claims: Map<String, Value>, given: &Value, nonce: &str) -> Result<Value> {
    let hidden = hidden(disclosable, &claims)?;
    // These are set anew when it is issued
    claims.remove("iat");
    if given.get("exp").is_none() {
        claims.remove("exp");
    }
    if kind.status != StatusPolicy::None {
        claims.insert("status".into(), json!({ "status_list": {} }));
    }
    Ok(json!({
        "credential": claims,
        "binding_required": true,
        "binding_method": { "didcomm_signed_attachment": {
            "algs_supported": ["EdDSA", "ES256"], "did_methods_supported": ["key"], "jwk_supported": true, "nonce": nonce,
        } },
        "selectively_disclosable_claims": hidden,
    }))
}

/// The holder of the key that signed our nonce (RFC 0884, `didcomm_signed_attachment`).
fn bound_holder(message: &Message, nonce: &str) -> Result<Holder> {
    let request = attached(message, FORMAT_SD_JWT_REQUEST)?;
    let id = request.pointer("/binding_proof/didcomm_signed_attachment/attachment_id").and_then(Value::as_str);
    let proof = id.and_then(|id| message.attachment(id)).ok_or_else(|| problem("the request has no binding proof"))?;
    let text = |pointer: &str| proof.data.pointer(pointer).and_then(Value::as_str).ok_or_else(|| problem("the binding proof is not a signed attachment"));
    let (payload, protected, signature) = (text("/base64")?, text("/jws/protected")?, text("/jws/signature")?);
    let json = |part: &str| -> Result<Map<String, Value>> { serde_json::from_slice(&b64url_decode(part)?).map_err(|_| problem("the binding proof is not JSON")) };
    let header = json(protected)?;
    let holder = holder_named(&header)?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or_default();
    holder.public().verify(alg, format!("{protected}.{payload}").as_bytes(), &b64url_decode(signature)?)?;
    if json(payload)?.get("nonce").and_then(Value::as_str) != Some(nonce) {
        return Err(problem("the binding proof is not for this offer"));
    }
    Ok(holder)
}

/// Whose signature a JOSE header says it is: a key's, by its did:key URL or as a JWK.
pub(crate) fn holder_named(header: &Map<String, Value>) -> Result<Holder> {
    match (header.get("kid").and_then(Value::as_str), header.get("jwk")) {
        (Some(kid), None) => Holder::did(kid),
        (None, Some(jwk)) if jwk.get("d").is_none() => Ok(Holder::key(PublicKey::from_jwk(jwk)?)),
        _ => Err(problem("the proof names its key neither by a DID URL nor as a public JWK")),
    }
}

impl IssueCredential {
    /// The session that a message on a connection belongs to.
    async fn session(&self, agent: &Agent, connection_id: &str, message: &Message) -> Result<Option<SessionRecord>> {
        let tags = vec![("thread", format!("{connection_id} {}", message.thread_id()))];
        Ok(agent.storage().select::<SessionRecord>(&tags).await?.into_iter().next().map(|stored| stored.value))
    }

    async fn propose(&self, agent: &Agent, connection_id: &str, message: &Message) -> Result<Outcome> {
        // Only of JSON-LD, whose holder has to say what DID it is to be about
        let Ok(detail) = attached(message, FORMAT_LD_DETAIL) else { return Ok(Outcome::NotMine) };
        let credential = detail.get("credential").filter(|c| c.pointer("/credentialSubject/id").is_some_and(Value::is_string));
        let Some(credential) = credential else { return Ok(Outcome::NotMine) };
        if self.session(agent, connection_id, message).await?.is_some() {
            return Ok(Outcome::Done);
        }
        let via = Via::DidComm { connection_id: connection_id.into(), thread: message.thread_id().into(), nonce: random() };
        let record = SessionRecord::new(vec![], via, SessionState::Proposed { credential: credential.clone() }, self.0.config.lifetime);
        let session = record.session();
        agent.storage().insert(record).await?;
        let _ = self.0.events.send(session);
        Ok(Outcome::Done)
    }

    /// Issue what a request asks for. The session is taken by then.
    async fn issue(&self, agent: &Agent, record: &SessionRecord, holder: Option<&Holder>) -> Result<Message> {
        let line = &record.lines[0];
        let kind = self.0.kind(&line.order.kind)?;
        let attachment = if let Some(holder) = holder {
            let issued = self.0.issue_line(agent, record, 0, std::slice::from_ref(holder)).await?;
            attach(FORMAT_SD_JWT_CREDENTIAL, json!({ "credential": issued[0].credential }))
        } else {
            let unsigned = self.0.prepare_ld(kind, line.order.given()?, now_seconds())?;
            let credential = self.0.sign(agent, &kind.signer, unsigned).await?;
            let id = line.issuances.first().map(String::as_str).unwrap_or_default();
            let issuance = agent.storage().update::<Issuance>(id, |issuance| issuance.issued(&credential)).await?;
            self.0.issued(agent, &record.id, 0, vec![issuance.id]).await?;
            attach(FORMAT_LD_CREDENTIAL, credential)
        };
        Ok(Message::new(ISSUE_CREDENTIAL_ISSUE, json!({})).attach(attachment))
    }

    async fn request(&self, agent: &Agent, connection_id: &str, message: &Message) -> Result<Outcome> {
        let refuse = |reason: &str| {
            Outcome::Reply(Box::new(v1_problem_report(ISSUE_CREDENTIAL_PROBLEM_REPORT, message.thread_id(), "issuance-abandoned", reason)))
        };
        let Some(record) = self.session(agent, connection_id, message).await? else {
            return Ok(refuse("this answers no offer of ours"));
        };
        match record.session().state {
            SessionState::Offered => {}
            // Delivered again: what is on its way needs no refusal
            SessionState::Issuing | SessionState::Issued | SessionState::Accepted => return Ok(Outcome::Done),
            _ => return Ok(refuse("this offer no longer stands")),
        }
        let Via::DidComm { nonce, .. } = &record.via else { return Ok(Outcome::NotMine) };
        let checked = match &self.0.kind(&record.lines[0].order.kind)?.format {
            Format::JsonLd { proof_type, .. } => attached(message, FORMAT_LD_DETAIL).and_then(|detail| {
                if detail.get("credential") == record.lines[0].order.claims.as_ref() && detail["options"]["proofType"] == json!(proof_type) {
                    Ok(None)
                } else {
                    Err(problem("the credential asked for is not the one offered"))
                }
            }),
            _ => bound_holder(message, nonce).map(Some),
        };
        let holder = match checked {
            Ok(holder) => holder,
            Err(error) => {
                let reason = error.to_string();
                self.0.end(agent, &record.id, SessionState::Failed { reason: brief(&reason) }).await?;
                return Ok(refuse(&reason));
            }
        };
        let record = match self.0.take(agent, &record.id, 0, &[]).await {
            Ok((record, _)) => record,
            // Another copy of this request got it
            Err(AgentError::Protocol(_)) => return Ok(Outcome::Done),
            Err(error) => return Err(error),
        };
        match self.issue(agent, &record, holder.as_ref()).await {
            Ok(issue) => Ok(Outcome::Reply(Box::new(issue.thid(message.thread_id())))),
            Err(error) => {
                tracing::error!(session = record.id, %error, "could not issue a credential");
                let reason = error.to_string();
                self.0.end(agent, &record.id, SessionState::Failed { reason: brief(&reason) }).await?;
                Ok(refuse(if is_fault(&error) { "the credential can't be issued now" } else { &reason }))
            }
        }
    }
}

#[async_trait]
impl Protocol for IssueCredential {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/issue-credential/2.0"]
    }

    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        match message.type_.as_str() {
            ISSUE_CREDENTIAL_PROPOSE => self.propose(agent, connection_id, message).await,
            ISSUE_CREDENTIAL_REQUEST => self.request(agent, connection_id, message).await,
            ISSUE_CREDENTIAL_ACK | ISSUE_CREDENTIAL_PROBLEM_REPORT => {
                let Some(record) = self.session(agent, connection_id, message).await? else { return Ok(Outcome::NotMine) };
                let acknowledged = message.type_ == ISSUE_CREDENTIAL_ACK;
                let description = message.body.get("description");
                let reason = description.and_then(|d| d.get("en")).or_else(|| message.body.get("comment")).and_then(Value::as_str).unwrap_or("declined");
                let answer = |record: &mut SessionRecord| {
                    record.state = match (&record.state, acknowledged) {
                        (SessionState::Issued, true) => SessionState::Accepted,
                        (SessionState::Proposed { .. } | SessionState::Offered | SessionState::Issued, false) => SessionState::Declined { reason: brief(reason) },
                        // Too early or too late to matter
                        (state, _) => state.clone(),
                    };
                    Ok(())
                };
                self.0.change(agent, &record.id, answer).await?;
                Ok(Outcome::Done)
            }
            _ => Ok(Outcome::NotMine),
        }
    }
}
