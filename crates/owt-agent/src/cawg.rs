//! CAWG Certificate Enrollment 1.0, as the applicant: get an X.509 certificate for a signing key the wallet makes
//! and keeps, renew it, and revoke it, over DIDComm v2 with a CA such as ca-example-cawg.
//!
//! The certificate (an Ed25519 leaf with EKU documentSigning and the person's email as rfc822Name) is what CAWG
//! identity assertions (`cawg.x509.cose`) in C2PA manifests are signed with.
//!
//! An exchange runs on a WebSocket to the CA, which stays open: the CA sends `status` and `issue` on it, minutes
//! later if the person confirms the key on the CA's website. Each enrollment, renewal or revocation needs a fresh
//! invitation (the CA's invitations are good for one wallet DID), and a connection of its own with a DID that has
//! no service endpoint.
//!
//! ```text
//! wallet → request     (pthid = invitation id; the CSR)
//! CA     → challenge   (nonce, method: enrollment | email-code | renewal)
//! wallet → response    (nonce [, code]; proof by the key [, prior-proof by the old one])
//! CA     → status      (enrollment: the fingerprint to compare on the CA's site)
//! CA     → issue       (the chain)
//! wallet → ack         (after checking the chain) or a chain-mismatch problem report
//! ```
//!
//! The chain must lead to a certificate trusted for [`TrustUse::Signing`]: a CA's word for its own root is not
//! enough.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use owt_didcomm::did::key::{did_key, did_key_url};
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::{now_seconds, Attachment};
use owt_didcomm::{Ed25519KeyPair, Message, PublicKey};
use owt_vc::x509::{parse_pem_chain, verify_chain};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::agent::{Agent, AgentEvent, OutOfBandInvitation};
use crate::error::{AgentError, Result};
use crate::oid4vp::TrustUse;
use crate::store::{Connection, ConnectionRole, ConnectionState};
use crate::transport::is_websocket;

pub const PIURI: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0";
pub const REQUEST: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/request";
pub const CHALLENGE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/challenge";
pub const RESPONSE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/response";
pub const STATUS: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/status";
pub const ISSUE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/issue";
pub const ACK: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/ack";
pub const REVOKE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/revoke";
/// What a proof attachment's JWS signs.
pub const PROOF_STATEMENT: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/proof";
/// The goal code of a CA's invitation.
pub const GOAL_CODE: &str = "cawg.cert-enroll";
/// id-kp-documentSigning.
pub const DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";

const PROOF: &str = "proof";
const PRIOR_PROOF: &str = "prior-proof";
/// A wrong email code: the wallet may send another response.
const WRONG_CODE: &str = "e.m.msg.cawg-cert-enroll.proofing-failed";
const CHAIN_MISMATCH: &str = "e.p.msg.cawg-cert-enroll.chain-mismatch";

pub fn is_cawg(r#type: &str) -> bool {
    r#type.strip_prefix(PIURI).is_some_and(|rest| rest.starts_with('/'))
}

/// Where an enrollment is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnrollmentState {
    /// Waiting for the CA.
    Requested,
    /// The CA emailed a code: [`Agent::submit_enrollment_code`].
    CodeNeeded,
    /// The person confirms on the CA's website that its fingerprint is [`Enrollment::fingerprint`].
    ConfirmOnSite,
    Issued,
    Failed,
}

impl EnrollmentState {
    fn is_open(self) -> bool {
        matches!(self, Self::Requested | Self::CodeNeeded | Self::ConfirmOnSite)
    }
}

/// A certificate the CA issued for an enrollment's key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SigningCertificate {
    pub serial: String,
    /// Leaf first, then the CA's chain.
    pub chain_pem: String,
    pub subject: String,
    pub email: String,
    pub not_after: u64,
    /// The certificate policy naming how the CA checked the identity.
    pub assurance: Option<String>,
    /// The trusted certificate the chain leads to: subject and base64url SHA-256 of its DER.
    pub trusted_via: String,
    pub root_sha256: String,
    /// Why it no longer stands, if it doesn't: `superseded` by a renewal, or the reason we revoked it with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<String>,
}

/// One enrollment (or renewal): its key, where the exchange is, and the certificate it got.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Enrollment {
    /// The id of our request: the exchange's thread.
    pub id: String,
    pub connection_id: String,
    pub invitation_id: String,
    /// The CA's WebSocket.
    pub uri: String,
    /// The invitation's goal, as the CA names itself.
    pub ca: Option<String>,
    pub email: String,
    /// The key to certify (Ed25519). Never leaves the wallet.
    pub key: Ed25519KeyPair,
    /// The enrollment whose certificate this renews.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renews: Option<String>,
    pub state: EnrollmentState,
    pub method: Option<String>,
    pub nonce: Option<String>,
    /// Where the CA sent the code (email-code).
    pub sent_to: Option<String>,
    /// Why the CA refused the last code.
    pub retry: Option<String>,
    pub error: Option<String>,
    pub certificate: Option<SigningCertificate>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl Enrollment {
    pub fn key_did(&self) -> String {
        did_key(&self.key.public())
    }

    /// What the CA's site shows to compare: the 8 characters after `did:key:z6Mk`.
    pub fn fingerprint(&self) -> String {
        self.key_did().trim_start_matches("did:key:z6Mk").chars().take(8).collect()
    }

    /// For the app: everything but the key.
    pub fn public(&self) -> Value {
        json!({
            "id": self.id,
            "connection_id": self.connection_id,
            "ca": self.ca,
            "email": self.email,
            "key": self.key_did(),
            "fingerprint": self.fingerprint(),
            "renews": self.renews,
            "state": self.state,
            "method": self.method,
            "sent_to": self.sent_to,
            "retry": self.retry,
            "error": self.error,
            "certificate": self.certificate,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

fn problem(message: impl Into<String>) -> AgentError {
    AgentError::Protocol(message.into())
}

fn jcs(value: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| problem(format!("JCS: {e}")))
}

fn digest(value: &Value) -> Result<String> {
    Ok(b64url_encode(Sha256::digest(jcs(value)?)))
}

/// What a proof signs: the message's addressing and thread, and digests of its body and other attachments.
#[cfg(test)]
fn statement(message: &Message) -> Result<Value> {
    statement_of(message, PROOF_STATEMENT)
}

pub(crate) fn statement_of(message: &Message, statement_type: &str) -> Result<Value> {
    let mut attachments = Map::new();
    for (n, a) in message.attachments.iter().flatten().enumerate() {
        if matches!(a.id.as_deref(), Some(PROOF | PRIOR_PROOF)) {
            continue;
        }
        attachments.insert(a.id.clone().unwrap_or_else(|| format!("#{n}")), json!(digest(&a.data)?));
    }
    Ok(json!({
        "type": statement_type,
        "message": { "id": message.id, "type": message.type_, "thid": message.thid, "from": message.from, "to": message.to },
        "body_sha256": digest(&message.body)?,
        "attachments_sha256": attachments,
    }))
}

/// Add a proof attachment per `(id, key)`: a detached EdDSA JWS by the key, named by its did:key, over the JCS of
/// the statement. `from` and `to` must be set: they are signed.
fn attach_proofs(message: &mut Message, proofs: &[(&str, &Ed25519KeyPair)]) -> Result<()> {
    attach_typed_proofs(message, PROOF_STATEMENT, proofs)
}

/// [`attach_proofs`] with another protocol's statement type (CAWG Sign-off has its own).
pub(crate) fn attach_typed_proofs(message: &mut Message, statement_type: &str, proofs: &[(&str, &Ed25519KeyPair)]) -> Result<()> {
    let statement = statement_of(message, statement_type)?;
    let payload = b64url_encode(jcs(&statement)?);
    for (id, key) in proofs {
        let header = b64url_encode(json!({ "alg": "EdDSA", "kid": did_key_url(&key.public()) }).to_string());
        let signature = b64url_encode(key.sign(format!("{header}.{payload}").as_bytes()));
        let mut attachment = Attachment::json(*id, statement.clone());
        attachment.data["jws"] = json!(format!("{header}..{signature}"));
        attachment.description = Some("did:key signature over this message".into());
        message.attachments.get_or_insert_with(Vec::new).push(attachment);
    }
    Ok(())
}

fn attachment_text(message: &Message, id: &str) -> Option<String> {
    let data = &message.attachments.iter().flatten().find(|a| a.id.as_deref() == Some(id))?.data;
    if let Some(b64) = data.get("base64").and_then(Value::as_str) {
        return String::from_utf8(STANDARD.decode(b64).ok()?).ok();
    }
    data.get("json").and_then(Value::as_str).map(str::to_string)
}

impl Agent {
    pub fn enrollments(&self) -> Vec<Enrollment> {
        let mut store = self.store();
        // An open exchange whose socket is gone (the app restarted) can't finish
        let live = self.inner.websocket_only.lock().unwrap().clone();
        let mut changed = false;
        for e in store.data.enrollments.iter_mut().filter(|e| e.state.is_open() && !live.contains(&e.connection_id)) {
            e.state = EnrollmentState::Failed;
            e.error = Some("interrupted: start again with a new invitation".into());
            changed = true;
        }
        if changed {
            let _ = store.save();
        }
        store.data.enrollments.clone()
    }

    pub fn enrollment(&self, id: &str) -> Result<Enrollment> {
        self.enrollments().into_iter().find(|e| e.id == id).ok_or_else(|| AgentError::NotFound(format!("enrollment {id}")))
    }

    /// Ask the CA of `invitation` for a certificate for a new key of ours, for `email` (for a web enrollment, the
    /// address verified on the CA's site). With `renews`, the enrollment whose certificate this renews: the CA
    /// then checks no identity again, and the old certificate is superseded. Follow it with
    /// [`AgentEvent::EnrollmentUpdated`].
    pub async fn enroll_certificate(&self, invitation: &str, email: &str, renews: Option<&str>) -> Result<Enrollment> {
        let email = email.trim();
        if email.is_empty() || !email.contains('@') || email.contains(char::is_whitespace) {
            return Err(problem(format!("{email:?} is not an email address")));
        }
        if self.trust_anchors(TrustUse::Signing).is_empty() {
            return Err(problem(
                "no certificate authority is trusted for signing certificates: add the CA's root certificate (e.g. its /ca.pem) under Settings → Trusted certificates, for signing certificates",
            ));
        }
        let prior = match renews {
            Some(id) => {
                let old = self.enrollment(id)?;
                let serial = match &old.certificate {
                    Some(c) if c.revoked.is_none() => c.serial.clone(),
                    _ => return Err(problem("that enrollment has no certificate in force to renew")),
                };
                Some((old, serial))
            }
            None => None,
        };
        let invitation = OutOfBandInvitation::parse(invitation)?;
        let key = Ed25519KeyPair::generate();
        let key_did = did_key(&key.public());
        let public: [u8; 32] = key.public().bytes().try_into().map_err(|_| problem("Ed25519 key"))?;
        let csr = owt_vc::x509::ed25519_csr(&public, &format!("mailto:{email}"), |info| key.sign(info).to_vec());

        let mut body = json!({
            "profile": "participant",
            "identifier": format!("mailto:{email}"),
            "key": key_did,
            "proofing": ["enrollment", "email-code"],
        });
        if let Some((_, serial)) = &prior {
            body["renews"] = json!(serial);
        }
        let mut request = Message::new(REQUEST, body).pthid(invitation.id.clone());
        request.attachments = Some(vec![Attachment {
            id: Some("csr".into()),
            description: None,
            filename: None,
            media_type: Some("application/pkcs10".into()),
            format: None,
            data: json!({ "base64": STANDARD.encode(csr) }),
            extra: Map::new(),
        }]);

        let (connection, uri) = self.connect_over_websocket(&invitation, &[GOAL_CODE])?;
        let now = now_seconds();
        let enrollment = Enrollment {
            id: request.id.clone(),
            connection_id: connection.id.clone(),
            invitation_id: invitation.id.clone(),
            uri,
            ca: invitation.goal.clone(),
            email: email.to_string(),
            key,
            renews: prior.map(|(old, _)| old.id),
            state: EnrollmentState::Requested,
            method: None,
            nonce: None,
            sent_to: None,
            retry: None,
            error: None,
            certificate: None,
            created_at: now,
            updated_at: now,
        };
        {
            let mut store = self.store();
            store.data.enrollments.push(enrollment.clone());
            store.save()?;
        }
        if let Err(error) = self.send(&connection.id, request).await {
            self.fail_enrollment(&enrollment.id, &error.to_string());
            return Err(error);
        }
        self.emit(AgentEvent::EnrollmentUpdated { enrollment: enrollment.public() });
        Ok(enrollment)
    }

    /// Answer an email-code challenge with the code the CA sent.
    pub async fn submit_enrollment_code(&self, id: &str, code: &str) -> Result<Enrollment> {
        let code = code.trim();
        if code.is_empty() {
            return Err(problem("enter the code from the email"));
        }
        let enrollment = self.enrollment(id)?;
        if enrollment.state != EnrollmentState::CodeNeeded {
            return Err(problem("this enrollment is not waiting for a code"));
        }
        self.update_enrollment(id, |e| {
            e.state = EnrollmentState::Requested;
            e.retry = None;
        });
        if let Err(error) = self.send_response(&enrollment, Some(code)).await {
            self.fail_enrollment(id, &error.to_string());
            return Err(error);
        }
        self.enrollment(id)
    }

    /// Revoke the certificate of an enrollment, with a fresh invitation of its CA. Signed by the certificate's key.
    pub async fn revoke_certificate(&self, id: &str, invitation: &str, reason: &str) -> Result<Enrollment> {
        let enrollment = self.enrollment(id)?;
        let serial = match &enrollment.certificate {
            Some(c) if c.revoked.is_none() => c.serial.clone(),
            _ => return Err(problem("that enrollment has no certificate in force")),
        };
        let invitation = OutOfBandInvitation::parse(invitation)?;
        let (connection, _) = self.connect_over_websocket(&invitation, &[GOAL_CODE])?;
        let mut revoke = Message::new(REVOKE, json!({ "serial": serial, "reason": reason })).pthid(invitation.id.clone());
        self.address(&connection.id, &mut revoke)?;
        attach_proofs(&mut revoke, &[(PROOF, &enrollment.key)])?;
        let reply = self.send_and_wait(&connection.id, revoke).await;
        self.inner.websocket_only.lock().unwrap().remove(&connection.id);
        let reply = reply?;
        if reply.type_ != ACK || reply.body.get("status").and_then(Value::as_str) != Some("revoked") {
            return Err(problem(format!("the CA did not revoke it: {}", report_text(&reply))));
        }
        self.update_enrollment(id, |e| {
            if let Some(c) = e.certificate.as_mut() {
                c.revoked = Some(reason.to_string());
            }
        });
        self.enrollment(id)
    }

    /// A connection to the inviter, on its WebSocket only, from a new DID of ours without an endpoint. The
    /// invitation's goal code must be one of `goal_codes`.
    pub(crate) fn connect_over_websocket(&self, invitation: &OutOfBandInvitation, goal_codes: &[&str]) -> Result<(Connection, String)> {
        if !invitation.goal_code.as_deref().is_some_and(|g| goal_codes.contains(&g)) {
            return Err(AgentError::Invitation(format!("expected an invitation with goal code {}, not {:?}", goal_codes.join(" or "), invitation.goal_code)));
        }
        let doc = owt_didcomm::did::resolve_local(&invitation.from)?;
        let uri = doc
            .didcomm_v2_services()
            .into_iter()
            .map(|s| s.uri.clone())
            .find(|uri| is_websocket(uri))
            .ok_or_else(|| AgentError::Invitation("the inviter has no WebSocket endpoint".into()))?;
        let connection = {
            let mut store = self.store();
            let own = self.create_did_with_service(&mut store, None)?;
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
        self.inner.websocket_only.lock().unwrap().insert(connection.id.clone());
        self.emit(AgentEvent::ConnectionCreated { connection: connection.clone() });
        Ok((connection, uri))
    }

    /// Set `from` and `to` as `send` will, so a proof can sign them.
    pub(crate) fn address(&self, connection_id: &str, message: &mut Message) -> Result<()> {
        let store = self.store();
        let connection = store.connection(connection_id)?;
        let own = store.own_did(&connection.our_did).ok_or_else(|| AgentError::NotFound(format!("our DID {}", connection.our_did)))?;
        message.from = Some(own.did.clone());
        message.to = Some(vec![connection.their_did.clone()]);
        Ok(())
    }

    async fn send_response(&self, enrollment: &Enrollment, code: Option<&str>) -> Result<()> {
        let nonce = enrollment.nonce.clone().ok_or_else(|| problem("no challenge yet"))?;
        let mut body = json!({ "nonce": nonce });
        if let Some(code) = code {
            body["code"] = json!(code);
        }
        let mut response = Message::new(RESPONSE, body).thid(enrollment.id.clone());
        self.address(&enrollment.connection_id, &mut response)?;
        let old = match &enrollment.renews {
            Some(id) => Some(self.enrollment(id)?.key),
            None => None,
        };
        let mut proofs = vec![(PROOF, &enrollment.key)];
        if let Some(old) = &old {
            proofs.push((PRIOR_PROOF, old));
        }
        attach_proofs(&mut response, &proofs)?;
        self.send(&enrollment.connection_id, response).await
    }

    fn update_enrollment(&self, id: &str, change: impl FnOnce(&mut Enrollment)) -> Option<Enrollment> {
        let updated = {
            let mut store = self.store();
            let e = store.data.enrollments.iter_mut().find(|e| e.id == id)?;
            change(e);
            e.updated_at = now_seconds();
            let updated = e.clone();
            if let Err(error) = store.save() {
                tracing::warn!(%error, "could not save an enrollment");
            }
            updated
        };
        if !updated.state.is_open() {
            self.inner.websocket_only.lock().unwrap().remove(&updated.connection_id);
        }
        self.emit(AgentEvent::EnrollmentUpdated { enrollment: updated.public() });
        Some(updated)
    }

    fn fail_enrollment(&self, id: &str, error: &str) {
        self.update_enrollment(id, |e| {
            e.state = EnrollmentState::Failed;
            e.error = Some(error.to_string());
        });
    }

    /// Whether messages on this connection go only over the peer's WebSocket: an open exchange, or a delegation
    /// we granted (whose notices and revocations come on the requester's socket).
    pub(crate) fn websocket_only(&self, store: &crate::store::Store, connection_id: &str) -> bool {
        self.inner.websocket_only.lock().unwrap().contains(connection_id) || store.data.grants.iter().any(|g| g.connection_id == connection_id)
    }

    /// The socket to `uri` closed: open exchanges over it can't finish.
    pub(crate) fn enrollment_socket_closed(&self, uri: &str) {
        let open: Vec<String> = self.store().data.enrollments.iter().filter(|e| e.state.is_open() && e.uri == uri).map(|e| e.id.clone()).collect();
        for id in open {
            self.fail_enrollment(&id, "the connection to the CA closed: start again with a new invitation");
        }
    }

    /// A CAWG enrollment message, or a problem report on an enrollment's thread.
    pub(crate) async fn handle_enrollment_message(&self, connection_id: &str, message: &Message) -> Result<bool> {
        let thread = message.thid.as_deref().or(message.pthid.as_deref());
        let Some(enrollment) = self
            .store()
            .data
            .enrollments
            .iter()
            .find(|e| e.connection_id == connection_id && thread == Some(e.id.as_str()))
            .cloned()
        else {
            return Ok(false);
        };
        if !enrollment.state.is_open() {
            return Ok(true);
        }
        let id = enrollment.id.as_str();
        match message.type_.as_str() {
            CHALLENGE => {
                let nonce = message.body_str("nonce").map(str::to_string);
                let method = message.body_str("method").unwrap_or_default().to_string();
                let Some(nonce) = nonce else {
                    self.fail_enrollment(id, "the CA's challenge has no nonce");
                    return Ok(true);
                };
                let updated = self.update_enrollment(id, |e| {
                    e.nonce = Some(nonce);
                    e.method = Some(method.clone());
                    e.sent_to = message.body_str("sent_to").map(str::to_string);
                    if method == "email-code" {
                        e.state = EnrollmentState::CodeNeeded;
                    }
                });
                if method != "email-code" {
                    if let Some(updated) = updated {
                        if let Err(error) = self.send_response(&updated, None).await {
                            self.fail_enrollment(id, &error.to_string());
                        }
                    }
                }
            }
            STATUS => {
                let theirs = message.body_str("fingerprint").unwrap_or_default().to_string();
                if !theirs.is_empty() && theirs != enrollment.fingerprint() {
                    self.fail_enrollment(id, &format!("the CA shows fingerprint {theirs}, but this key's is {}", enrollment.fingerprint()));
                } else {
                    self.update_enrollment(id, |e| e.state = EnrollmentState::ConfirmOnSite);
                }
            }
            ISSUE => self.take_certificate(&enrollment, message).await?,
            crate::protocols::PROBLEM_REPORT => {
                let code = message.body_str("code").unwrap_or_default();
                let text = report_text(message);
                if code == WRONG_CODE {
                    self.update_enrollment(id, |e| {
                        e.state = EnrollmentState::CodeNeeded;
                        e.retry = Some(text);
                    });
                } else {
                    self.fail_enrollment(id, &text);
                }
            }
            other => tracing::debug!(r#type = other, "ignoring an enrollment message"),
        }
        Ok(true)
    }

    /// Check the issued chain; ack it, or report the mismatch (the CA then revokes it).
    async fn take_certificate(&self, enrollment: &Enrollment, issue: &Message) -> Result<()> {
        let serial = issue.body_str("serial").unwrap_or_default().to_string();
        let checked = attachment_text(issue, "chain")
            .ok_or_else(|| problem("the issue message has no chain"))
            .and_then(|pem| self.check_chain(enrollment, &pem, &serial));
        match checked {
            Ok(mut certificate) => {
                certificate.assurance = issue.body_str("assurance").map(str::to_string);
                let ack = Message::new(ACK, json!({ "serial": serial })).thid(enrollment.id.clone());
                if let Err(error) = self.send(&enrollment.connection_id, ack).await {
                    self.fail_enrollment(&enrollment.id, &format!("could not acknowledge the certificate: {error}"));
                    return Ok(());
                }
                if let Some(old) = &enrollment.renews {
                    self.update_enrollment(old, |e| {
                        if let Some(c) = e.certificate.as_mut() {
                            c.revoked.get_or_insert_with(|| "superseded".into());
                        }
                    });
                }
                self.update_enrollment(&enrollment.id, |e| {
                    e.state = EnrollmentState::Issued;
                    e.certificate = Some(certificate);
                });
            }
            Err(error) => {
                let report = Message::new(crate::protocols::PROBLEM_REPORT, json!({ "code": CHAIN_MISMATCH, "comment": error.to_string() }))
                    .pthid(enrollment.id.clone());
                if let Err(send_error) = self.send(&enrollment.connection_id, report).await {
                    tracing::warn!(%send_error, "could not report a refused certificate");
                }
                self.fail_enrollment(&enrollment.id, &format!("the issued certificate was refused: {error}"));
            }
        }
        Ok(())
    }

    fn check_chain(&self, enrollment: &Enrollment, pem: &str, serial: &str) -> Result<SigningCertificate> {
        let chain = parse_pem_chain(pem).map_err(|e| problem(e.to_string()))?;
        let anchors = self.trust_anchors(TrustUse::Signing);
        let anchor = verify_chain(&chain, &anchors, now_seconds()).map_err(|e| {
            problem(format!("{e}. If you trust this CA, add its root certificate under Settings → Trusted certificates, for signing certificates"))
        })?;
        let leaf = &chain[0];
        match leaf.public_key() {
            Ok(key @ PublicKey::Ed25519(_)) if key == enrollment.key.public() => {}
            _ => return Err(problem("the certificate is not for this wallet's key")),
        }
        if leaf.is_ca() || !leaf.may_sign() || !leaf.extended_key_usages().iter().any(|u| u == DOCUMENT_SIGNING) {
            return Err(problem("the certificate lacks digitalSignature or documentSigning, or is a CA"));
        }
        if leaf.emails() != [enrollment.email.as_str()] {
            return Err(problem(format!("the certificate's email is {:?}, not {}", leaf.emails(), enrollment.email)));
        }
        if !serial.is_empty() && !leaf.serial_hex().trim_start_matches('0').eq_ignore_ascii_case(serial.trim_start_matches('0')) {
            return Err(problem(format!("the certificate's serial is {}, not {serial}", leaf.serial_hex())));
        }
        Ok(SigningCertificate {
            serial: if serial.is_empty() { leaf.serial_hex() } else { serial.to_string() },
            chain_pem: pem.to_string(),
            subject: leaf.subject(),
            email: enrollment.email.clone(),
            not_after: leaf.not_after(),
            assurance: None,
            trusted_via: anchor.subject(),
            root_sha256: anchor.sha256(),
            revoked: None,
        })
    }
}

fn report_text(message: &Message) -> String {
    let comment = message.body_str("comment").unwrap_or_default();
    let code = message.body_str("code").unwrap_or(message.type_.as_str());
    if comment.is_empty() { code.to_string() } else { format!("{comment} ({code})") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proofs_sign_the_message_as_the_ca_checks_it() {
        let key = Ed25519KeyPair::generate();
        let mut message = Message::new(RESPONSE, json!({ "nonce": "n", "code": "123456" })).thid("req-1");
        message.from = Some("did:peer:4wallet".into());
        message.to = Some(vec!["did:peer:2ca".into()]);
        attach_proofs(&mut message, &[(PROOF, &key)]).unwrap();
        let data = &message.attachments.as_ref().unwrap()[0].data;
        assert_eq!(data["json"], statement(&message).unwrap(), "proofs are left out of the statement");
        assert_eq!(data["json"]["message"]["to"], json!(["did:peer:2ca"]));
        assert_eq!(data["json"]["attachments_sha256"], json!({}));
        let jws = data["jws"].as_str().unwrap();
        let (header, signature) = jws.split_once("..").unwrap();
        let input = format!("{header}.{}", b64url_encode(jcs(&data["json"]).unwrap()));
        let signature = owt_didcomm::encoding::b64url_decode(signature).unwrap();
        key.public().verify_ed25519(input.as_bytes(), &signature).unwrap();
        // JCS orders keys, whatever order the body was built in
        assert_eq!(digest(&json!({ "b": 1, "a": "x" })).unwrap(), digest(&json!({ "a": "x", "b": 1 })).unwrap());
    }

    #[test]
    fn fingerprints() {
        let key = Ed25519KeyPair::from_secret([7; 32]);
        let e = Enrollment {
            id: "r".into(), connection_id: "c".into(), invitation_id: "i".into(), uri: "ws://x".into(), ca: None,
            email: "a@b".into(), key, renews: None, state: EnrollmentState::Requested, method: None, nonce: None,
            sent_to: None, retry: None, error: None, certificate: None, created_at: 0, updated_at: 0,
        };
        assert!(e.key_did().starts_with("did:key:z6Mk"));
        assert_eq!(e.fingerprint(), e.key_did()["did:key:z6Mk".len()..]["".len()..8]);
        assert!(e.public().get("key").is_some() && !e.public().to_string().contains("secret"));
    }
}
