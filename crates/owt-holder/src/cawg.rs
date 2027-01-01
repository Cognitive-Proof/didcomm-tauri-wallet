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
//! CA     → challenge   (nonce, method: enrollment | email-code | renewal; ca-proof by the CA's did:web)
//! wallet → response    (nonce [, code]; proof by the key [, prior-proof by the old one])
//! CA     → status      (enrollment: the fingerprint to compare on the CA's site)
//! CA     → issue       (the chain)
//! wallet → ack         (after checking the chain) or a chain-mismatch problem report
//! ```
//!
//! Under an offer of the CA ([`crate::offer`]), the request names the offer instead of an email address, and the person
//! approves the exact certificate before it is issued:
//!
//! ```text
//! wallet → request     (offer; the identifier is the key's did:key)
//! …                    (as above, up to `status`)
//! CA     → preview     (every value of the certificate, and the agreement; ca-proof)
//! wallet → approval    (nonce, digest of the preview; proof by the key) or decline
//! CA     → issue       (refused if it is not that certificate)
//! ```
//!
//! Nothing is answered before the CA has shown which did:web it is, and the person has agreed to that CA (or did when
//! it issued an earlier certificate). See [`crate::exchange`] for the proofs, and what every message needs.
//!
//! The chain must lead to a certificate trusted for [`TrustUse::Signing`]: a CA's word for its own root is not
//! enough.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use owt_didcomm::did::key::did_key;
use owt_didcomm::message::{now_seconds, Attachment};
use owt_didcomm::{Ed25519KeyPair, Message, PublicKey};
use owt_vc::x509::{parse_pem_chain, verify_chain};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::agent::{Agent, AgentEvent, OutOfBandInvitation};
use crate::error::{AgentError, Result};
use crate::exchange::{attach_proofs, check_lifetime, check_shape, Fault, DAY, PROOF};
use crate::offer::{Offer, OfferRef, Preview};
use crate::oid4vp::TrustUse;
use crate::store::Connection;
use crate::transport::is_websocket;

pub const PIURI: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0";
pub const REQUEST: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/request";
pub const CHALLENGE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/challenge";
pub const RESPONSE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/response";
pub const STATUS: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/status";
pub const PREVIEW: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/preview";
pub const APPROVAL: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/approval";
pub const ISSUE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/issue";
pub const ACK: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/ack";
pub const REVOKE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/revoke";
pub const DECLINE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/decline";
/// The goal code of a CA's invitation.
pub const GOAL_CODE: &str = "cawg.cert-enroll";
/// id-kp-documentSigning.
pub const DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";

/// The CA's, on its challenge and its preview.
const CA_PROOF: &str = "ca-proof";
/// A renewal's second proof, by the old certificate's key.
const PRIOR_PROOF: &str = "prior-proof";
/// A wrong email code: the wallet may send another response.
const WRONG_CODE: &str = "e.m.msg.cawg-cert-enroll.proofing-failed";
const CA_UNVERIFIED: &str = "e.p.msg.cawg-cert-enroll.ca-unverified";
const KEY_BINDING: &str = "e.p.msg.cawg-cert-enroll.key-binding";
const EXPIRED: &str = "e.p.msg.cawg-cert-enroll.expired";
const UNEXPECTED: &str = "e.p.msg.cawg-cert-enroll.unexpected-message";
const CHAIN_MISMATCH: &str = "e.p.msg.cawg-cert-enroll.chain-mismatch";
const OFFER_CHANGED: &str = "e.p.msg.cawg-cert-enroll.offer-changed";
const PREVIEW_MISMATCH: &str = "e.p.msg.cawg-cert-enroll.preview-mismatch";

/// Where an enrollment is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnrollmentState {
    /// Waiting for the CA.
    Requested,
    /// The CA showed who it is ([`Enrollment::ca_host`]), and the person decides whether to go on:
    /// [`Agent::approve_enrollment_ca`] or [`Agent::decline_enrollment`].
    ApproveCa,
    /// The CA emailed a code: [`Agent::submit_enrollment_code`].
    CodeNeeded,
    /// The person confirms on the CA's website that its fingerprint is [`Enrollment::fingerprint`].
    ConfirmOnSite,
    /// The CA is ready to issue exactly [`Enrollment::preview`]: [`Agent::approve_certificate`] or
    /// [`Agent::decline_enrollment`].
    ApproveCertificate,
    Issued,
    Failed,
}

impl EnrollmentState {
    fn is_open(self) -> bool {
        matches!(self, Self::Requested | Self::ApproveCa | Self::CodeNeeded | Self::ConfirmOnSite | Self::ApproveCertificate)
    }
}

/// A certificate the CA issued for an enrollment's key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SigningCertificate {
    pub serial: String,
    /// Leaf first, then the CA's chain.
    pub chain_pem: String,
    pub subject: String,
    /// Empty for one issued under an offer, which has no email address.
    pub email: String,
    pub not_after: u64,
    /// The certificate policy naming how the CA checked the identity.
    pub assurance: Option<String>,
    /// The trusted certificate the chain leads to: subject and base64url SHA-256 of its DER.
    pub trusted_via: String,
    pub root_sha256: String,
    /// The CA's did:web, which signed the challenge: only its keys can tell us that the CA revoked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_did: Option<String>,
    /// Why it no longer stands, if it doesn't. A renewal leaves it standing: grants made with its key rely on it.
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
    /// Empty under an offer.
    pub email: String,
    /// The offer's manifest, as it was when the person chose it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<Value>,
    /// Under an offer: the certificate that the CA is ready to issue, and whether the person approved it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<Preview>,
    /// The key to certify (Ed25519). Never leaves the wallet.
    pub key: Ed25519KeyPair,
    /// The enrollment whose certificate this renews.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renews: Option<String>,
    pub state: EnrollmentState,
    /// When the exchange ends: our request's `expires_time`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<u64>,
    /// The CA's did:web, once it has proven it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_did: Option<String>,
    /// The challenge's id, and until when it can be answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<(String, u64)>,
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

    /// What the CA's site or email shows to compare.
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.key.public())
    }

    /// The CA's host, once it has proven that it is there.
    pub fn ca_host(&self) -> Option<String> {
        self.ca_did.as_deref().and_then(crate::exchange::shown_host)
    }

    /// The offer it is under.
    pub fn offer(&self) -> Option<Offer> {
        Offer::parse(&serde_json::to_vec(self.offer.as_ref()?).ok()?).ok()
    }

    /// Who the certificate is for: the email address, or the name that the CA certifies.
    pub fn name(&self) -> String {
        match &self.preview {
            Some(preview) => preview.certificate.name(),
            None if self.offer.is_some() => self.offer().map(|o| o.title().to_string()).unwrap_or_default(),
            None => self.email.clone(),
        }
    }

    /// How a consent or a grant names this certificate's person: by its email address, or by its key if it has none.
    pub fn principal(&self) -> String {
        if self.email.is_empty() { self.key_did() } else { format!("mailto:{}", self.email) }
    }

    /// Whether `id` names this certificate's person.
    pub(crate) fn is_principal(&self, id: &str) -> bool {
        match id.strip_prefix("mailto:") {
            Some(email) => !email.is_empty() && email.eq_ignore_ascii_case(&self.email),
            None => id == self.principal(),
        }
    }

    /// For the app: everything but the key.
    pub fn public(&self) -> Value {
        json!({
            "id": self.id,
            "connection_id": self.connection_id,
            "ca": self.ca,
            "ca_host": self.ca_host(),
            "email": self.email,
            "name": self.name(),
            "offer": self.offer().map(|o| o.public()),
            "preview": self.preview.as_ref().map(Preview::public),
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

/// The fingerprint of an Ed25519 key, which a person compares: the first 16 bytes of the SHA-256 of its DER
/// SubjectPublicKeyInfo, as uppercase hex in groups of four.
fn fingerprint_of(key: &PublicKey) -> String {
    const ED25519_SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let digest = Sha256::new().chain_update(ED25519_SPKI).chain_update(key.bytes()).finalize();
    digest[..16].chunks(2).map(|pair| format!("{:02X}{:02X}", pair[0], pair[1])).collect::<Vec<_>>().join(" ")
}

/// A code as the CA wants it: six digits, or 26 characters of base32, without the spaces and hyphens a person may type.
fn normalized_code(typed: &str) -> Option<String> {
    let code: String = typed.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_uppercase();
    let short = code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit());
    let long = code.len() == 26 && code.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'));
    (short || long).then_some(code)
}

/// A refusal: the problem code and what to show.
struct Refusal(&'static str, String);

impl From<Fault> for Refusal {
    fn from(fault: Fault) -> Self {
        Self(if fault == Fault::Expired { EXPIRED } else { UNEXPECTED }, fault.to_string())
    }
}

fn attachment_text(message: &Message, id: &str) -> Option<String> {
    let data = &message.attachments.iter().flatten().find(|a| a.id.as_deref() == Some(id))?.data;
    if let Some(b64) = data.get("base64").and_then(Value::as_str) {
        return String::from_utf8(crate::signoff::attachment_bytes(b64)?).ok();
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
    /// then checks no identity again. The old certificate keeps its key and stays valid. Follow it with
    /// [`AgentEvent::EnrollmentUpdated`].
    pub async fn enroll_certificate(&self, invitation: &str, email: &str, renews: Option<&str>) -> Result<Enrollment> {
        let email = email.trim();
        if email.is_empty() || !email.contains('@') || email.contains(char::is_whitespace) {
            return Err(problem(format!("{email:?} is not an email address")));
        }
        let prior = match renews {
            Some(id) => {
                let old = self.enrollment(id)?;
                if old.offer.is_some() {
                    return Err(problem("a certificate from an offer can't be renewed: get a new one under the offer"));
                }
                let serial = match &old.certificate {
                    Some(c) if c.revoked.is_none() => c.serial.clone(),
                    _ => return Err(problem("that enrollment has no certificate in force to renew")),
                };
                Some((old, serial))
            }
            None => None,
        };
        self.request_certificate(invitation, email, prior, None).await
    }

    /// Ask the CA of `invitation` for a certificate under `offer`, for a new key of ours. `chosen` is the version that the
    /// person read ([`Agent::ca_offers`]): if the CA has another one by now, nothing is sent. The CA sends a preview
    /// before it issues the certificate, for [`Agent::approve_certificate`].
    pub async fn enroll_with_offer(&self, invitation: &str, offer: &str, chosen: &str) -> Result<Enrollment> {
        let offer = self.ca_offer(offer).await?;
        if offer.reference.sha256 != chosen {
            return Err(problem("the CA changed this offer: read it again"));
        }
        if !offer.is_open(now_seconds()) {
            return Err(problem("the CA takes no requests under this offer now"));
        }
        self.request_certificate(invitation, "", None, Some(offer)).await
    }

    /// `prior`: the enrollment to renew, and its certificate's serial.
    async fn request_certificate(&self, invitation: &str, email: &str, prior: Option<(Enrollment, String)>, offer: Option<Offer>) -> Result<Enrollment> {
        if self.trust_anchors(TrustUse::Signing).is_empty() {
            return Err(problem(
                "no certificate authority is trusted for signing certificates: add the CA's root certificate (e.g. its /ca.pem) under Settings → Trusted certificates, for signing certificates",
            ));
        }
        let invitation = OutOfBandInvitation::parse(invitation)?;
        let key = Ed25519KeyPair::generate();
        let key_did = did_key(&key.public());
        let public: [u8; 32] = key.public().bytes().try_into().map_err(|_| problem("Ed25519 key"))?;
        // Under an offer the CA finds out the name itself, and the request says only which key
        let identifier = if offer.is_some() { key_did.clone() } else { format!("mailto:{email}") };
        let csr = owt_vc::x509::ed25519_csr(&public, &identifier, |info| key.sign(info).to_vec());

        let mut body = json!({
            "profile": "participant",
            "identifier": identifier,
            "key": key_did,
            "proofing": if offer.is_some() { vec!["enrollment"] } else { vec!["enrollment", "email-code"] },
        });
        if let Some((_, serial)) = &prior {
            body["renews"] = json!(serial);
        }
        if let Some(offer) = &offer {
            body["offer"] = json!(offer.reference);
        }
        let now = now_seconds();
        let mut request = Message::new(REQUEST, body).pthid(invitation.id.clone()).expires_time(now + DAY);
        request.attachments = Some(vec![Attachment {
            id: Some("csr".into()),
            description: None,
            filename: None,
            media_type: Some("application/pkcs10".into()),
            format: None,
            data: json!({ "base64": STANDARD.encode(csr) }),
            extra: Map::new(),
        }]);

        let (connection, uri) = self.connect_over_websocket(&invitation, &[GOAL_CODE]).await?;
        let enrollment = Enrollment {
            id: request.id.clone(),
            connection_id: connection.id.clone(),
            invitation_id: invitation.id.clone(),
            uri,
            ca: invitation.goal.clone(),
            email: email.to_string(),
            offer: offer.map(|o| o.published().clone()),
            preview: None,
            key,
            renews: prior.map(|(old, _)| old.id),
            state: EnrollmentState::Requested,
            deadline: request.expires_time,
            ca_did: None,
            challenge: None,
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

    /// Go on with a CA that this wallet has no certificate of yet: the person knows [`Enrollment::ca_host`].
    pub async fn approve_enrollment_ca(&self, id: &str) -> Result<Enrollment> {
        let enrollment = self.enrollment(id)?;
        if enrollment.state != EnrollmentState::ApproveCa {
            return Err(problem("this enrollment is not waiting for you to approve the CA"));
        }
        self.update_enrollment(id, |e| e.state = EnrollmentState::Requested);
        if let Err(error) = self.send_response(&enrollment, None).await {
            self.fail_enrollment(id, &error.to_string());
            return Err(error);
        }
        self.enrollment(id)
    }

    /// Have the CA issue the certificate of [`Enrollment::preview`], with its agreement: only once the person has seen both
    /// and said yes. `preview` is the digest of the one they saw, as the CA may have sent another one since.
    pub async fn approve_certificate(&self, id: &str, preview: &str) -> Result<Enrollment> {
        let now = now_seconds();
        self.enrollment(id)?;
        let mut refused = Some("this enrollment is not waiting for you to approve a certificate");
        let updated = self.update_enrollment(id, |e| {
            let Some(shown) = e.preview.as_mut().filter(|_| e.state == EnrollmentState::ApproveCertificate) else { return };
            refused = if shown.sha256 != preview {
                Some("the CA sent another certificate to approve: look at that one")
            } else if now >= shown.expires {
                Some("the CA no longer waits for this answer: start again with a new invitation")
            } else {
                shown.approved_at = Some(now);
                e.state = EnrollmentState::Requested;
                None
            };
        });
        if let Some(why) = refused {
            return Err(problem(why));
        }
        let enrollment = updated.ok_or_else(|| AgentError::NotFound(format!("enrollment {id}")))?;
        if let Err(error) = self.send_approval(&enrollment).await {
            self.fail_enrollment(id, &error.to_string());
            return Err(error);
        }
        self.enrollment(id)
    }

    async fn send_approval(&self, enrollment: &Enrollment) -> Result<()> {
        let preview = enrollment.preview.as_ref().ok_or_else(|| problem("no preview yet"))?;
        let mut approval = self.in_thread(enrollment, Message::new(APPROVAL, json!({ "nonce": preview.nonce, "preview_sha256": preview.sha256 })));
        self.address(&enrollment.connection_id, &mut approval)?;
        attach_proofs(&mut approval, PIURI, &[(PROOF, &enrollment.key)])?;
        self.reply(&enrollment.connection_id, &preview.message_id, approval).await
    }

    /// Stop an enrollment before the certificate is issued, and tell the CA.
    pub async fn decline_enrollment(&self, id: &str, reason: Option<&str>) -> Result<Enrollment> {
        let enrollment = self.enrollment(id)?;
        if !enrollment.state.is_open() {
            return Err(problem("this enrollment is over"));
        }
        let decline = Message::new(DECLINE, reason.map_or(json!({}), |r| json!({ "reason": r })));
        if let Err(error) = self.send(&enrollment.connection_id, self.in_thread(&enrollment, decline)).await {
            tracing::warn!(%error, "could not tell the CA that the enrollment is over");
        }
        self.fail_enrollment(id, "you stopped it");
        self.enrollment(id)
    }

    /// Answer an email-code challenge with the code the CA sent. `matches`: the person confirms that the email names
    /// [`Enrollment::ca_host`] and [`Enrollment::fingerprint`]. If it doesn't, the code is for someone else's key.
    pub async fn submit_enrollment_code(&self, id: &str, code: &str, matches: bool) -> Result<Enrollment> {
        let code = normalized_code(code).ok_or_else(|| problem("enter the code from the email: 6 digits, or 26 letters and digits"))?;
        if !matches {
            return Err(problem("only send the code if the email names the same CA and the same fingerprint as this wallet; if not, ignore the email"));
        }
        let enrollment = self.enrollment(id)?;
        if enrollment.state != EnrollmentState::CodeNeeded {
            return Err(problem("this enrollment is not waiting for a code"));
        }
        self.update_enrollment(id, |e| {
            e.state = EnrollmentState::Requested;
            e.retry = None;
        });
        if let Err(error) = self.send_response(&enrollment, Some(&code)).await {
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
        let (connection, _) = self.connect_over_websocket(&invitation, &[GOAL_CODE]).await?;
        let expires = now_seconds() + DAY;
        let mut revoke = Message::new(REVOKE, json!({ "serial": serial, "reason": reason })).pthid(invitation.id.clone()).expires_time(expires);
        self.address(&connection.id, &mut revoke)?;
        attach_proofs(&mut revoke, PIURI, &[(PROOF, &enrollment.key)])?;
        let reply = self.send_and_wait(&connection.id, revoke).await;
        self.inner.websocket_only.lock().unwrap().remove(&connection.id);
        let reply = reply?;
        let taken = self.check_envelope(&connection.id, &reply, Some(expires));
        if reply.type_ != ACK || taken.is_err() || reply.body != json!({ "serial": serial }) {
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
    pub(crate) async fn connect_over_websocket(&self, invitation: &OutOfBandInvitation, goal_codes: &[&str]) -> Result<(Connection, String)> {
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
        let own = self.create_did_with_service(None).await?;
        let connection = self.add_connection(invitation, &own).await?;
        self.inner.websocket_only.lock().unwrap().insert(connection.id.clone());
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
        let (nonce, (challenge, answer_by)) = enrollment.nonce.clone().zip(enrollment.challenge.clone()).ok_or_else(|| problem("no challenge yet"))?;
        if now_seconds() >= answer_by {
            return Err(problem("the CA no longer waits for this answer: start again with a new invitation"));
        }
        let mut body = json!({ "nonce": nonce });
        if let Some(code) = code {
            body["code"] = json!(code);
        }
        let mut response = self.in_thread(enrollment, Message::new(RESPONSE, body));
        self.address(&enrollment.connection_id, &mut response)?;
        let old = match &enrollment.renews {
            Some(id) => Some(self.enrollment(id)?.key),
            None => None,
        };
        let mut proofs = vec![(PROOF, &enrollment.key)];
        if let Some(old) = &old {
            proofs.push((PRIOR_PROOF, old));
        }
        attach_proofs(&mut response, PIURI, &proofs)?;
        self.reply(&enrollment.connection_id, &challenge, response).await
    }

    /// A message of ours in an enrollment's thread, good until the exchange ends.
    fn in_thread(&self, enrollment: &Enrollment, message: Message) -> Message {
        message.thid(enrollment.id.clone()).expires_time(enrollment.deadline.unwrap_or_else(|| now_seconds() + DAY))
    }

    /// Tell the CA why we stop, and stop.
    async fn refuse_enrollment(&self, enrollment: &Enrollment, answers: &str, Refusal(code, why): Refusal, shown: &str) {
        let mut report = self.in_thread(enrollment, Message::new(crate::protocols::PROBLEM_REPORT, json!({ "code": code, "comment": why })));
        report.pthid = report.thid.take();
        if let Err(error) = self.reply(&enrollment.connection_id, answers, report).await {
            tracing::warn!(%error, "could not tell the CA of a problem");
        }
        self.fail_enrollment(&enrollment.id, &format!("{shown}: {why}"));
    }

    /// One that is over stays as it ended: what was still being checked when it ended can't open it again.
    fn update_enrollment(&self, id: &str, change: impl FnOnce(&mut Enrollment)) -> Option<Enrollment> {
        let updated = {
            let mut store = self.store();
            let e = store.data.enrollments.iter_mut().find(|e| e.id == id)?;
            let before = e.clone();
            change(e);
            if !before.state.is_open() && e.state != before.state {
                *e = before;
                return None;
            }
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
    pub(crate) fn websocket_only(&self, connection_id: &str) -> bool {
        if self.inner.websocket_only.lock().unwrap().contains(connection_id) {
            return true;
        }
        let store = self.store();
        store.data.grants.iter().any(|g| g.connection_id == connection_id) || store.data.signoffs.iter().any(|s| s.pending.is_some() && s.connection_id == connection_id)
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
        if message.type_ == REVOKE {
            return self.take_revocation(connection_id, message).await;
        }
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
        if !self.is_new(connection_id, message, enrollment.deadline).await? || !enrollment.state.is_open() {
            return Ok(true);
        }
        let id = enrollment.id.as_str();
        if message.type_ == crate::protocols::PROBLEM_REPORT {
            let code = message.body_str("code").unwrap_or_default();
            let text = report_text(message);
            if code == WRONG_CODE && enrollment.method.as_deref() == Some("email-code") {
                self.update_enrollment(id, |e| {
                    e.state = EnrollmentState::CodeNeeded;
                    e.retry = Some(text);
                });
            } else {
                self.fail_enrollment(id, &text);
            }
            return Ok(true);
        }
        if let Err(fault) = self.check_envelope(connection_id, message, enrollment.deadline) {
            self.refuse_enrollment(&enrollment, &message.id, fault.into(), "refused what the CA sent").await;
            return Ok(true);
        }
        match message.type_.as_str() {
            CHALLENGE => self.take_challenge(&enrollment, message).await,
            STATUS => {
                let theirs = message.body_str("fingerprint").unwrap_or_default();
                let asked = enrollment.method.as_deref() == Some("enrollment") && enrollment.state == EnrollmentState::Requested && enrollment.preview.is_none();
                let checked = check_shape(message, &["state", "fingerprint"], |_| false).map_err(Refusal::from).and_then(|()| {
                    if !asked || message.body_str("state") != Some("pending") {
                        Err(Refusal(UNEXPECTED, "there is nothing to confirm".into()))
                    } else if theirs != enrollment.fingerprint() {
                        Err(Refusal(KEY_BINDING, format!("the CA shows fingerprint {theirs}, but this key's is {}", enrollment.fingerprint())))
                    } else {
                        Ok(())
                    }
                });
                match checked {
                    Ok(()) => {
                        self.update_enrollment(id, |e| e.state = EnrollmentState::ConfirmOnSite);
                    }
                    Err(refusal) => self.refuse_enrollment(&enrollment, &message.id, refusal, "refused what the CA sent").await,
                }
            }
            PREVIEW => match self.check_preview(&enrollment, message).await {
                Ok(preview) => {
                    // One before it is gone, with its approval
                    self.update_enrollment(id, |e| {
                        e.preview = Some(preview);
                        e.state = EnrollmentState::ApproveCertificate;
                    });
                }
                Err(refusal) => self.refuse_enrollment(&enrollment, &message.id, refusal, "refused the certificate that the CA would issue").await,
            },
            ISSUE => self.take_certificate(&enrollment, message).await?,
            DECLINE => {
                let reason = message.body_str("reason").map(|r| format!(": {r}")).unwrap_or_default();
                self.fail_enrollment(id, &format!("the CA declined{reason}"));
            }
            other => tracing::debug!(r#type = other, "ignoring an enrollment message"),
        }
        Ok(true)
    }

    /// Take the CA's challenge. First of all it must show which did:web the CA is.
    async fn take_challenge(&self, enrollment: &Enrollment, message: &Message) {
        let id = enrollment.id.as_str();
        let (ca_did, method) = match self.check_challenge(enrollment, message).await {
            Ok(checked) => checked,
            Err(refusal) => return self.refuse_enrollment(enrollment, &message.id, refusal, "refused the CA's challenge").await,
        };
        let known = self.store().data.enrollments.iter().any(|e| e.certificate.as_ref().is_some_and(|c| c.ca_did.as_deref() == Some(&ca_did)));
        let state = match method.as_str() {
            // The person approves the CA with the code
            "email-code" => EnrollmentState::CodeNeeded,
            _ if known => EnrollmentState::Requested,
            _ => EnrollmentState::ApproveCa,
        };
        let updated = self.update_enrollment(id, |e| {
            e.nonce = message.body_str("nonce").map(str::to_string);
            e.challenge = message.expires_time.map(|t| (message.id.clone(), t));
            e.ca_did = Some(ca_did);
            e.sent_to = message.body_str("sent_to").map(str::to_string);
            e.method = Some(method);
            e.state = state;
        });
        if let Some(updated) = updated.filter(|_| state == EnrollmentState::Requested) {
            if let Err(error) = self.send_response(&updated, None).await {
                self.fail_enrollment(id, &error.to_string());
            }
        }
    }

    /// Check a preview: by the CA of the challenge that we answered, for the offer, and nothing but what it says.
    async fn check_preview(&self, enrollment: &Enrollment, message: &Message) -> std::result::Result<Preview, Refusal> {
        let answered = enrollment.nonce.is_some() && !matches!(enrollment.state, EnrollmentState::ApproveCa | EnrollmentState::CodeNeeded);
        let (Some(offer), Some(ca), true) = (enrollment.offer(), enrollment.ca_did.as_deref(), answered) else {
            return Err(Refusal(UNEXPECTED, "no preview was asked for".into()));
        };
        self.check_web_proof(&enrollment.connection_id, message, PIURI, CA_PROOF, ca).await.map_err(|why| Refusal(CA_UNVERIFIED, why))?;
        check_shape(message, &["nonce", "offer", "certificate", "agreement"], |id| id == CA_PROOF || id == "agreement")?;
        check_lifetime(message, DAY)?;
        let mismatch = |why: String| Refusal(PREVIEW_MISMATCH, why);
        let agreement = attachment_text(message, "agreement").ok_or_else(|| mismatch("the preview has no agreement that can be read".into()))?;
        let expires = message.expires_time.unwrap_or_default();
        Preview::read(&offer, &message.id, expires, &message.body, &agreement, now_seconds()).map_err(|e| mismatch(e.to_string()))
    }

    /// The CA's did:web and its method.
    async fn check_challenge(&self, enrollment: &Enrollment, message: &Message) -> std::result::Result<(String, String), Refusal> {
        let ca_did = message.body_str("ca_did").unwrap_or_default().to_string();
        self.check_web_proof(&enrollment.connection_id, message, PIURI, CA_PROOF, &ca_did).await.map_err(|why| Refusal(CA_UNVERIFIED, why))?;
        let refuse = |why: &str| Err(Refusal(UNEXPECTED, why.into()));
        if enrollment.nonce.is_some() || enrollment.state != EnrollmentState::Requested {
            return refuse("this exchange has a challenge already");
        }
        let method = message.body_str("method").unwrap_or_default().to_string();
        let mut fields = vec!["ca_did", "nonce", "method", "alg"];
        if method == "email-code" {
            fields.push("sent_to");
        }
        let offer = enrollment.offer();
        if let Some(offer) = &offer {
            fields.push("offer");
            if offer.document().is_some() {
                fields.push("page");
            }
        }
        check_shape(message, &fields, |id| id == CA_PROOF)?;
        let old = match &enrollment.renews {
            Some(old) => Some(self.enrollment(old).map_err(|e| Refusal(UNEXPECTED, e.to_string()))?),
            None => None,
        };
        let offered = match &old {
            Some(_) => method == "renewal",
            None => method == "enrollment" || (method == "email-code" && enrollment.offer.is_none()),
        };
        if !offered {
            return refuse(&format!("this wallet didn't offer the method `{method}`"));
        }
        if message.body_str("nonce").is_none_or(str::is_empty) || message.body["alg"] != json!(["EdDSA"]) {
            return refuse("the challenge has no nonce, or not the algorithm of our key");
        }
        if enrollment.offer.is_some() {
            let same = |o: &Offer| serde_json::from_value::<OfferRef>(message.body["offer"].clone()).is_ok_and(|r| r == o.reference) && o.ca() == ca_did;
            let Some(offer) = offer.filter(same) else { return Err(Refusal(OFFER_CHANGED, "the CA answered with another offer".into())) };
            // The checks it made on its page are those that the offer asks for
            if offer.document().is_some_and(|document| message.body["page"] != json!([document])) {
                return Err(Refusal(OFFER_CHANGED, "the CA didn't make the checks that the offer names".into()));
            }
        }
        if old.and_then(|e| e.certificate?.ca_did).is_some_and(|issued| issued != ca_did) {
            return Err(Refusal(CA_UNVERIFIED, format!("{ca_did} did not issue the certificate to renew")));
        }
        Ok((ca_did, method))
    }

    /// The CA tells us, in a thread of its own, that it revoked a certificate of ours. Only a key of the did:web that
    /// issued it can say so.
    async fn take_revocation(&self, connection_id: &str, message: &Message) -> Result<bool> {
        let serial = message.body_str("serial").unwrap_or_default();
        let issued = |e: &Enrollment| e.connection_id == connection_id && e.certificate.is_some();
        let Some(enrollment) = self.store().data.enrollments.iter().find(|e| issued(e)).cloned() else { return Ok(false) };
        if !self.is_new(connection_id, message, None).await? {
            return Ok(true);
        }
        let certificate = enrollment.certificate.as_ref().expect("it has one");
        let checked = async {
            self.check_envelope(connection_id, message, None)?;
            check_lifetime(message, DAY)?;
            check_shape(message, &["serial", "reason"], |id| id == PROOF)?;
            let ca = certificate.ca_did.as_deref().filter(|_| certificate.serial == serial);
            let ca = ca.ok_or_else(|| Refusal(KEY_BINDING, "that is not a certificate of yours".into()))?;
            self.check_web_proof(connection_id, message, PIURI, PROOF, ca).await.map_err(|why| Refusal(KEY_BINDING, why))
        };
        match checked.await {
            Ok(_) => {
                let reason = message.body_str("reason").map(|r| format!(": {r}")).unwrap_or_default();
                self.update_enrollment(&enrollment.id, |e| {
                    if let Some(c) = e.certificate.as_mut() {
                        c.revoked.get_or_insert_with(|| format!("by the CA{reason}"));
                    }
                });
            }
            Err(Refusal(code, why)) => {
                let expires = now_seconds() + DAY;
                let report = Message::new(crate::protocols::PROBLEM_REPORT, json!({ "code": code, "comment": why })).pthid(message.id.clone()).expires_time(expires);
                if let Err(error) = self.reply(connection_id, &message.id, report).await {
                    tracing::warn!(%error, "could not refuse a revocation notice");
                }
            }
        }
        Ok(true)
    }

    /// Check the issued chain; ack it, or report the mismatch (the CA then revokes it).
    async fn take_certificate(&self, enrollment: &Enrollment, issue: &Message) -> Result<()> {
        let approved = enrollment.preview.as_ref().is_some_and(|p| p.approved_at.is_some());
        if enrollment.offer.is_some() && !(approved && enrollment.state == EnrollmentState::Requested) {
            let refusal = Refusal(UNEXPECTED, "you did not approve it".into());
            self.refuse_enrollment(enrollment, &issue.id, refusal, "the issued certificate was refused").await;
            return Ok(());
        }
        let answered = enrollment.nonce.is_some() && matches!(enrollment.state, EnrollmentState::Requested | EnrollmentState::ConfirmOnSite);
        let checked = if answered { self.check_issue(enrollment, issue) } else { Err(problem("the CA issued it before we answered its challenge")) };
        match checked {
            Ok(certificate) => {
                let ack = self.in_thread(enrollment, Message::new(ACK, json!({ "serial": certificate.serial })));
                // Kept before it is acknowledged: the CA counts it as ours from then on
                self.update_enrollment(&enrollment.id, |e| {
                    e.state = EnrollmentState::Issued;
                    e.certificate = Some(certificate);
                });
                if let Err(error) = self.reply(&enrollment.connection_id, &issue.id, ack).await {
                    tracing::warn!(%error, "could not acknowledge a certificate");
                }
            }
            Err(error) => {
                self.refuse_enrollment(enrollment, &issue.id, Refusal(CHAIN_MISMATCH, error.to_string()), "the issued certificate was refused").await;
            }
        }
        Ok(())
    }

    fn check_issue(&self, enrollment: &Enrollment, issue: &Message) -> Result<SigningCertificate> {
        check_shape(issue, &["serial", "not_after", "assurance"], |id| id == "chain").map_err(|fault| problem(fault.to_string()))?;
        let pem = attachment_text(issue, "chain").ok_or_else(|| problem("the issue message has no chain"))?;
        let mut certificate = self.check_chain(enrollment, &pem)?;
        let said = |field: &str| issue.body_str(field).unwrap_or_default().to_string();
        if said("serial") != certificate.serial {
            return Err(problem(format!("the certificate's serial is {}, not {}", certificate.serial, said("serial"))));
        }
        let ends = owt_vc::time::format_datetime(certificate.not_after as i64);
        if said("not_after") != ends {
            return Err(problem(format!("the certificate ends at {ends}, not {}", said("not_after"))));
        }
        if let Some(assurance) = issue.body.get("assurance") {
            let leaf = &parse_pem_chain(&pem).map_err(|e| problem(e.to_string()))?[0];
            let assurance = assurance.as_str().filter(|a| leaf.policies().iter().any(|p| p == a));
            certificate.assurance = Some(assurance.ok_or_else(|| problem("the certificate doesn't have the assurance the CA says"))?.to_string());
        }
        Ok(certificate)
    }

    /// Whether a chain is for this enrollment: trusted, for its key, and just the certificate it asked for or approved.
    fn check_chain(&self, enrollment: &Enrollment, pem: &str) -> Result<SigningCertificate> {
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
        if enrollment.offer.is_some() {
            let approved = enrollment.preview.as_ref().filter(|p| p.approved_at.is_some()).ok_or_else(|| problem("you did not approve it"))?;
            approved.certificate.check_leaf(leaf)?;
        } else if leaf.emails() != [enrollment.email.as_str()] {
            return Err(problem(format!("the certificate's email is {:?}, not {}", leaf.emails(), enrollment.email)));
        }
        Ok(SigningCertificate {
            serial: leaf.serial_hex().trim_start_matches('0').to_string(),
            chain_pem: pem.to_string(),
            subject: leaf.subject(),
            email: enrollment.email.clone(),
            not_after: leaf.not_after(),
            assurance: None,
            trusted_via: anchor.subject(),
            root_sha256: anchor.sha256(),
            ca_did: enrollment.ca_did.clone(),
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
    fn fingerprints_are_the_protocols() {
        let vector: Value = serde_json::from_str(include_str!("../tests/vectors/email-code.json")).unwrap();
        let did = vector["messages"][0]["body"]["key"].as_str().unwrap();
        let key = owt_vc::cawg::ed25519_of_did_key(did).unwrap();
        assert_eq!(fingerprint_of(&key), vector["email"]["fingerprint"].as_str().unwrap());
    }

    #[test]
    fn codes_are_sent_as_the_ca_made_them() {
        assert_eq!(normalized_code(" 123 456 ").as_deref(), Some("123456"));
        let long = "abcdefghij-klmnopqrst-uvwxyz".replace("uvwxyz", "uvw234");
        assert_eq!(normalized_code(&long).as_deref(), Some("ABCDEFGHIJKLMNOPQRSTUVW234"));
        for wrong in ["", "12345", "1234567", "12345a", "ABCDEFGHIJKLMNOPQRSTUVW231"] {
            assert_eq!(normalized_code(wrong), None, "{wrong}");
        }
    }
}
