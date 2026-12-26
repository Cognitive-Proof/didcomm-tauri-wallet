//! CAWG Sign-off 1.0, as the wallet (did-com-o-tron's protocol): sign CAWG identity assertions for C2PA manifests
//! with a certificate from [`crate::cawg`], cosign consent credentials, and grant and revoke delegations.
//!
//! Modes:
//! - `direct`: the person signs an asset. `request` → (approve) `consent` → `sign-request` → `signature` → `ack`
//! - `delegate`: the person lets an agent sign for them. `request` → (approve) `grant` → `ack` with the delegation;
//!   then `notice`s of what was signed under it, and `revoke` from either side
//! - `delegated`: this wallet is the agent, signing under a delegation the requester relays
//! - `identify`: the person shows who they are, with a certificate (or a key they used before). `request` → (approve)
//!   `consent` → `ack`
//! - `cosign`: the person signs consent credentials for a file that is finished later: as the one who asks for consent
//!   (the credentials' issuer), or as one who gives it, with a certificate or an identity card. Same messages
//!
//! A requester invites (goal code `cawg.signoff` or `cawg.delegate`), the wallet connects on its WebSocket and pings,
//! and the requester sends its `request`. The wallet checks who asks (see [`crate::requester`]), and the request waits for [`Agent::approve_signoff`] or [`Agent::decline_signoff`].
//! The `sign-request` that follows is checked against what was shown (the announced assertions plus the hard
//! binding, the roles, `cawg.x509.cose` with EdDSA, our certificate) and signed without asking again, as the
//! person approved it. The `ack` returns the finished identity assertion, which the wallet confirms against what it
//! signed.
//!
//! `consent`, `grant` and `revoke` carry a proof by the certificate's key (the did:key), as in enrollment.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use owt_didcomm::did::did_of;
use owt_didcomm::message::{now_seconds, Attachment};
use owt_didcomm::{Ed25519KeyPair, Message};
use owt_vc::cawg::{self as vc, DelegationProblem, DelegationRequest, Scope};
use owt_vc::sdvc::VerifiedSdCredential;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::agent::{Agent, AgentEvent, OutOfBandInvitation};
use crate::cawg::{attach_typed_proofs, Enrollment, EnrollmentState};
use crate::credentials::CredentialSummary;
use crate::error::{AgentError, Result};
use crate::requester::RequesterCheck;
use crate::store::{CredentialRecord, StoredCredential};

pub const PIURI: &str = "https://cawg.io/protocols/cawg-signoff/1.0";
pub const REQUEST: &str = "https://cawg.io/protocols/cawg-signoff/1.0/request";
pub const CONSENT: &str = "https://cawg.io/protocols/cawg-signoff/1.0/consent";
pub const SIGN_REQUEST: &str = "https://cawg.io/protocols/cawg-signoff/1.0/sign-request";
pub const SIGNATURE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/signature";
pub const ACK: &str = "https://cawg.io/protocols/cawg-signoff/1.0/ack";
pub const DECLINE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/decline";
pub const GRANT: &str = "https://cawg.io/protocols/cawg-signoff/1.0/grant";
pub const NOTICE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/notice";
pub const REVOKE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/revoke";
pub const PROOF_STATEMENT: &str = "https://cawg.io/protocols/cawg-signoff/1.0/proof";
/// Goal codes of a requester's invitations: to sign (or sign as an agent), and to grant a delegation.
pub const GOAL_SIGNOFF: &str = "cawg.signoff";
pub const GOAL_DELEGATE: &str = "cawg.delegate";

/// Whether the wallet only signs its `consent` message (and what is attached to it), and nothing after.
fn is_brief(mode: Option<&str>) -> bool {
    matches!(mode, Some("identify" | "cosign"))
}

/// All an identity card shows with a consent: the file it goes into is public.
const CARD_SHOWS: [&str; 2] = ["/credentialSubject/given_name", "/credentialSubject/family_name"];
const MAX_CREDENTIALS: usize = 100;
/// How far a requester's clock may be ahead of ours.
const CLOCK_SKEW: i64 = 300;

const MAX_THUMBNAIL: usize = 256 * 1024;

/// Report Problem 2.0 codes.
pub mod problem {
    pub const EXPIRED: &str = "e.p.msg.cawg-signoff.expired";
    pub const INVALID_CHALLENGE: &str = "e.p.msg.cawg-signoff.invalid-challenge";
    pub const UNTRUSTED_CERT: &str = "e.p.msg.cawg-signoff.untrusted-cert";
    pub const EMAIL_MISMATCH: &str = "e.p.msg.cawg-signoff.email-mismatch";
    pub const CONSENT_TAMPERED: &str = "e.p.msg.cawg-signoff.consent-tampered";
    pub const DELEGATION_INVALID: &str = "e.p.msg.cawg-signoff.delegation-invalid";
    pub const OUT_OF_SCOPE: &str = "e.p.msg.cawg-signoff.out-of-scope";
    pub const PAYLOAD_MISMATCH: &str = "e.p.msg.cawg-signoff.payload-mismatch";
    pub const ASSERTION_MISMATCH: &str = "e.p.msg.cawg-signoff.assertion-mismatch";
    pub const UNSUPPORTED_MODE: &str = "e.p.msg.cawg-signoff.unsupported-mode";
    pub const TOO_LARGE: &str = "e.p.msg.cawg-signoff.too-large";
    pub const REQUESTER_UNVERIFIED: &str = "e.p.msg.cawg-signoff.requester-unverified";
}

/// Where a sign-off is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignoffState {
    /// Connected; waiting for the requester's request.
    Connecting,
    /// The request waits for the person: [`Agent::approve_signoff`] or [`Agent::decline_signoff`].
    RequestReceived,
    /// We consented (or granted); waiting for the requester.
    Approved,
    /// We signed; waiting for the requester's ack.
    SignatureSent,
    /// Signed, and the identity assertion in the manifest is what we signed.
    Signed,
    /// Signed, but the requester didn't show the identity assertion, or it isn't what we signed.
    Unconfirmed,
    /// The delegation was granted (see [`Grant`]).
    Granted,
    Declined,
    Failed,
}

impl SignoffState {
    fn is_open(self) -> bool {
        matches!(self, Self::Connecting | Self::RequestReceived | Self::Approved | Self::SignatureSent)
    }
}

/// One sign-off exchange: what was asked, what we answered with, and how it ended.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signoff {
    pub id: String,
    pub connection_id: String,
    pub invitation_id: String,
    /// The requester's WebSocket.
    pub uri: String,
    /// The invitation's goal.
    pub goal: Option<String>,
    /// The request's id: the exchange's thread.
    pub request_id: Option<String>,
    /// `direct`, `delegate`, `delegated`, `identify` or `cosign`.
    pub mode: Option<String>,
    /// The request's body (purpose, requester, asset, assertions, roles, delegation…).
    pub request: Option<Value>,
    /// Whether the requester is the `requester_did` it says it is. None before its request, and in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<RequesterCheck>,
    pub expires_time: Option<u64>,
    /// The thumbnail's media type and standard base64.
    pub thumbnail: Option<(String, String)>,
    /// The consent credential to cosign (issuer proof applied), and the private agreement behind its digest.
    pub consent: Option<Value>,
    pub agreement: Option<Value>,
    /// `cosign`: the consent credentials to sign.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<Value>,
    /// What trust registries say about the consent credential's issuer (see [`crate::trqp`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_issuer: Option<crate::trqp::IssuerTrust>,
    /// `delegated`: the delegation we sign under, as relayed.
    pub delegation: Option<Value>,
    pub state: SignoffState,
    /// Why the wallet can't approve, if it can't (no fitting certificate, a consent for someone else…).
    pub blocker: Option<String>,
    /// The enrollment whose certificate answered.
    pub enrollment_id: Option<String>,
    /// The identity card that answered, if no certificate did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
    /// What we signed (base64url `Sig_structure`) and the signature.
    pub to_be_signed: Option<String>,
    pub signature: Option<String>,
    /// The requester's ack (manifest label, asset hash, identity label, grant id).
    pub ack: Option<Value>,
    pub error: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl Signoff {
    fn body(&self) -> &Value {
        static NULL: Value = Value::Null;
        self.request.as_ref().unwrap_or(&NULL)
    }

    fn announced(&self) -> Vec<String> {
        self.body()["assertions"].as_array().into_iter().flatten().filter_map(|a| a["label"].as_str()).map(str::to_string).collect()
    }

    /// The assertions announced with what they say, which the `sign-request` must prove.
    fn announced_content(&self) -> Vec<(&str, &Value)> {
        self.body()["assertions"].as_array().into_iter().flatten().filter_map(|a| Some((a["label"].as_str()?, a.get("content")?))).collect()
    }

    fn roles(&self) -> Vec<String> {
        self.body()["role"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
    }

    fn delegation_request(&self) -> Option<DelegationRequest> {
        serde_json::from_value(self.body().get("delegation")?.clone()).ok()
    }

    /// For the app.
    pub fn public(&self) -> Value {
        json!({
            "id": self.id,
            "connection_id": self.connection_id,
            "goal": self.goal,
            "mode": self.mode,
            "request": self.request,
            "requester": self.requester,
            "expires_time": self.expires_time,
            "thumbnail": self.thumbnail.as_ref().map(|(t, b)| format!("data:{t};base64,{b}")),
            "consent": self.consent,
            "agreement": self.agreement,
            "credentials": self.credentials,
            "consent_issuer": self.consent_issuer,
            "delegation": self.delegation,
            "state": self.state,
            "blocker": self.blocker,
            "enrollment_id": self.enrollment_id,
            "card_id": self.card_id,
            "ack": self.ack,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// A delegation we granted, as the requester countersigned it, and what was signed under it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Grant {
    /// The credential's id.
    pub id: String,
    pub connection_id: String,
    pub signoff_id: String,
    /// The enrollment whose key issued it.
    pub enrollment_id: String,
    pub credential: Value,
    /// The `notice` bodies the requester sent, oldest first.
    pub notices: Vec<Value>,
    /// Who revoked it and why, if it was.
    pub revoked: Option<String>,
    pub created_at: u64,
}

fn problem_text(code: &str) -> &'static str {
    match code {
        problem::EMAIL_MISMATCH => "the consent is for someone else",
        problem::OUT_OF_SCOPE => "outside the delegation",
        problem::REQUESTER_UNVERIFIED => "it may be pretending to be someone else",
        _ => "",
    }
}

fn attachment<'a>(message: &'a Message, id: &str) -> Option<&'a Value> {
    message.attachments.iter().flatten().find(|a| a.id.as_deref() == Some(id)).map(|a| &a.data)
}

fn json_attachment(message: &Message, id: &str) -> Option<Value> {
    attachment(message, id)?.get("json").cloned()
}

fn attach(id: &str, media_type: &str, data: Value) -> Attachment {
    Attachment { id: Some(id.into()), description: None, filename: None, media_type: Some(media_type.into()), format: None, data, extra: Map::new() }
}

fn now_rfc3339() -> String {
    owt_vc::time::format_datetime(now_seconds() as i64)
}

/// A refusal: the problem code and what to show.
struct Refusal(&'static str, String);

impl Agent {
    pub fn signoffs(&self) -> Vec<Signoff> {
        let mut store = self.store();
        let live = self.inner.websocket_only.lock().unwrap().clone();
        let mut changed = false;
        for s in store.data.signoffs.iter_mut().filter(|s| s.state.is_open() && !live.contains(&s.connection_id)) {
            s.state = SignoffState::Failed;
            s.error = Some("interrupted: the requester has to ask again".into());
            changed = true;
        }
        if changed {
            let _ = store.save();
        }
        store.data.signoffs.clone()
    }

    pub fn signoff(&self, id: &str) -> Result<Signoff> {
        self.signoffs().into_iter().find(|s| s.id == id).ok_or_else(|| AgentError::NotFound(format!("sign-off {id}")))
    }

    pub fn grants(&self) -> Vec<Grant> {
        self.store().data.grants.clone()
    }

    /// Connect to a requester from its invitation (goal code `cawg.signoff` or `cawg.delegate`); its request follows
    /// as [`AgentEvent::SignoffUpdated`].
    pub async fn accept_signoff_invitation(&self, invitation: &str) -> Result<Signoff> {
        let invitation = OutOfBandInvitation::parse(invitation)?;
        let (connection, uri) = self.connect_over_websocket(&invitation, &[GOAL_SIGNOFF, GOAL_DELEGATE]).await?;
        let now = now_seconds();
        let signoff = Signoff {
            id: uuid::Uuid::new_v4().to_string(),
            connection_id: connection.id.clone(),
            invitation_id: invitation.id.clone(),
            uri,
            goal: invitation.goal.clone(),
            request_id: None,
            mode: None,
            request: None,
            requester: None,
            expires_time: None,
            thumbnail: None,
            consent: None,
            agreement: None,
            credentials: vec![],
            consent_issuer: None,
            delegation: None,
            state: SignoffState::Connecting,
            blocker: None,
            enrollment_id: None,
            card_id: None,
            to_be_signed: None,
            signature: None,
            ack: None,
            error: None,
            created_at: now,
            updated_at: now,
        };
        {
            let mut store = self.store();
            store.data.signoffs.push(signoff.clone());
            store.save()?;
        }
        let ping = crate::protocols::trust_ping(true).pthid(invitation.id.clone());
        if let Err(error) = self.send(&connection.id, ping).await {
            self.fail_signoff(&signoff.id, &error.to_string());
            return Err(error);
        }
        self.emit(AgentEvent::SignoffUpdated { signoff: signoff.public() });
        Ok(signoff)
    }

    /// Approve a request: consent (with our certificate, cosigning any consent credential) or grant the delegation.
    /// `enrollment_id` picks the certificate; by default the newest that fits.
    pub async fn approve_signoff(&self, id: &str, enrollment_id: Option<&str>) -> Result<Signoff> {
        let signoff = self.signoff(id)?;
        if signoff.state != SignoffState::RequestReceived {
            return Err(AgentError::Protocol("this sign-off is not waiting for approval".into()));
        }
        let enrollment = match enrollment_id {
            Some(e) => {
                let e = self.enrollment(e)?;
                self.fits(&signoff, &e).map_err(|Refusal(_, m)| AgentError::Protocol(m))?;
                e
            }
            None => self.certificate_for(&signoff).map_err(|Refusal(_, m)| AgentError::Protocol(m))?,
        };
        let result = match signoff.mode.as_deref() {
            Some("identify" | "cosign") => self.send_brief(&signoff, &enrollment.key, Some(Self::x5c(&enrollment)), None).await,
            Some("delegate") => self.send_grant(&signoff, &enrollment).await,
            _ => self.send_consent(&signoff, &enrollment).await,
        };
        match result {
            Ok(()) => {
                self.update_signoff(id, |s| {
                    s.state = SignoffState::Approved;
                    s.enrollment_id = Some(enrollment.id.clone());
                });
            }
            Err(Refusal(code, message)) => {
                self.report(&signoff, code, &message).await;
                self.fail_signoff(id, &message);
                return Err(AgentError::Protocol(message));
            }
        }
        self.signoff(id)
    }

    /// The identity cards that can answer a request instead of a certificate: the requester takes cards of their issuer
    /// and type. They would show the person's name, and nothing else about them.
    pub fn signoff_cards(&self, id: &str) -> Result<Vec<CredentialSummary>> {
        let signoff = self.signoff(id)?;
        let fitting: Vec<String> = {
            let store = self.store();
            store.data.credentials.iter().filter(|c| card_of(c).is_some_and(|vc| card_fits(&signoff, vc))).map(|c| c.id.clone()).collect()
        };
        Ok(self.credentials().into_iter().filter(|c| fitting.contains(&c.id)).collect())
    }

    /// [`Self::approve_signoff`] with an identity card, one of [`Self::signoff_cards`]: its key signs, and the card, showing
    /// only the person's name, goes with each signature.
    pub async fn approve_signoff_with_card(&self, id: &str, credential_id: &str) -> Result<Signoff> {
        let signoff = self.signoff(id)?;
        let refuse = |m: &str| AgentError::Protocol(m.into());
        if signoff.state != SignoffState::RequestReceived {
            return Err(refuse("this sign-off is not waiting for approval"));
        }
        let (card, key, loader) = {
            let store = self.store();
            let record = store.data.credentials.iter().find(|c| c.id == credential_id).ok_or_else(|| AgentError::NotFound(format!("credential {credential_id}")))?;
            let vc = card_of(record).filter(|vc| card_fits(&signoff, vc)).ok_or_else(|| refuse("the requester doesn't take this credential"))?;
            let key = store.data.holder_keys.iter().find(|k| k.kid.as_deref().is_some_and(|kid| did_of(kid) == vc.holder));
            let key = key.and_then(|k| k.key.ed25519()).ok_or_else(|| refuse("the card's key is not one this wallet can sign with"))?;
            (vc.clone(), key.clone(), crate::ld::ld_loader(&store))
        };
        let shows = CARD_SHOWS.map(str::to_string);
        if !owt_vc::sdvc::disclosure(&card, &shows).missing.is_empty() {
            return Err(refuse("the card doesn't have its holder's name"));
        }
        let shown = tokio::task::spawn_blocking(move || owt_vc::sdvc::derive(&card, &shows, &loader))
            .await
            .map_err(|e| refuse(&format!("the card could not be processed: {e}")))?
            .map_err(|e| refuse(&e.to_string()))?;
        match self.send_brief(&signoff, &key, None, Some(shown)).await {
            Ok(()) => self.update_signoff(id, |s| {
                s.state = SignoffState::Approved;
                s.card_id = Some(credential_id.to_string());
            }),
            Err(Refusal(code, message)) => {
                self.report(&signoff, code, &message).await;
                self.fail_signoff(id, &message);
                return Err(AgentError::Protocol(message));
            }
        };
        self.signoff(id)
    }

    pub async fn decline_signoff(&self, id: &str, reason: Option<&str>) -> Result<Signoff> {
        let signoff = self.signoff(id)?;
        let thread = signoff.request_id.clone().ok_or_else(|| AgentError::Protocol("nothing to decline yet".into()))?;
        if signoff.state != SignoffState::RequestReceived {
            return Err(AgentError::Protocol("this sign-off is not waiting for approval".into()));
        }
        let decline = Message::new(DECLINE, json!({ "reason": reason.unwrap_or("declined by the wallet user") })).thid(thread);
        self.send(&signoff.connection_id, decline).await?;
        self.update_signoff(id, |s| s.state = SignoffState::Declined);
        self.signoff(id)
    }

    /// Revoke a delegation we granted: a `revoke` signed by the key that issued it. The requester sets its status bit.
    pub async fn revoke_grant(&self, grant_id: &str, reason: Option<&str>) -> Result<Grant> {
        let grant = self.grants().into_iter().find(|g| g.id == grant_id).ok_or_else(|| AgentError::NotFound(format!("grant {grant_id}")))?;
        if grant.revoked.is_some() {
            return Err(AgentError::Protocol("this delegation is already revoked".into()));
        }
        let key = self.enrollment(&grant.enrollment_id)?.key;
        let mut body = json!({ "grant_id": grant.id });
        if let Some(reason) = reason {
            body["reason"] = json!(reason);
        }
        let mut revoke = Message::new(REVOKE, body);
        self.address(&grant.connection_id, &mut revoke)?;
        attach_typed_proofs(&mut revoke, PROOF_STATEMENT, &[("proof", &key)])?;
        let reply = self.send_and_wait(&grant.connection_id, revoke).await?;
        if reply.type_ != ACK || reply.body["status"] != "revoked" {
            return Err(AgentError::Protocol(format!("the requester did not revoke it: {}", reply.body)));
        }
        self.update_grant(grant_id, |g| g.revoked = Some(format!("by you{}", reason.map(|r| format!(": {r}")).unwrap_or_default())));
        Ok(self.grants().into_iter().find(|g| g.id == grant_id).expect("still there"))
    }

    /// Open the requester's socket for a grant again (after a restart), so notices it kept for us arrive.
    pub async fn check_grant_notices(&self, grant_id: &str) -> Result<()> {
        let grant = self.grants().into_iter().find(|g| g.id == grant_id).ok_or_else(|| AgentError::NotFound(format!("grant {grant_id}")))?;
        self.send(&grant.connection_id, crate::protocols::trust_ping(true)).await
    }

    /// The newest issued certificate that fits a request.
    fn certificate_for(&self, signoff: &Signoff) -> std::result::Result<Enrollment, Refusal> {
        let mut last = Refusal(problem::UNTRUSTED_CERT, "this wallet has no signing certificate; get one under Certificates".into());
        let mut candidates: Vec<Enrollment> = self.enrollments().into_iter().filter(|e| e.state == EnrollmentState::Issued).collect();
        candidates.sort_by_key(|e| std::cmp::Reverse(e.updated_at));
        for e in candidates {
            match self.fits(signoff, &e) {
                Ok(()) => return Ok(e),
                Err(refusal) => last = refusal,
            }
        }
        Err(last)
    }

    /// Whether an enrollment's certificate can answer a request: in force, under a root the requester accepts, the
    /// agent a delegation names, and the person a consent is for.
    fn fits(&self, signoff: &Signoff, e: &Enrollment) -> std::result::Result<(), Refusal> {
        let c = e.certificate.as_ref().ok_or_else(|| Refusal(problem::UNTRUSTED_CERT, "that enrollment has no certificate".into()))?;
        if c.revoked.is_some() || c.not_after < now_seconds() {
            return Err(Refusal(problem::UNTRUSTED_CERT, format!("the certificate for {} is revoked or expired", c.email)));
        }
        let accepted: Vec<&str> = signoff.body()["x509"]["accepted_roots"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !accepted.contains(&c.root_sha256.as_str()) {
            return Err(Refusal(problem::UNTRUSTED_CERT, format!("the requester doesn't accept the CA of your certificate for {} ({})", c.email, c.trusted_via)));
        }
        if is_brief(signoff.mode.as_deref()) {
            return key_fits(signoff, &e.key_did(), Some(&c.email));
        }
        wanted_key(signoff, &e.key_did())?;
        let delegation = signoff.delegation_request();
        if signoff.mode.as_deref() == Some("delegated") && delegation.as_ref().map(|d| d.agent.as_str()) != Some(e.key_did().as_str()) {
            return Err(Refusal(problem::DELEGATION_INVALID, "the delegation is not to any of this wallet's signing keys".into()));
        }
        if let (Some(consent), "direct") = (&signoff.consent, signoff.mode.as_deref().unwrap_or_default()) {
            let subject = consent["credentialSubject"]["id"].as_str().unwrap_or_default();
            if !subject.strip_prefix("mailto:").is_some_and(|m| m.eq_ignore_ascii_case(&c.email)) {
                return Err(Refusal(problem::EMAIL_MISMATCH, format!("the consent names {subject}, not your certificate's {}", c.email)));
            }
        }
        Ok(())
    }

    fn x5c(e: &Enrollment) -> std::result::Result<Vec<String>, Refusal> {
        let pem = &e.certificate.as_ref().ok_or_else(|| Refusal(problem::UNTRUSTED_CERT, "no certificate".into()))?.chain_pem;
        let chain = owt_vc::x509::parse_pem_chain(pem).map_err(|err| Refusal(problem::UNTRUSTED_CERT, err.to_string()))?;
        Ok(chain.iter().map(|c| c.to_base64()).collect())
    }

    async fn send_consent(&self, signoff: &Signoff, e: &Enrollment) -> std::result::Result<(), Refusal> {
        let thread = signoff.request_id.clone().unwrap_or_default();
        let mut attachments = vec![attach("x5c", "application/pkix-cert", json!({ "json": Self::x5c(e)? }))];
        let failed = |err: owt_vc::Error| Refusal(problem::PAYLOAD_MISMATCH, err.to_string());
        if let Some(mut delegation) = signoff.delegation.clone() {
            let ours = vc::verify_proofs(&delegation).map_err(failed)?.iter().any(|p| p.signer() == e.key_did());
            if !ours {
                vc::add_proof(&mut delegation, &e.key, &now_rfc3339()).map_err(failed)?;
            }
            attachments.push(attach("delegation", "application/vc", json!({ "json": delegation })));
        }
        if let Some(mut consent) = signoff.consent.clone() {
            vc::add_proof(&mut consent, &e.key, &now_rfc3339()).map_err(failed)?;
            attachments.push(attach("consent", "application/vc", json!({ "json": consent })));
        }
        let challenge = signoff.body()["challenge"].clone();
        let mut message = Message::new(CONSENT, json!({ "challenge": challenge, "signer_key": e.key_did() })).thid(thread);
        message.attachments = Some(attachments);
        self.signed_send(&signoff.connection_id, message, &e.key).await
    }

    /// Answer `identify` or `cosign`: the credentials, signed, in a message signed by the same key. A person who gives
    /// consent says in each signature who they are, with their certificate's chain or their card; one who asks for it signs
    /// for the finished file later, with that certificate.
    async fn send_brief(
        &self,
        signoff: &Signoff,
        key: &Ed25519KeyPair,
        x5c: Option<std::result::Result<Vec<String>, Refusal>>,
        card: Option<Value>,
    ) -> std::result::Result<(), Refusal> {
        let x5c = x5c.transpose()?;
        let did = vc::did_key_of(key);
        let mut attachments = vec![];
        let identity = match (&x5c, card) {
            (Some(chain), _) => json!({ "type": "x509", "x5c": chain }),
            (None, Some(card)) => json!({ "type": "credential", "credential": card }),
            (None, None) => Value::Null,
        };
        if let Some(chain) = &x5c {
            attachments.push(attach("x5c", "application/pkix-cert", json!({ "json": chain })));
        } else if signoff.credentials.is_empty() {
            attachments.push(attach("card", "application/vc", json!({ "json": identity["credential"] })));
        }
        for (n, credential) in signoff.credentials.iter().enumerate() {
            let mut credential = credential.clone();
            let asks = credential["issuer"] == did.as_str();
            // Not before it was asked for, if the requester's clock is a little ahead
            let asked = owt_vc::time::parse_datetime(credential["validFrom"].as_str().unwrap_or_default()).unwrap_or_default();
            let created = owt_vc::time::format_datetime(asked.max(now_seconds() as i64));
            vc::add_proof_as(&mut credential, key, &created, (!asks).then(|| identity.clone())).map_err(|err| Refusal(problem::CONSENT_TAMPERED, err.to_string()))?;
            attachments.push(attach(&credential_attachment(n), "application/vc", json!({ "json": credential })));
        }
        let mut message = Message::new(CONSENT, json!({ "challenge": signoff.body()["challenge"], "signer_key": did })).thid(signoff.request_id.clone().unwrap_or_default());
        message.attachments = Some(attachments);
        self.signed_send(&signoff.connection_id, message, key).await
    }

    async fn send_grant(&self, signoff: &Signoff, e: &Enrollment) -> std::result::Result<(), Refusal> {
        let thread = signoff.request_id.clone().unwrap_or_default();
        let d = signoff.delegation_request().ok_or_else(|| Refusal(problem::DELEGATION_INVALID, "no delegation".into()))?;
        let email = e.certificate.as_ref().map(|c| c.email.clone()).unwrap_or_default();
        let challenge = signoff.body()["challenge"].as_str().unwrap_or_default().to_string();
        let mut credential = d.credential(&format!("urn:uuid:{}", uuid::Uuid::new_v4()), &e.key_did(), &format!("mailto:{email}"), &thread, &challenge);
        vc::add_proof(&mut credential, &e.key, &now_rfc3339()).map_err(|err| Refusal(problem::DELEGATION_INVALID, err.to_string()))?;
        let mut message = Message::new(GRANT, json!({ "challenge": challenge, "signer_key": e.key_did() })).thid(thread);
        message.attachments = Some(vec![
            attach("x5c", "application/pkix-cert", json!({ "json": Self::x5c(e)? })),
            attach("delegation", "application/vc", json!({ "json": credential })),
        ]);
        self.signed_send(&signoff.connection_id, message, &e.key).await
    }

    async fn signed_send(&self, connection_id: &str, mut message: Message, key: &Ed25519KeyPair) -> std::result::Result<(), Refusal> {
        let fail = |err: AgentError| Refusal(problem::PAYLOAD_MISMATCH, err.to_string());
        self.address(connection_id, &mut message).map_err(fail)?;
        attach_typed_proofs(&mut message, PROOF_STATEMENT, &[("proof", key)]).map_err(fail)?;
        self.send(connection_id, message).await.map_err(fail)
    }

    /// Tell the requester why we stop (Report Problem 2.0 on the exchange's thread).
    async fn report(&self, signoff: &Signoff, code: &str, comment: &str) {
        let Some(thread) = signoff.request_id.clone() else { return };
        let report = Message::new(crate::protocols::PROBLEM_REPORT, json!({ "code": code, "comment": comment })).pthid(thread);
        if let Err(error) = self.send(&signoff.connection_id, report).await {
            tracing::warn!(%error, "could not send a sign-off problem report");
        }
    }

    fn update_signoff(&self, id: &str, change: impl FnOnce(&mut Signoff)) -> Option<Signoff> {
        let updated = {
            let mut store = self.store();
            let s = store.data.signoffs.iter_mut().find(|s| s.id == id)?;
            change(s);
            s.updated_at = now_seconds();
            let updated = s.clone();
            if let Err(error) = store.save() {
                tracing::warn!(%error, "could not save a sign-off");
            }
            updated
        };
        if !updated.state.is_open() && updated.state != SignoffState::Granted {
            self.inner.websocket_only.lock().unwrap().remove(&updated.connection_id);
        }
        self.emit(AgentEvent::SignoffUpdated { signoff: updated.public() });
        Some(updated)
    }

    fn fail_signoff(&self, id: &str, error: &str) {
        self.update_signoff(id, |s| {
            s.state = SignoffState::Failed;
            s.error = Some(error.to_string());
        });
    }

    fn update_grant(&self, id: &str, change: impl FnOnce(&mut Grant)) {
        let updated = {
            let mut store = self.store();
            let Some(g) = store.data.grants.iter_mut().find(|g| g.id == id) else { return };
            change(g);
            let updated = g.clone();
            if let Err(error) = store.save() {
                tracing::warn!(%error, "could not save a grant");
            }
            updated
        };
        self.emit(AgentEvent::GrantUpdated { grant: serde_json::to_value(&updated).unwrap_or_default() });
    }

    /// A Sign-off message, or a problem report on a sign-off's thread. Returns whether it was one of ours.
    pub(crate) async fn handle_signoff_message(&self, connection_id: &str, message: &Message) -> Result<bool> {
        if matches!(message.type_.as_str(), NOTICE | REVOKE) {
            return self.handle_grant_message(connection_id, message);
        }
        let thread = message.thid.as_deref().or(message.pthid.as_deref());
        let signoff = {
            let store = self.store();
            let on_connection = store.data.signoffs.iter().filter(|s| s.connection_id == connection_id);
            match message.type_.as_str() {
                REQUEST => on_connection.clone().find(|s| s.state == SignoffState::Connecting).cloned(),
                _ => on_connection.clone().find(|s| s.request_id.is_some() && s.request_id.as_deref() == thread).cloned(),
            }
        };
        let Some(signoff) = signoff else { return Ok(false) };
        if !signoff.state.is_open() {
            return Ok(true);
        }
        match message.type_.as_str() {
            REQUEST => self.take_request(&signoff, message).await,
            SIGN_REQUEST => self.sign(&signoff, message).await,
            ACK => self.take_ack(&signoff, message).await,
            crate::protocols::PROBLEM_REPORT => {
                let code = message.body_str("code").unwrap_or_default();
                let comment = message.body_str("comment").unwrap_or_default();
                self.fail_signoff(&signoff.id, &format!("{comment} ({code})"));
            }
            DECLINE => self.fail_signoff(&signoff.id, "the requester withdrew the request"),
            other => tracing::debug!(r#type = other, "ignoring a sign-off message"),
        }
        Ok(true)
    }

    async fn take_request(&self, signoff: &Signoff, message: &Message) {
        let thumbnail = message.attachments.iter().flatten().find(|a| a.id.as_deref() == Some("thumb")).and_then(|a| {
            Some((a.media_type.clone().unwrap_or_else(|| "image/jpeg".into()), a.data.get("base64")?.as_str()?.to_string()))
        });
        let mut updated = signoff.clone();
        updated.request_id = Some(message.id.clone());
        updated.mode = message.body_str("mode").map(str::to_string);
        updated.request = Some(message.body.clone());
        updated.expires_time = message.expires_time;
        updated.thumbnail = thumbnail;
        updated.consent = json_attachment(message, "consent");
        updated.agreement = json_attachment(message, "agreement");
        updated.delegation = json_attachment(message, "delegation");
        updated.credentials = (0..=MAX_CREDENTIALS).map_while(|n| json_attachment(message, &credential_attachment(n))).collect();
        let mut checked = check_request(&updated, message);
        if checked.is_ok() {
            match self.check_requester(&signoff.connection_id, message).await {
                Ok(requester) => updated.requester = Some(requester),
                Err(why) => checked = Err(Refusal(problem::REQUESTER_UNVERIFIED, why)),
            }
        }
        if checked.is_ok() {
            if let Some(question) = updated.consent.as_ref().and_then(owt_vc::trqp::w3c_issuer_question) {
                updated.consent_issuer = self.issuer_trust(&question).await;
            }
        }
        let blocker = checked.is_ok().then(|| self.certificate_for(&updated).err().map(|Refusal(_, m)| m)).flatten();
        match checked {
            Ok(()) => {
                self.update_signoff(&signoff.id, |s| {
                    *s = Signoff { state: SignoffState::RequestReceived, blocker, updated_at: s.updated_at, ..updated };
                });
            }
            Err(Refusal(code, comment)) => {
                self.update_signoff(&signoff.id, |s| *s = Signoff { updated_at: s.updated_at, ..updated.clone() });
                self.report(&updated, code, &comment).await;
                let extra = problem_text(code);
                self.fail_signoff(&signoff.id, &format!("refused the request: {comment}{}", if extra.is_empty() { String::new() } else { format!(" ({extra})") }));
            }
        }
    }

    /// Check a `sign-request` against what the person approved, and sign it.
    async fn sign(&self, signoff: &Signoff, message: &Message) {
        let refuse = |m: String| Refusal(problem::PAYLOAD_MISMATCH, m);
        let checked = (|| {
            if signoff.state != SignoffState::Approved || signoff.mode.as_deref() == Some("delegate") || is_brief(signoff.mode.as_deref()) {
                return Err(refuse("no consent was given in this thread".into()));
            }
            if message.expires_time.is_some_and(|t| t < now_seconds()) {
                return Err(Refusal(problem::EXPIRED, "the sign-request has expired".into()));
            }
            if message.body_str("alg") != Some("Ed25519") {
                return Err(refuse(format!("unsupported alg {:?}", message.body_str("alg"))));
            }
            let tbs = URL_SAFE_NO_PAD
                .decode(message.body_str("to_be_signed").unwrap_or_default().trim_end_matches('='))
                .map_err(|_| refuse("to_be_signed is not base64url".into()))?;
            let enrollment = signoff.enrollment_id.as_deref().and_then(|id| self.enrollment(id).ok()).ok_or_else(|| refuse("the certificate is gone".into()))?;
            let chain = owt_vc::x509::parse_pem_chain(&enrollment.certificate.as_ref().map(|c| c.chain_pem.clone()).unwrap_or_default()).map_err(|e| refuse(e.to_string()))?;
            let decoded = vc::decode_sig_structure(&tbs).map_err(|e| refuse(e.to_string()))?;
            let mut announced = signoff.announced();
            if signoff.consent.is_some() && !announced.iter().any(|l| l == vc::CONSENT_LABEL) {
                announced.push(vc::CONSENT_LABEL.into());
            }
            decoded.check(&announced, &signoff.roles(), chain[0].der()).map_err(|e| refuse(e.to_string()))?;
            if signoff.consent.is_some() && !decoded.referenced.iter().any(|l| l == vc::CONSENT_LABEL) {
                return Err(refuse("the cosigned consent is not referenced".into()));
            }
            for (label, content) in signoff.announced_content() {
                let bytes = attachment(message, label).and_then(|d| STANDARD.decode(d.get("base64")?.as_str()?).ok());
                let bytes = bytes.ok_or_else(|| Refusal(problem::ASSERTION_MISMATCH, format!("the bytes of {label} are missing")))?;
                decoded.check_assertion(label, content, &bytes).map_err(|e| Refusal(problem::ASSERTION_MISMATCH, e.to_string()))?;
            }
            let signature = enrollment.key.sign(&tbs);
            Ok((tbs, signature))
        })();
        match checked {
            Ok((tbs, signature)) => {
                let thread = signoff.request_id.clone().unwrap_or_default();
                let reply = Message::new(SIGNATURE, json!({ "signature": URL_SAFE_NO_PAD.encode(signature) })).thid(thread);
                if let Err(error) = self.send(&signoff.connection_id, reply).await {
                    self.fail_signoff(&signoff.id, &error.to_string());
                    return;
                }
                self.update_signoff(&signoff.id, |s| {
                    s.state = SignoffState::SignatureSent;
                    s.to_be_signed = Some(URL_SAFE_NO_PAD.encode(&tbs));
                    s.signature = Some(URL_SAFE_NO_PAD.encode(signature));
                });
            }
            Err(Refusal(code, comment)) => {
                self.report(signoff, code, &comment).await;
                self.fail_signoff(&signoff.id, &format!("refused to sign: {comment}"));
            }
        }
    }

    async fn take_ack(&self, signoff: &Signoff, message: &Message) {
        if signoff.mode.as_deref() == Some("delegate") {
            let credential = json_attachment(message, "delegation");
            let grant_id = message.body_str("grant_id").map(str::to_string);
            let enrollment = signoff.enrollment_id.clone().unwrap_or_default();
            let our_key = self.enrollment(&enrollment).map(|e| e.key_did()).unwrap_or_default();
            let checked = match (&credential, &grant_id) {
                (Some(c), Some(id)) if c["id"] == id.as_str() => vc::verify_proofs(c).map_err(|e| e.to_string()).and_then(|proofs| {
                    let first_ours = proofs.first().is_some_and(|p| p.signer() == our_key);
                    if proofs.is_empty() || proofs.len() > 2 || !first_ours || !proofs.iter().all(|p| p.valid) {
                        Err("the delegation returned does not carry our proof (and at most the agent's)".to_string())
                    } else {
                        Ok(())
                    }
                }),
                _ => Err("the ack has no delegation, or names another".into()),
            };
            match checked {
                Ok(()) => {
                    let grant = Grant {
                        id: grant_id.clone().unwrap_or_default(),
                        connection_id: signoff.connection_id.clone(),
                        signoff_id: signoff.id.clone(),
                        enrollment_id: enrollment,
                        credential: credential.unwrap_or_default(),
                        notices: vec![],
                        revoked: None,
                        created_at: now_seconds(),
                    };
                    {
                        let mut store = self.store();
                        store.data.grants.push(grant.clone());
                        let _ = store.save();
                    }
                    self.emit(AgentEvent::GrantUpdated { grant: serde_json::to_value(&grant).unwrap_or_default() });
                    self.update_signoff(&signoff.id, |s| {
                        s.state = SignoffState::Granted;
                        s.ack = Some(message.body.clone());
                    });
                }
                Err(error) => self.fail_signoff(&signoff.id, &error),
            }
            return;
        }
        if is_brief(signoff.mode.as_deref()) {
            self.update_signoff(&signoff.id, |s| {
                s.ack = Some(message.body.clone());
                s.state = SignoffState::Signed;
            });
            return;
        }
        let confirmed = (|| {
            let tbs = URL_SAFE_NO_PAD.decode(signoff.to_be_signed.as_deref().ok_or("we signed nothing")?).map_err(|_| "to_be_signed")?;
            let signature = URL_SAFE_NO_PAD.decode(signoff.signature.as_deref().ok_or("we signed nothing")?).map_err(|_| "signature")?;
            let identity = attachment(message, "identity").and_then(|d| d.get("base64")?.as_str()).ok_or("the ack has no identity assertion")?;
            let identity = STANDARD.decode(identity).map_err(|_| "the identity assertion is not base64")?;
            let decoded = vc::decode_sig_structure(&tbs).map_err(|e| e.to_string())?;
            decoded.confirm(&identity, &signature).map_err(|e| e.to_string())
        })();
        let error = confirmed.as_ref().err().cloned();
        if let Some(error) = &error {
            self.report(signoff, problem::ASSERTION_MISMATCH, error).await;
        }
        self.update_signoff(&signoff.id, |s| {
            s.ack = Some(message.body.clone());
            s.state = if error.is_none() { SignoffState::Signed } else { SignoffState::Unconfirmed };
            s.error = error.map(|e| format!("the identity assertion in the manifest could not be confirmed: {e}"));
        });
    }

    fn handle_grant_message(&self, connection_id: &str, message: &Message) -> Result<bool> {
        let grant_id = message.body_str("grant_id").unwrap_or_default().to_string();
        let known = self.store().data.grants.iter().any(|g| g.id == grant_id && g.connection_id == connection_id);
        if !known {
            return Ok(false);
        }
        match message.type_.as_str() {
            NOTICE => self.update_grant(&grant_id, |g| g.notices.push(message.body.clone())),
            _ => {
                let reason = message.body_str("reason").map(|r| format!(": {r}")).unwrap_or_default();
                self.update_grant(&grant_id, |g| {
                    g.revoked.get_or_insert_with(|| format!("by the requester{reason}"));
                });
            }
        }
        Ok(true)
    }
}

fn credential_attachment(n: usize) -> String {
    format!("credential-{n}")
}

/// A credential that may be an identity card: a W3C credential with selective disclosure that still stands.
fn card_of(record: &CredentialRecord) -> Option<&VerifiedSdCredential> {
    match &record.credential {
        StoredCredential::Sd(vc) if record.is_usable() && !vc.is_expired(now_seconds()) => Some(vc),
        _ => None,
    }
}

fn card_fits(s: &Signoff, card: &VerifiedSdCredential) -> bool {
    let wanted = s.body()["cards"].as_array().into_iter().flatten().any(|c| c["issuer"] == card.issuer.as_str() && c["type"] == card.type_id.as_str());
    // One who asks for consent signs the finished file too, which takes a certificate
    wanted && is_brief(s.mode.as_deref()) && !s.credentials.iter().any(asked_by_signer) && key_fits(s, &card.holder, None).is_ok()
}

/// Whether we are to sign a credential as the one who asks for the consent: nobody signed it yet.
fn asked_by_signer(credential: &Value) -> bool {
    credential.get("proof").is_none()
}

/// A requester may name the key that must answer: the one that signed before.
fn wanted_key(s: &Signoff, did: &str) -> std::result::Result<(), Refusal> {
    match s.body()["signer_key"].as_str() {
        Some(wanted) if wanted != did => Err(Refusal(problem::UNTRUSTED_CERT, "the requester asks for the key that signed before, which is not this one".into())),
        _ => Ok(()),
    }
}

/// Whether a key of ours can answer an `identify` or `cosign` request.
fn key_fits(s: &Signoff, did: &str, email: Option<&str>) -> std::result::Result<(), Refusal> {
    wanted_key(s, did)?;
    for credential in &s.credentials {
        let issuer = credential["issuer"].as_str().unwrap_or_default();
        if asked_by_signer(credential) != (issuer == did) {
            return Err(Refusal(problem::UNTRUSTED_CERT, format!("the consent is asked for by {issuer}, which is {}this key", if issuer == did { "" } else { "not " })));
        }
        let subject = credential["credentialSubject"]["id"].as_str().unwrap_or_default();
        let ours = match subject.strip_prefix("mailto:") {
            Some(m) => email.is_some_and(|e| m.eq_ignore_ascii_case(e)),
            None => subject.starts_with("https://") || subject == did,
        };
        if !asked_by_signer(credential) && !ours {
            return Err(Refusal(problem::EMAIL_MISMATCH, format!("the consent names {subject}, not you")));
        }
    }
    Ok(())
}

/// The credentials of a `cosign` request: consents for one file, all to sign as the one who asks or all as one who
/// gives, in which case the one who asks has signed them.
fn check_credentials(s: &Signoff) -> std::result::Result<(), Refusal> {
    let tampered = |m: String| Refusal(problem::CONSENT_TAMPERED, m);
    let first = s.credentials.first().ok_or_else(|| tampered("there is no credential to sign".into()))?;
    if s.credentials.len() > MAX_CREDENTIALS {
        return Err(Refusal(problem::TOO_LARGE, format!("more than {MAX_CREDENTIALS} credentials")));
    }
    for c in &s.credentials {
        let is_consent = c["type"].as_array().is_some_and(|t| t.iter().any(|t| t == "CawgConsentCredential"));
        if !is_consent || c["issuer"].as_str().is_none_or(|i| !i.starts_with("did:key:")) {
            return Err(tampered("not a consent credential".into()));
        }
        if asked_by_signer(c) != asked_by_signer(first) || c["credentialSubject"]["assetBinding"] != first["credentialSubject"]["assetBinding"] {
            return Err(tampered("the credentials are for different files, or of different parties".into()));
        }
        let asked = c["validFrom"].as_str().and_then(owt_vc::time::parse_datetime);
        if asked.is_none_or(|at| at > now_seconds() as i64 + CLOCK_SKEW) {
            return Err(tampered("the consent starts in the future".into()));
        }
        if !asked_by_signer(c) {
            let proofs = vc::verify_proofs(c).map_err(|e| tampered(e.to_string()))?;
            if !matches!(proofs.as_slice(), [p] if p.valid && c["issuer"] == p.signer()) {
                return Err(tampered("the one who asks for the consent has not signed it".into()));
            }
        }
    }
    Ok(())
}

/// What a wallet checks of a request before showing it, whatever certificate answers.
fn check_request(s: &Signoff, message: &Message) -> std::result::Result<(), Refusal> {
    let body = s.body();
    let mode = s.mode.as_deref().unwrap_or_default();
    let payload = |m: &str| Refusal(problem::PAYLOAD_MISMATCH, m.to_string());
    let invalid = |m: String| Refusal(problem::DELEGATION_INVALID, m);
    match mode {
        "direct" | "delegated" | "cosign" if body.get("asset").is_none_or(Value::is_null) => return Err(payload("the request has no asset")),
        "direct" | "delegated" | "delegate" | "identify" | "cosign" => {}
        other => return Err(Refusal(problem::UNSUPPORTED_MODE, format!("mode `{other}` is not supported"))),
    }
    if message.expires_time.is_some_and(|t| t < now_seconds()) {
        return Err(Refusal(problem::EXPIRED, "the request has expired".into()));
    }
    if message.pthid.as_deref() != Some(s.invitation_id.as_str()) {
        return Err(payload("the request is not tied to the invitation this wallet accepted"));
    }
    if !body["x509"]["alg"].as_array().is_some_and(|a| a.iter().any(|v| v == "Ed25519")) {
        return Err(Refusal(problem::UNTRUSTED_CERT, "the requester does not accept Ed25519".into()));
    }
    if body["challenge"].as_str().is_none_or(str::is_empty) {
        return Err(Refusal(problem::INVALID_CHALLENGE, "the request has no challenge".into()));
    }
    if s.thumbnail.as_ref().is_some_and(|(_, b)| b.len() > MAX_THUMBNAIL * 4 / 3 + 4) {
        return Err(Refusal(problem::TOO_LARGE, "the thumbnail is over 256 KB".into()));
    }
    let announced = s.announced();
    if s.body()["assertions"].as_array().into_iter().flatten().any(|a| a["label"] == "cawg.registry" && a.get("content").is_none()) {
        return Err(payload("`cawg.registry` is announced without what it says"));
    }
    if is_brief(Some(mode)) {
        if !announced.is_empty() || !s.roles().is_empty() || s.consent.is_some() || s.delegation.is_some() || body.get("delegation").is_some() {
            return Err(payload("the request has parts of another mode"));
        }
        return if mode == "cosign" { check_credentials(s) } else if s.credentials.is_empty() { Ok(()) } else { Err(payload("`identify` signs no credentials")) };
    }
    if !s.credentials.is_empty() {
        return Err(payload("only `cosign` signs credentials"));
    }
    let delegation = s.delegation_request();
    let now = now_seconds() as i64;
    match mode {
        "delegate" => {
            if body.get("asset").is_some_and(|a| !a.is_null()) || s.consent.is_some() {
                return Err(invalid("a delegate request carries no asset or consent".into()));
            }
            delegation.as_ref().ok_or_else(|| invalid("a delegate request needs `delegation`".into()))?.check_grantable(now).map_err(|e| invalid(e.to_string()))?;
        }
        "delegated" => {
            let d = delegation.as_ref().ok_or_else(|| invalid("a delegated request needs `delegation`".into()))?;
            let held = s.delegation.as_ref().ok_or_else(|| invalid("no delegation credential is attached".into()))?;
            vc::check_held_delegation(held, &d.agent, d.principal.as_deref(), &d.scope, now).map_err(|p| match p {
                DelegationProblem::OutOfScope(m) => Refusal(problem::OUT_OF_SCOPE, m),
                DelegationProblem::Invalid(m) => invalid(m),
            })?;
            if !announced.iter().any(|l| l == vc::DELEGATION_LABEL) {
                return Err(invalid("`cawg.delegation` is not announced".into()));
            }
        }
        _ => {}
    }
    match (body.get("consent").filter(|c| !c.is_null()), &s.consent) {
        (None, None) => Ok(()),
        (Some(_), Some(credential)) => check_consent(s, credential, delegation.as_ref()),
        _ => Err(Refusal(problem::CONSENT_TAMPERED, "`consent` and the consent attachment must come together".into())),
    }
}

/// A consent credential to cosign: its issuer signed it, it is announced, its private agreement matches, and under
/// a delegation it is for the principal, names the delegation as evidence, and stays within its uses. (Whether it
/// names the certificate's email is checked against the certificate.)
fn check_consent(s: &Signoff, credential: &Value, delegation: Option<&DelegationRequest>) -> std::result::Result<(), Refusal> {
    let tampered = |m: String| Refusal(problem::CONSENT_TAMPERED, m);
    let proofs = vc::verify_proofs(credential).map_err(|e| tampered(e.to_string()))?;
    let issuer = credential["issuer"].as_str().unwrap_or_default();
    if proofs.is_empty() || !proofs.iter().all(|p| p.valid) || !proofs.iter().any(|p| p.signer() == issuer) {
        return Err(tampered("the consent credential has no valid issuer proof".into()));
    }
    if !s.announced().iter().any(|l| l == vc::CONSENT_LABEL) {
        return Err(tampered("consent is attached but `cawg.consent` is not announced".into()));
    }
    if let Some(revealed) = &s.agreement {
        let salt = STANDARD.decode(revealed["salt"].as_str().unwrap_or_default()).map_err(|_| tampered("the agreement's salt is not base64".into()))?;
        let digest = vc::private_terms_digest(&salt, &revealed["agreement"]).map_err(|e| tampered(e.to_string()))?;
        if credential["credentialSubject"]["privateTermsDigest"]["digest"] != digest.as_str() {
            return Err(tampered("the private agreement does not match the credential's privateTermsDigest".into()));
        }
    }
    if s.mode.as_deref() == Some("delegated") {
        let d = delegation.ok_or_else(|| tampered("no delegation".into()))?;
        let subject = credential["credentialSubject"]["id"].as_str().unwrap_or_default();
        let principal = d.principal.as_deref().unwrap_or_default();
        if !subject.eq_ignore_ascii_case(principal) {
            return Err(Refusal(problem::EMAIL_MISMATCH, format!("the consent names {subject}, not the principal {principal}")));
        }
        let held = vc::consent_evidence(credential).ok_or_else(|| tampered("the consent does not carry the delegation as evidence".into()))?;
        if held["credentialSubject"]["id"] != d.agent.as_str() {
            return Err(tampered("the consent's evidence is not a delegation to this agent".into()));
        }
        let granted: Scope = serde_json::from_value(held["credentialSubject"]["scope"].clone()).map_err(|e| tampered(format!("scope: {e}")))?;
        let uses = vc::consent_uses(credential);
        if uses.is_empty() || !uses.iter().all(|u| granted.uses.contains(u)) {
            return Err(Refusal(problem::OUT_OF_SCOPE, format!("the consent allows {} but the delegation covers {}", uses.join(", "), granted.uses.join(", "))));
        }
    }
    Ok(())
}
