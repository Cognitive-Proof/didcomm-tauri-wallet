//! CAWG Sign-off 1.0, as the wallet (did-com-o-tron's protocol): sign CAWG identity assertions for C2PA manifests
//! with a certificate from [`crate::cawg`], cosign consent credentials, and grant and revoke delegations.
//!
//! Modes:
//! - `direct`: the person signs an asset. `request` → (approve) `consent` → `sign-request` → `signature` → `ack`
//! - `delegate`: the person lets an agent sign for them. `request` → (approve) `grant` → `ack` with the delegation;
//!   then `notice`s of what was signed under it, and `revoke` from either side
//! - `accept`: this wallet is the agent of such a delegation. `request` → (approve) `acceptance`, with the delegation
//!   countersigned → `ack`. Until then nobody can sign under it
//! - `delegated`: this wallet is the agent, signing under a delegation it accepted, which the requester relays
//! - `identify`: the person shows who they are, with a certificate (or a key they used before). `request` → (approve)
//!   `consent` → `ack`
//! - `cosign`: the person signs consent credentials for a file that is finished later: as the one who asks for consent
//!   (the credentials' issuer), or as one who gives it, with a certificate or an identity card. Same messages
//!
//! `delegate` also has a form where a capability (ZCAP) is granted instead of a credential: see [`crate::zcap`].
//!
//! A requester invites (goal code `cawg.signoff` or `cawg.delegate`), the wallet connects on its WebSocket and pings,
//! and the requester sends its `request`. The wallet checks who asks (see [`crate::requester`]), and the request waits for [`Agent::approve_signoff`] or [`Agent::decline_signoff`].
//! The `sign-request` that follows is checked against what was shown (the announced assertions plus the hard
//! binding, the roles, `cawg.x509.cose` with EdDSA, our certificate) and signed without asking again, as the
//! person approved it. The `ack` returns the finished identity assertion, which the wallet confirms against what it
//! signed.
//!
//! `consent`, `grant`, `acceptance` and `revoke` carry a proof by the certificate's key (the did:key), as in enrollment, and a
//! requester's `revoke` one by its did:web (see [`crate::exchange`]).
//!
//! The wallet doesn't get the original file, so all it can say of an asset is what the requester shows ([`PREVIEW`]).

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use owt_didcomm::did::did_of;
use owt_didcomm::message::{now_seconds, Attachment};
use owt_didcomm::{Ed25519KeyPair, Message};
use owt_vc::cawg::{self as vc, DelegationProblem, DelegationRequest, Scope};
use owt_vc::sdvc::VerifiedSdCredential;
use owt_vc::x509::{verify_chain, Certificate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::agent::{Agent, AgentEvent, OutOfBandInvitation};
use crate::cawg::{Enrollment, EnrollmentState, DOCUMENT_SIGNING};
use crate::credentials::CredentialSummary;
use crate::error::{AgentError, Result};
use crate::exchange::{attach_proofs, check_lifetime, check_shape, Fault, CLOCK_SKEW, DAY, PROOF};
use crate::oid4vp::TrustUse;
use crate::requester::{RequesterCheck, StatusFault, REQUESTER_PROOF};
use crate::store::{CredentialRecord, StoredCredential};
use crate::zcap;

pub const PIURI: &str = "https://cawg.io/protocols/cawg-signoff/1.0";
pub const REQUEST: &str = "https://cawg.io/protocols/cawg-signoff/1.0/request";
pub const CONSENT: &str = "https://cawg.io/protocols/cawg-signoff/1.0/consent";
pub const SIGN_REQUEST: &str = "https://cawg.io/protocols/cawg-signoff/1.0/sign-request";
pub const SIGNATURE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/signature";
pub const ACK: &str = "https://cawg.io/protocols/cawg-signoff/1.0/ack";
pub const DECLINE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/decline";
pub const GRANT: &str = "https://cawg.io/protocols/cawg-signoff/1.0/grant";
pub const ACCEPTANCE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/acceptance";
pub const NOTICE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/notice";
pub const REVOKE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/revoke";
/// Goal codes of a requester's invitations: to sign (or sign as an agent), and to grant a delegation.
pub const GOAL_SIGNOFF: &str = "cawg.signoff";
pub const GOAL_DELEGATE: &str = "cawg.delegate";

/// Whether the wallet only signs its `consent` message (and what is attached to it), and nothing after.
fn is_brief(mode: Option<&str>) -> bool {
    matches!(mode, Some("identify" | "cosign"))
}

/// How sure the wallet is of the asset: it saw the requester's thumbnail and summaries, and no more.
pub const PREVIEW: &str = "preview";

/// All an identity card shows with a consent: the file it goes into is public.
const CARD_SHOWS: [&str; 2] = ["/credentialSubject/given_name", "/credentialSubject/family_name"];
const MAX_CREDENTIALS: usize = 100;
/// The longest certificate chain of a principal.
const MAX_CHAIN: usize = 5;
const MAX_THUMBNAIL: usize = 256 * 1024;

/// Report Problem 2.0 codes.
pub mod problem {
    pub const EXPIRED: &str = "e.p.msg.cawg-signoff.expired";
    pub const INVALID_CHALLENGE: &str = "e.p.msg.cawg-signoff.invalid-challenge";
    pub const UNTRUSTED_CERT: &str = "e.p.msg.cawg-signoff.untrusted-cert";
    pub const EMAIL_MISMATCH: &str = "e.p.msg.cawg-signoff.email-mismatch";
    pub const DID_MISMATCH: &str = "e.p.msg.cawg-signoff.did-mismatch";
    pub const CONSENT_TAMPERED: &str = "e.p.msg.cawg-signoff.consent-tampered";
    pub const DELEGATION_INVALID: &str = "e.p.msg.cawg-signoff.delegation-invalid";
    pub const OUT_OF_SCOPE: &str = "e.p.msg.cawg-signoff.out-of-scope";
    pub const PAYLOAD_MISMATCH: &str = "e.p.msg.cawg-signoff.payload-mismatch";
    pub const ASSERTION_MISMATCH: &str = "e.p.msg.cawg-signoff.assertion-mismatch";
    pub const UNSUPPORTED_MODE: &str = "e.p.msg.cawg-signoff.unsupported-mode";
    pub const TOO_LARGE: &str = "e.p.msg.cawg-signoff.too-large";
    pub const KEY_BINDING: &str = "e.p.msg.cawg-signoff.key-binding";
    pub const DELEGATION_REVOKED: &str = "e.p.msg.cawg-signoff.delegation-revoked";
    pub const STATUS_UNAVAILABLE: &str = "e.p.msg.cawg-signoff.status-unavailable";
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
    /// We consented, granted or accepted; waiting for the requester.
    Approved,
    /// We signed; waiting for the requester's ack.
    SignatureSent,
    /// Signed, and the identity assertion in the manifest is what we signed.
    Signed,
    /// Signed, but the requester didn't show the identity assertion, or it isn't what we signed.
    Unconfirmed,
    /// The delegation was granted (see [`Grant`]).
    Granted,
    /// `accept`: we may sign under the delegation from now on.
    Accepted,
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
    /// `direct`, `delegate`, `accept`, `delegated`, `identify` or `cosign`.
    pub mode: Option<String>,
    /// The request's body (purpose, requester, asset, assertions, roles, delegation…).
    pub request: Option<Value>,
    /// Whether the requester is the `requester_did` it says it is. None before its request, and in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<RequesterCheck>,
    pub expires_time: Option<u64>,
    /// The thumbnail's media type, and its base64 as it came: see [`picture`].
    pub thumbnail: Option<(String, String)>,
    /// The consent credential to cosign (issuer proof applied), and the private agreement behind its digest.
    pub consent: Option<Value>,
    pub agreement: Option<Value>,
    /// `cosign`: the consent credentials to sign.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<Value>,
    /// The private agreements behind them, null for one that has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agreements: Vec<Value>,
    /// How far the wallet checked the asset: [`PREVIEW`], when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance: Option<String>,
    /// What trust registries say about the consent credential's issuer (see [`crate::trqp`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_issuer: Option<crate::trqp::IssuerTrust>,
    /// `delegated`: the delegation we sign under, as relayed. `accept`: the one offered, with our proof once we sent it.
    pub delegation: Option<Value>,
    /// `accept`: the certificate chain of whose delegation it is (base64 DER, leaf first).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principal_x5c: Vec<String>,
    pub state: SignoffState,
    /// `delegate` and `accept`: when the certificate that would grant or accept it ends, if that is before the delegation does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_early: Option<u64>,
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
    /// `delegate` with a capability: the key made for this request, until it is answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fresh_key: Option<Ed25519KeyPair>,
    /// `delegate` with a capability: what we answered, until the requester confirms it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending: Option<zcap::Pending>,
}

impl Signoff {
    pub(crate) fn body(&self) -> &Value {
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

    /// A message of ours in this exchange, good until it ends.
    pub(crate) fn until(&self, message: Message) -> Message {
        message.expires_time(self.expires_time.unwrap_or_else(|| now_seconds() + DAY))
    }

    /// `accept`: the name in the certificate of the one who delegates, which says if it is a professional name.
    pub fn principal_name(&self) -> Option<String> {
        let subject = Certificate::from_base64(self.principal_x5c.first()?).ok()?.subject_attributes().ok()?;
        let value = |kind: &str| subject.iter().find(|(k, _)| k == kind).map(|(_, value)| value.as_str());
        Some(crate::offer::shown_name(value("commonName")?, value("pseudonym").is_some(), value("organizationName")))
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
            "thumbnail": self.thumbnail.as_ref().and_then(|(t, b)| picture(t, b)),
            "consent": self.consent,
            "agreement": self.agreement,
            "credentials": self.credentials,
            "agreements": self.agreements,
            "assurance": self.assurance,
            "consent_issuer": self.consent_issuer,
            "delegation": self.delegation,
            "principal_name": self.principal_name(),
            "fresh_key": self.fresh_key.as_ref().map(vc::did_key_of),
            "state": self.state,
            "ends_early": self.ends_early,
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
    /// Who asked for it, and in which request: only this did:web can tell us that it was revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub credential: Value,
    /// The `notice` bodies the requester sent, oldest first.
    pub notices: Vec<Value>,
    /// Who revoked it and why, if it was.
    pub revoked: Option<String>,
    pub created_at: u64,
    /// For a capability (then `credential` is one): whether files say who granted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<zcap::Attribution>,
    /// For a capability: the did:key of the card or certificate that answered, which revokes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<String>,
    /// Where the agent gets it. No secret: only the agent's key can use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_url: Option<String>,
    /// The requester's page where the person links their card. Until then the delegation doesn't work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_url: Option<String>,
    /// Why the wallet doesn't know whether the requester has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed: Option<String>,
}

impl Grant {
    /// The did:key of the agent.
    fn agent(&self) -> &Value {
        if self.signer_key.is_some() { &self.credential["controller"] } else { &self.credential["credentialSubject"]["id"] }
    }
}

fn problem_text(code: &str) -> &'static str {
    match code {
        problem::EMAIL_MISMATCH | problem::DID_MISMATCH => "the consent is for someone else",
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

pub(crate) fn attach(id: &str, media_type: &str, data: Value) -> Attachment {
    Attachment { id: Some(id.into()), description: None, filename: None, media_type: Some(media_type.into()), format: None, data, extra: Map::new() }
}

fn now_rfc3339() -> String {
    owt_vc::time::format_datetime(now_seconds() as i64)
}

/// A refusal: the problem code and what to show.
pub(crate) struct Refusal(pub &'static str, pub String);

impl From<Fault> for Refusal {
    fn from(fault: Fault) -> Self {
        Self(if fault == Fault::Expired { problem::EXPIRED } else { problem::PAYLOAD_MISMATCH }, fault.to_string())
    }
}

impl Agent {
    pub fn signoffs(&self) -> Vec<Signoff> {
        self.end_stale_grants();
        self.resume_grants();
        let mut store = self.store();
        let live = self.inner.websocket_only.lock().unwrap().clone();
        let mut changed = false;
        for s in store.data.signoffs.iter_mut().filter(|s| s.state.is_open() && s.pending.is_none() && !live.contains(&s.connection_id)) {
            s.state = SignoffState::Failed;
            s.fresh_key = None;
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
            agreements: vec![],
            assurance: None,
            consent_issuer: None,
            delegation: None,
            principal_x5c: vec![],
            state: SignoffState::Connecting,
            ends_early: None,
            blocker: None,
            enrollment_id: None,
            card_id: None,
            to_be_signed: None,
            signature: None,
            ack: None,
            error: None,
            created_at: now,
            updated_at: now,
            fresh_key: None,
            pending: None,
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

    /// Approve a request: consent (with our certificate, cosigning any consent credential), or grant or accept the delegation.
    /// `enrollment_id` picks the certificate; by default the newest that fits. A capability is granted with
    /// [`Self::approve_grant`].
    pub async fn approve_signoff(&self, id: &str, enrollment_id: Option<&str>) -> Result<Signoff> {
        let signoff = self.awaiting_approval(id)?;
        zcap::not_here(&signoff)?;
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
            Some("accept") => self.send_acceptance(&signoff, &enrollment).await,
            _ => self.send_consent(&signoff, &enrollment).await,
        };
        match result {
            Ok(()) => {
                self.update_signoff(id, |s| {
                    // Its ack may have been faster
                    if s.state == SignoffState::RequestReceived {
                        s.state = SignoffState::Approved;
                    }
                    s.enrollment_id = Some(enrollment.id.clone());
                });
            }
            Err(Refusal(code, message)) => {
                self.report(&signoff, signoff.request_id.as_deref().unwrap_or_default(), code, &message).await;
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

    fn has_card_for(&self, signoff: &Signoff) -> bool {
        self.store().data.credentials.iter().any(|c| card_of(c).is_some_and(|vc| card_fits(signoff, vc)))
    }

    /// [`Self::approve_signoff`] with an identity card, one of [`Self::signoff_cards`]: its key signs, and the card, showing
    /// only the person's name, goes with each signature.
    pub async fn approve_signoff_with_card(&self, id: &str, credential_id: &str) -> Result<Signoff> {
        let signoff = self.awaiting_approval(id)?;
        zcap::not_here(&signoff)?;
        let (key, shown) = self.show_card(&signoff, credential_id).await?;
        match self.send_brief(&signoff, &key, None, Some(shown)).await {
            Ok(()) => self.update_signoff(id, |s| {
                s.state = SignoffState::Approved;
                s.card_id = Some(credential_id.to_string());
            }),
            Err(Refusal(code, message)) => {
                self.report(&signoff, signoff.request_id.as_deref().unwrap_or_default(), code, &message).await;
                self.fail_signoff(id, &message);
                return Err(AgentError::Protocol(message));
            }
        };
        self.signoff(id)
    }

    /// A card that can answer a request, showing only the person's name, and its key.
    pub(crate) async fn show_card(&self, signoff: &Signoff, credential_id: &str) -> Result<(Ed25519KeyPair, Value)> {
        let refuse = |m: &str| AgentError::Protocol(m.into());
        let (card, key, loader) = {
            let store = self.store();
            let record = store.data.credentials.iter().find(|c| c.id == credential_id).ok_or_else(|| AgentError::NotFound(format!("credential {credential_id}")))?;
            let vc = card_of(record).filter(|vc| card_fits(signoff, vc)).ok_or_else(|| refuse("the requester doesn't take this credential"))?;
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
        Ok((key, shown))
    }

    /// A sign-off that the person can still answer.
    pub(crate) fn awaiting_approval(&self, id: &str) -> Result<Signoff> {
        let signoff = self.signoff(id)?;
        if signoff.state != SignoffState::RequestReceived {
            return Err(AgentError::Protocol("this sign-off is not waiting for approval".into()));
        }
        if signoff.expires_time.is_none_or(|t| now_seconds() >= t) {
            self.fail_signoff(id, "the request has expired");
            return Err(AgentError::Protocol("the request has expired: the requester has to ask again".into()));
        }
        Ok(signoff)
    }

    pub async fn decline_signoff(&self, id: &str, reason: Option<&str>) -> Result<Signoff> {
        let signoff = self.signoff(id)?;
        let thread = signoff.request_id.clone().ok_or_else(|| AgentError::Protocol("nothing to decline yet".into()))?;
        if signoff.state != SignoffState::RequestReceived {
            return Err(AgentError::Protocol("this sign-off is not waiting for approval".into()));
        }
        let decline = Message::new(DECLINE, json!({ "reason": reason.unwrap_or("declined by the wallet user") })).thid(thread.clone());
        self.reply(&signoff.connection_id, &thread, signoff.until(decline)).await?;
        self.update_signoff(id, |s| s.state = SignoffState::Declined);
        self.signoff(id)
    }

    /// Revoke a delegation we granted: a `revoke` signed by the key that issued it. The requester sets its status bit.
    pub async fn revoke_grant(&self, grant_id: &str, reason: Option<&str>) -> Result<Grant> {
        let grant = self.grants().into_iter().find(|g| g.id == grant_id).ok_or_else(|| AgentError::NotFound(format!("grant {grant_id}")))?;
        if grant.revoked.is_some() {
            return Err(AgentError::Protocol("this delegation is already revoked".into()));
        }
        let key = self.grant_key(&grant)?;
        let mut body = json!({ "grant_id": grant.id });
        if let Some(reason) = reason {
            body["reason"] = json!(reason);
        }
        let expires = now_seconds() + DAY;
        let mut revoke = Message::new(REVOKE, body).expires_time(expires);
        self.address(&grant.connection_id, &mut revoke)?;
        attach_proofs(&mut revoke, PIURI, &[(PROOF, &key)])?;
        let reply = self.send_and_wait(&grant.connection_id, revoke).await?;
        let taken = self.check_envelope(&grant.connection_id, &reply, Some(expires));
        if reply.type_ != ACK || taken.is_err() || reply.body != json!({ "status": "revoked", "grant_id": grant.id }) {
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
    pub(crate) fn fits(&self, signoff: &Signoff, e: &Enrollment) -> std::result::Result<(), Refusal> {
        let c = e.certificate.as_ref().ok_or_else(|| Refusal(problem::UNTRUSTED_CERT, "that enrollment has no certificate".into()))?;
        if c.revoked.is_some() || c.not_after <= now_seconds() {
            return Err(Refusal(problem::UNTRUSTED_CERT, format!("the certificate for {} is revoked or expired", e.name())));
        }
        let accepted: Vec<&str> = signoff.body()["x509"]["accepted_roots"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !accepted.contains(&c.root_sha256.as_str()) {
            return Err(Refusal(problem::UNTRUSTED_CERT, format!("the requester doesn't accept the CA of your certificate for {} ({})", e.name(), c.trusted_via)));
        }
        if is_brief(signoff.mode.as_deref()) {
            return key_fits(signoff, &e.key_did(), Some(e));
        }
        wanted_key(signoff, &e.key_did())?;
        let delegation = signoff.delegation_request();
        if matches!(signoff.mode.as_deref(), Some("accept" | "delegated")) && delegation.as_ref().map(|d| d.agent.as_str()) != Some(e.key_did().as_str()) {
            return Err(Refusal(problem::DELEGATION_INVALID, "the delegation is not to any of this wallet's signing keys".into()));
        }
        if let (Some(consent), "direct") = (&signoff.consent, signoff.mode.as_deref().unwrap_or_default()) {
            let subject = consent["credentialSubject"]["id"].as_str().unwrap_or_default();
            if !e.is_principal(subject) {
                return Err(Refusal(identifier_problem(subject), format!("the consent names {subject}, not your certificate's {}", e.principal())));
            }
        }
        Ok(())
    }

    pub(crate) fn x5c(e: &Enrollment) -> std::result::Result<Vec<String>, Refusal> {
        let pem = &e.certificate.as_ref().ok_or_else(|| Refusal(problem::UNTRUSTED_CERT, "no certificate".into()))?.chain_pem;
        let chain = owt_vc::x509::parse_pem_chain(pem).map_err(|err| Refusal(problem::UNTRUSTED_CERT, err.to_string()))?;
        Ok(chain.iter().map(|c| c.to_base64()).collect())
    }

    async fn send_consent(&self, signoff: &Signoff, e: &Enrollment) -> std::result::Result<(), Refusal> {
        let thread = signoff.request_id.clone().unwrap_or_default();
        let mut attachments = vec![attach("x5c", "application/pkix-cert", json!({ "json": Self::x5c(e)? }))];
        let failed = |err: owt_vc::Error| Refusal(problem::PAYLOAD_MISMATCH, err.to_string());
        if let Some(delegation) = &signoff.delegation {
            attachments.push(attach("delegation", "application/vc", json!({ "json": delegation })));
        }
        if let Some(mut consent) = signoff.consent.clone() {
            vc::add_proof(&mut consent, &e.key, &now_rfc3339()).map_err(failed)?;
            attachments.push(attach("consent", "application/vc", json!({ "json": consent })));
        }
        let challenge = signoff.body()["challenge"].clone();
        let mut message = Message::new(CONSENT, json!({ "challenge": challenge, "signer_key": e.key_did() })).thid(thread);
        message.attachments = Some(attachments);
        self.signed_send(signoff, message, &e.key).await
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
        self.signed_send(signoff, message, key).await
    }

    async fn send_grant(&self, signoff: &Signoff, e: &Enrollment) -> std::result::Result<(), Refusal> {
        let thread = signoff.request_id.clone().unwrap_or_default();
        let d = signoff.delegation_request().ok_or_else(|| Refusal(problem::DELEGATION_INVALID, "no delegation".into()))?;
        let challenge = signoff.body()["challenge"].as_str().unwrap_or_default().to_string();
        let mut credential = d.credential(&format!("urn:uuid:{}", uuid::Uuid::new_v4()), &e.key_did(), &e.principal(), &thread, &challenge);
        vc::add_proof(&mut credential, &e.key, &now_rfc3339()).map_err(|err| Refusal(problem::DELEGATION_INVALID, err.to_string()))?;
        let mut message = Message::new(GRANT, json!({ "challenge": challenge, "signer_key": e.key_did() })).thid(thread);
        message.attachments = Some(vec![
            attach("x5c", "application/pkix-cert", json!({ "json": Self::x5c(e)? })),
            attach("delegation", "application/vc", json!({ "json": credential })),
        ]);
        self.signed_send(signoff, message, &e.key).await
    }

    /// Accept a delegation to us: return it with our proof added, if it and its principal's certificate still stand.
    async fn send_acceptance(&self, signoff: &Signoff, e: &Enrollment) -> std::result::Result<(), Refusal> {
        self.check_statuses(signoff).await?;
        let mut delegation = signoff.delegation.clone().ok_or_else(|| Refusal(problem::DELEGATION_INVALID, "no delegation".into()))?;
        vc::add_proof(&mut delegation, &e.key, &now_rfc3339()).map_err(|err| Refusal(problem::DELEGATION_INVALID, err.to_string()))?;
        let body = json!({ "challenge": signoff.body()["challenge"], "grant_id": delegation["id"], "signer_key": e.key_did() });
        let mut message = Message::new(ACCEPTANCE, body).thid(signoff.request_id.clone().unwrap_or_default());
        message.attachments = Some(vec![
            attach("x5c", "application/pkix-cert", json!({ "json": Self::x5c(e)? })),
            attach("delegation", "application/vc", json!({ "json": delegation })),
        ]);
        // Kept first: the ack must have just this delegation
        self.update_signoff(&signoff.id, |s| {
            s.state = SignoffState::Approved;
            s.delegation = Some(delegation);
        });
        self.signed_send(signoff, message, &e.key).await
    }

    /// Answer the request, with a proof by `key`.
    async fn signed_send(&self, signoff: &Signoff, message: Message, key: &Ed25519KeyPair) -> std::result::Result<(), Refusal> {
        let fail = |err: AgentError| Refusal(problem::PAYLOAD_MISMATCH, err.to_string());
        let mut message = signoff.until(message);
        self.address(&signoff.connection_id, &mut message).map_err(fail)?;
        attach_proofs(&mut message, PIURI, &[(PROOF, key)]).map_err(fail)?;
        self.reply(&signoff.connection_id, signoff.request_id.as_deref().unwrap_or_default(), message).await.map_err(fail)
    }

    /// Tell the requester why we stop (Report Problem 2.0 on the exchange's thread).
    async fn report(&self, signoff: &Signoff, answers: &str, code: &str, comment: &str) {
        let Some(thread) = signoff.request_id.clone() else { return };
        let report = Message::new(crate::protocols::PROBLEM_REPORT, json!({ "code": code, "comment": comment })).pthid(thread);
        if let Err(error) = self.reply(&signoff.connection_id, answers, signoff.until(report)).await {
            tracing::warn!(%error, "could not send a sign-off problem report");
        }
    }

    pub(crate) fn update_signoff(&self, id: &str, change: impl FnOnce(&mut Signoff)) -> Option<Signoff> {
        let updated = {
            let mut store = self.store();
            let s = store.data.signoffs.iter_mut().find(|s| s.id == id)?;
            change(s);
            s.updated_at = now_seconds();
            if !s.state.is_open() {
                (s.fresh_key, s.pending) = (None, None);
            }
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

    pub(crate) fn fail_signoff(&self, id: &str, error: &str) {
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
            return self.handle_grant_message(connection_id, message).await;
        }
        let thread = message.thid.as_deref().or(message.pthid.as_deref());
        let signoff = {
            let store = self.store();
            let on_connection = store.data.signoffs.iter().filter(|s| s.connection_id == connection_id);
            match message.type_.as_str() {
                REQUEST => on_connection.clone().find(|s| s.state == SignoffState::Connecting || s.request_id.as_ref() == Some(&message.id)).cloned(),
                _ => on_connection.clone().find(|s| s.request_id.is_some() && s.request_id.as_deref() == thread).cloned(),
            }
        };
        let Some(signoff) = signoff else { return Ok(false) };
        if !self.is_new(connection_id, message, signoff.expires_time).await? || !signoff.state.is_open() {
            return Ok(true);
        }
        if !matches!(message.type_.as_str(), REQUEST | crate::protocols::PROBLEM_REPORT) {
            if let Err(fault) = self.check_envelope(connection_id, message, signoff.expires_time) {
                let Refusal(code, comment) = fault.into();
                self.report(&signoff, &message.id, code, &comment).await;
                self.fail_signoff(&signoff.id, &format!("refused what the requester sent: {comment}"));
                return Ok(true);
            }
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
        updated.principal_x5c = json_attachment(message, "principal_x5c").and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default();
        updated.credentials = (0..=MAX_CREDENTIALS).map_while(|n| json_attachment(message, &credential_attachment(n))).collect();
        let agreements: Vec<Value> = (0..updated.credentials.len()).map(|n| json_attachment(message, &format!("agreement-{n}")).unwrap_or_default()).collect();
        updated.agreements = if agreements.iter().all(Value::is_null) { vec![] } else { agreements };
        updated.assurance = message.body.get("asset").map(|_| PREVIEW.to_string());
        let mut checked = self.check_envelope(&signoff.connection_id, message, None).map_err(Refusal::from).and_then(|()| check_request(&updated, message));
        if checked.is_ok() {
            match self.check_requester(&signoff.connection_id, message).await {
                Ok(requester) => updated.requester = Some(requester),
                Err(why) => checked = Err(Refusal(problem::REQUESTER_UNVERIFIED, why)),
            }
        }
        if checked.is_ok() {
            checked = self.check_statuses(&updated).await;
        }
        if checked.is_ok() {
            if let Some(question) = updated.consent.as_ref().and_then(owt_vc::trqp::w3c_issuer_question) {
                updated.consent_issuer = self.issuer_trust(&question).await;
            }
        }
        let (mut blocker, mut ends_early) = (None, None);
        if checked.is_ok() {
            match self.certificate_for(&updated) {
                Err(Refusal(_, why)) => blocker = Some(why),
                Ok(e) => {
                    let until = updated.body()["delegation"]["valid_until"].as_str().and_then(owt_vc::time::parse_datetime);
                    let ends = e.certificate.map(|c| c.not_after).unwrap_or_default();
                    ends_early = until.filter(|until| matches!(updated.mode.as_deref(), Some("delegate" | "accept")) && *until > ends as i64).map(|_| ends);
                }
            }
        }
        if zcap::is_zcap(&updated) {
            // A card will do too, and neither has to last as long as the permission
            ends_early = None;
            if checked.is_ok() && self.has_card_for(&updated) {
                blocker = None;
            }
            updated.fresh_key = Some(Ed25519KeyPair::generate());
        }
        match checked {
            Ok(()) => {
                self.update_signoff(&signoff.id, |s| {
                    *s = Signoff { state: SignoffState::RequestReceived, blocker, ends_early, updated_at: s.updated_at, ..updated };
                });
            }
            Err(Refusal(code, comment)) => {
                self.update_signoff(&signoff.id, |s| *s = Signoff { updated_at: s.updated_at, ..updated.clone() });
                self.report(&updated, &message.id, code, &comment).await;
                let extra = problem_text(code);
                self.fail_signoff(&signoff.id, &format!("refused the request: {comment}{}", if extra.is_empty() { String::new() } else { format!(" ({extra})") }));
            }
        }
    }

    /// Check whose delegation we are asked to accept: the certificate leads to a CA that both this wallet and the
    /// requester trust, is for signing, for the principal's email, not revoked, and its key made the delegation.
    async fn check_principal(&self, signoff: &Signoff) -> std::result::Result<(), Refusal> {
        let untrusted = |why: String| Refusal(problem::UNTRUSTED_CERT, format!("the principal's certificate: {why}"));
        let invalid = |why: String| Refusal(problem::DELEGATION_INVALID, why);
        let chain = signoff.principal_x5c.iter().map(|c| Certificate::from_base64(c)).collect::<owt_vc::Result<Vec<_>>>().map_err(|e| untrusted(e.to_string()))?;
        if chain.is_empty() || chain.len() > MAX_CHAIN {
            return Err(untrusted("its chain is missing or too long".into()));
        }
        let accepted = &signoff.body()["x509"]["accepted_roots"];
        let accepted = |root: &Certificate| accepted.as_array().into_iter().flatten().any(|r| *r == root.sha256().as_str());
        let anchors: Vec<Certificate> = self.trust_anchors(TrustUse::Signing).into_iter().filter(accepted).collect();
        let anchor = verify_chain(&chain, &anchors, now_seconds()).map_err(|e| untrusted(e.to_string()))?;
        let leaf = &chain[0];
        if leaf.is_ca() || !leaf.may_sign() || !leaf.extended_key_usages().iter().any(|u| u == DOCUMENT_SIGNING) {
            return Err(untrusted("it is not one for signing documents".into()));
        }
        let request = signoff.delegation_request().ok_or_else(|| invalid("an accept request needs `delegation`".into()))?;
        let principal = request.principal.as_deref().unwrap_or_default();
        // One without an email address is named by its key, unless it names a DID itself
        let named = match leaf.emails().as_slice() {
            [email] => principal.strip_prefix("mailto:").is_some_and(|p| p.eq_ignore_ascii_case(email)),
            [] => leaf.uris().iter().all(|uri| !uri.starts_with("did:") || uri == principal) && matches!((vc::ed25519_of_did_key(principal), leaf.public_key()), (Ok(a), Ok(b)) if a == b),
            _ => false,
        };
        if !named {
            return Err(Refusal(identifier_problem(principal), format!("the principal's certificate is not for {principal}")));
        }
        let offered = signoff.delegation.as_ref().ok_or_else(|| invalid("no delegation credential is attached".into()))?;
        let issuer = offered["issuer"].as_str().unwrap_or_default();
        if !matches!((vc::ed25519_of_did_key(issuer), leaf.public_key()), (Ok(a), Ok(b)) if a == b) {
            return Err(invalid("the delegation is not by the key of the principal's certificate".into()));
        }
        vc::check_offered_delegation(offered, &request, issuer, now_seconds() as i64).map_err(|e| invalid(e.to_string()))?;
        self.check_not_revoked(&chain, anchor).await
    }

    /// Refuse a chain that led to `anchor` unless each issuer's current CRL shows that its certificate still stands.
    async fn check_not_revoked(&self, chain: &[Certificate], anchor: &Certificate) -> std::result::Result<(), Refusal> {
        for (n, certificate) in chain.iter().enumerate().take_while(|(_, c)| *c != anchor) {
            let issuer = chain.get(n + 1).unwrap_or(anchor);
            let mut why = "it doesn't name a list of revoked certificates".to_string();
            let mut revoked = None;
            for url in certificate.crl_urls() {
                let crl = self.fetch_list(&url, "list of revoked certificates", "application/pkix-crl").await;
                match crl.map_err(|e| e.to_string()).and_then(|crl| certificate.is_revoked(issuer, &crl, now_seconds()).map_err(|e| e.to_string())) {
                    Ok(listed) => {
                        revoked = Some(listed);
                        break;
                    }
                    Err(error) => why = error,
                }
            }
            match revoked {
                Some(false) => {}
                Some(true) => return Err(Refusal(problem::UNTRUSTED_CERT, format!("the certificate of {} was revoked", certificate.subject()))),
                None => return Err(Refusal(problem::STATUS_UNAVAILABLE, format!("can't tell whether the certificate of {} was revoked: {why}", certificate.subject()))),
            }
        }
        Ok(())
    }

    /// Check who may revoke what we are about to sign, and that a delegation we sign under (or accept) still stands.
    async fn check_statuses(&self, signoff: &Signoff) -> std::result::Result<(), Refusal> {
        if signoff.mode.as_deref() == Some("accept") {
            self.check_principal(signoff).await?;
        }
        let requester = signoff.body()["requester_did"].as_str().unwrap_or_default();
        let entry = signoff.body()["delegation"].get("status").map(|entry| (entry, problem::DELEGATION_INVALID));
        let consents = signoff.consent.iter().chain(&signoff.credentials).filter_map(|c| c.get("credentialStatus")).map(|entry| (entry, problem::CONSENT_TAMPERED));
        // Consents for one file mostly share an authority: ask for each once
        let mut asked: Vec<&Value> = vec![];
        for (entry, code) in entry.into_iter().chain(consents) {
            if asked.contains(&&entry["statusListIssuer"]) {
                continue;
            }
            self.check_status_authority(requester, entry).await.map_err(|fault| match fault {
                StatusFault::Wrong(why) => Refusal(code, why),
                StatusFault::Unavailable(why) => Refusal(problem::STATUS_UNAVAILABLE, why),
            })?;
            asked.push(&entry["statusListIssuer"]);
        }
        if let Some(delegation) = &signoff.delegation {
            match self.authority_status(delegation).await {
                Ok(owt_vc::status::Status::Valid) => {}
                Ok(_) => return Err(Refusal(problem::DELEGATION_REVOKED, "the delegation was revoked".into())),
                Err(error) => return Err(Refusal(problem::STATUS_UNAVAILABLE, error.to_string())),
            }
        }
        Ok(())
    }

    /// Check a `sign-request` against what the person approved, and sign it.
    async fn sign(&self, signoff: &Signoff, message: &Message) {
        let refuse = |m: String| Refusal(problem::PAYLOAD_MISMATCH, m);
        // A delegation may have been revoked since the person approved
        let stands = self.check_statuses(signoff).await;
        let checked = stands.and_then(|()| {
            if signoff.state != SignoffState::Approved || matches!(signoff.mode.as_deref(), Some("delegate" | "accept")) || is_brief(signoff.mode.as_deref()) {
                return Err(refuse("no consent was given in this thread".into()));
            }
            let announced = signoff.announced();
            check_shape(message, &["alg", "to_be_signed"], |id| id == "asset-layout" || vc::is_hard_binding(id) || announced.iter().any(|l| l == id))?;
            if message.body_str("alg") != Some("Ed25519") {
                return Err(refuse(format!("unsupported alg {:?}", message.body_str("alg"))));
            }
            let tbs = URL_SAFE_NO_PAD
                .decode(message.body_str("to_be_signed").unwrap_or_default())
                .map_err(|_| refuse("to_be_signed is not unpadded base64url".into()))?;
            let enrollment = signoff.enrollment_id.as_deref().and_then(|id| self.enrollment(id).ok()).ok_or_else(|| refuse("the certificate is gone".into()))?;
            let chain = owt_vc::x509::parse_pem_chain(&enrollment.certificate.as_ref().map(|c| c.chain_pem.clone()).unwrap_or_default()).map_err(|e| refuse(e.to_string()))?;
            let decoded = vc::decode_sig_structure(&tbs).map_err(|e| refuse(e.to_string()))?;
            let mut announced = announced;
            if signoff.consent.is_some() && !announced.iter().any(|l| l == vc::CONSENT_LABEL) {
                announced.push(vc::CONSENT_LABEL.into());
            }
            decoded.check(&announced, &signoff.roles(), chain[0].der()).map_err(|e| refuse(e.to_string()))?;
            if signoff.consent.is_some() && !decoded.referenced.iter().any(|l| l == vc::CONSENT_LABEL) {
                return Err(refuse("the cosigned consent is not referenced".into()));
            }
            for (label, content) in signoff.announced_content() {
                let bytes = attachment(message, label).and_then(|d| attachment_bytes(d.get("base64")?.as_str()?));
                let bytes = bytes.ok_or_else(|| Refusal(problem::ASSERTION_MISMATCH, format!("the bytes of {label} are missing")))?;
                decoded.check_assertion(label, content, &bytes).map_err(|e| Refusal(problem::ASSERTION_MISMATCH, e.to_string()))?;
            }
            self.fits(signoff, &enrollment)?;
            let signature = enrollment.key.sign(&tbs);
            Ok((tbs, signature))
        });
        match checked {
            Ok((tbs, signature)) => {
                let thread = signoff.request_id.clone().unwrap_or_default();
                let reply = Message::new(SIGNATURE, json!({ "signature": URL_SAFE_NO_PAD.encode(signature) })).thid(thread);
                if let Err(error) = self.reply(&signoff.connection_id, &message.id, signoff.until(reply)).await {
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
                self.report(signoff, &message.id, code, &comment).await;
                self.fail_signoff(&signoff.id, &format!("refused to sign: {comment}"));
            }
        }
    }

    async fn take_ack(&self, signoff: &Signoff, message: &Message) {
        if zcap::is_zcap(signoff) {
            return self.take_grant_ack(signoff, message).await;
        }
        if signoff.mode.as_deref() == Some("delegate") {
            let credential = json_attachment(message, "delegation");
            let grant_id = message.body_str("grant_id").map(str::to_string);
            let enrollment = signoff.enrollment_id.clone().unwrap_or_default();
            let our_key = self.enrollment(&enrollment).map(|e| e.key_did()).unwrap_or_default();
            let checked = match (&credential, &grant_id) {
                _ if signoff.state != SignoffState::Approved => Err("the requester says it is granted before we did".into()),
                _ if check_shape(message, &["status", "grant_id"], |id| id == "delegation").is_err() || message.body["status"] != "granted" => Err("the ack does not say that it was granted".into()),
                // Ours, for this request: we signed what it says
                (Some(c), Some(id)) if c["id"] == id.as_str() && c["evidence"][0]["request"].as_str() == signoff.request_id.as_deref() => vc::verify_proofs(c).map_err(|e| e.to_string()).and_then(|proofs| {
                    let signers: Vec<&str> = proofs.iter().map(|p| p.signer()).collect();
                    let agent = c["credentialSubject"]["id"].as_str().unwrap_or_default();
                    if !(signers == [our_key.as_str()] || signers == [our_key.as_str(), agent]) || !proofs.iter().all(|p| p.valid) {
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
                        requester_did: signoff.body()["requester_did"].as_str().map(str::to_string),
                        request_id: signoff.request_id.clone(),
                        credential: credential.unwrap_or_default(),
                        notices: vec![],
                        revoked: None,
                        created_at: now_seconds(),
                        attribution: None,
                        signer_key: None,
                        delegation_url: None,
                        link_url: None,
                        unconfirmed: None,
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
        if signoff.mode.as_deref() == Some("accept") {
            let ours = signoff.delegation.as_ref();
            let says = json!({ "status": "granted", "grant_id": ours.map(|d| &d["id"]) });
            let taken = check_shape(message, &["status", "grant_id"], |id| id == "delegation").is_ok() && message.body == says;
            if signoff.state != SignoffState::Approved || !taken || json_attachment(message, "delegation").as_ref() != ours {
                let why = "the ack is not for the delegation that this wallet accepted";
                self.report(signoff, &message.id, problem::DELEGATION_INVALID, why).await;
                self.fail_signoff(&signoff.id, why);
                return;
            }
            self.update_signoff(&signoff.id, |s| {
                s.ack = Some(message.body.clone());
                s.state = SignoffState::Accepted;
            });
            return;
        }
        if is_brief(signoff.mode.as_deref()) {
            if signoff.state != SignoffState::Approved || message.body != json!({ "status": "signed" }) || message.attachments.iter().flatten().next().is_some() {
                self.fail_signoff(&signoff.id, "the requester did not confirm what we signed");
                return;
            }
            self.update_signoff(&signoff.id, |s| {
                s.ack = Some(message.body.clone());
                s.state = SignoffState::Signed;
            });
            return;
        }
        let delegated = signoff.mode.as_deref() == Some("delegated");
        let confirmed = (|| {
            let mut fields = vec!["status", "identity_label", "manifest_label", "asset_sha256"];
            if delegated {
                fields.push("grant_id");
            }
            check_shape(message, &fields, |id| id == "identity").map_err(|e| e.to_string())?;
            if message.body["status"] != "signed" || fields.iter().any(|f| message.body_str(f).is_none_or(str::is_empty)) {
                return Err("the ack does not say what was signed".to_string());
            }
            if delegated && message.body.get("grant_id") != signoff.delegation.as_ref().and_then(|d| d.get("id")) {
                return Err("the ack names another delegation".to_string());
            }
            let tbs = URL_SAFE_NO_PAD.decode(signoff.to_be_signed.as_deref().ok_or("we signed nothing")?).map_err(|_| "to_be_signed")?;
            let signature = URL_SAFE_NO_PAD.decode(signoff.signature.as_deref().ok_or("we signed nothing")?).map_err(|_| "signature")?;
            let identity = attachment(message, "identity").and_then(|d| d.get("base64")?.as_str()).ok_or("the ack has no identity assertion")?;
            let identity = attachment_bytes(identity).ok_or("the identity assertion is not base64")?;
            let decoded = vc::decode_sig_structure(&tbs).map_err(|e| e.to_string())?;
            decoded.confirm(&identity, &signature).map_err(|e| e.to_string())
        })();
        let error = confirmed.as_ref().err().cloned();
        if let Some(error) = &error {
            self.report(signoff, &message.id, problem::ASSERTION_MISMATCH, error).await;
        }
        self.update_signoff(&signoff.id, |s| {
            s.ack = Some(message.body.clone());
            s.state = if error.is_none() { SignoffState::Signed } else { SignoffState::Unconfirmed };
            s.error = error.map(|e| format!("the identity assertion in the manifest could not be confirmed: {e}"));
        });
    }

    /// What the requester tells us about a delegation we granted, in a thread of its own: a `notice` of what was signed
    /// under it, or that it was revoked, which must carry a proof by the did:web that asked for it.
    async fn handle_grant_message(&self, connection_id: &str, message: &Message) -> Result<bool> {
        let grant_id = message.body_str("grant_id").unwrap_or_default().to_string();
        let Some(grant) = self.grants().into_iter().find(|g| g.id == grant_id && g.connection_id == connection_id) else { return Ok(false) };
        if !self.is_new(connection_id, message, None).await? {
            return Ok(true);
        }
        let checked = async {
            self.check_envelope(connection_id, message, None)?;
            check_lifetime(message, DAY)?;
            if message.type_ == NOTICE {
                let form: &[&str] = match grant.signer_key {
                    Some(_) => &["grant_id", "invocation_id", "hard_binding", "role", "signed_at", "agent"],
                    None => &["grant_id", "asset_sha256", "manifest_label", "signed_at", "agent"],
                };
                check_shape(message, form, |_| false)?;
                if message.body["agent"] != *grant.agent() {
                    return Err(Refusal(problem::DELEGATION_INVALID, "the notice names another agent".into()));
                }
                return Ok(());
            }
            check_shape(message, &["grant_id", "reason", "request_id"], |id| id == PROOF)?;
            let refuse = |why: String| Refusal(problem::KEY_BINDING, why);
            let requester = grant.requester_did.as_deref().ok_or_else(|| refuse("nothing shows who asked for this delegation".into()))?;
            if message.body_str("request_id") != grant.request_id.as_deref() {
                return Err(refuse("it names another request".into()));
            }
            self.check_web_proof(connection_id, message, PIURI, PROOF, requester).await.map_err(refuse).map(drop)
        };
        match checked.await {
            Ok(()) if message.type_ == NOTICE => self.update_grant(&grant_id, |g| g.notices.push(message.body.clone())),
            Ok(()) => {
                let reason = message.body_str("reason").map(|r| format!(": {r}")).unwrap_or_default();
                self.update_grant(&grant_id, |g| {
                    g.revoked.get_or_insert_with(|| format!("by the requester{reason}"));
                });
            }
            Err(Refusal(code, why)) => {
                tracing::warn!(code, why, "refused a message about a grant");
                let expires = now_seconds() + DAY;
                let report = Message::new(crate::protocols::PROBLEM_REPORT, json!({ "code": code, "comment": why })).pthid(message.id.clone()).expires_time(expires);
                if let Err(error) = self.reply(connection_id, &message.id, report).await {
                    tracing::warn!(%error, "could not refuse it");
                }
            }
        }
        Ok(true)
    }
}

fn credential_attachment(n: usize) -> String {
    format!("credential-{n}")
}

/// A credential that may be an identity card: a W3C credential with selective disclosure that still stands.
pub(crate) fn card_of(record: &CredentialRecord) -> Option<&VerifiedSdCredential> {
    match &record.credential {
        StoredCredential::Sd(vc) if record.is_usable() && !vc.is_expired(now_seconds()) => Some(vc),
        _ => None,
    }
}

fn card_fits(s: &Signoff, card: &VerifiedSdCredential) -> bool {
    let wanted = s.body()["cards"].as_array().into_iter().flatten().any(|c| c["issuer"] == card.issuer.as_str() && c["type"] == card.type_id.as_str());
    // One who asks for consent signs the finished file too, which takes a certificate
    wanted && (is_brief(s.mode.as_deref()) || zcap::is_zcap(s)) && !s.credentials.iter().any(asked_by_signer) && key_fits(s, &card.holder, None).is_ok()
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

/// Whether a URL is the requester's own, on the host of the did:web it proved: its id for the person.
pub(crate) fn on_requesters_host(s: &Signoff, url: &str) -> bool {
    let host = s.body()["requester_did"].as_str().and_then(|did| owt_agent::web::did_web_host(did).ok());
    let rest = url.strip_prefix("https://").and_then(|rest| rest.split_once('/'));
    rest.is_some_and(|(at, path)| !path.is_empty() && Some(at) == host.as_deref())
}

/// The problem code when a certificate is not that of the person `id` names.
fn identifier_problem(id: &str) -> &'static str {
    if id.starts_with("mailto:") { problem::EMAIL_MISMATCH } else { problem::DID_MISMATCH }
}

/// Whether a key of ours can answer an `identify` or `cosign` request, with its certificate if it has one.
fn key_fits(s: &Signoff, did: &str, certificate: Option<&Enrollment>) -> std::result::Result<(), Refusal> {
    wanted_key(s, did)?;
    for credential in &s.credentials {
        let issuer = credential["issuer"].as_str().unwrap_or_default();
        if asked_by_signer(credential) != (issuer == did) {
            return Err(Refusal(problem::UNTRUSTED_CERT, format!("the consent is asked for by {issuer}, which is {}this key", if issuer == did { "" } else { "not " })));
        }
        let subject = credential["credentialSubject"]["id"].as_str().unwrap_or_default();
        let ours = match subject.starts_with("mailto:") {
            true => certificate.is_some_and(|e| e.is_principal(subject)),
            false => on_requesters_host(s, subject) || subject == did,
        };
        if !asked_by_signer(credential) && !ours {
            return Err(Refusal(problem::EMAIL_MISMATCH, format!("the consent names {subject}, not you")));
        }
    }
    Ok(())
}

/// What a consent credential has beside its public terms: the private agreement behind its digest, which must be shown,
/// and who can revoke it.
fn check_terms(credential: &Value, agreement: Option<&Value>) -> std::result::Result<(), Refusal> {
    let tampered = |m: &str| Refusal(problem::CONSENT_TAMPERED, m.to_string());
    match (credential["credentialSubject"].get("privateTermsDigest"), agreement) {
        (None, None) => {}
        (Some(_), Some(agreement)) => vc::check_private_terms(credential, agreement).map_err(|e| tampered(&e.to_string()))?,
        (Some(_), None) => return Err(tampered("the consent has private terms that the requester doesn't show")),
        (None, Some(_)) => return Err(tampered("the requester shows private terms that the consent doesn't have")),
    }
    if let Some(entry) = credential.get("credentialStatus") {
        let extended = credential["@context"].as_array().is_some_and(|c| c.iter().any(|c| c == vc::STATUS_CONTEXT));
        if !extended || !entry["statusListIssuer"].is_string() || !entry["statusListCredential"].is_string() || !entry["statusListIndex"].is_string() {
            return Err(tampered("the consent's status entry doesn't say who signs its list"));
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
    for (n, c) in s.credentials.iter().enumerate() {
        check_terms(c, s.agreements.get(n).filter(|a| !a.is_null()))?;
        let is_consent = c["type"].as_array().is_some_and(|t| t.iter().any(|t| t == "CawgConsentCredential"));
        if !is_consent || c["issuer"].as_str().is_none_or(|i| !i.starts_with("did:key:")) {
            return Err(tampered("not a consent credential".into()));
        }
        if asked_by_signer(c) != asked_by_signer(first) || !vc::same_binding(&c["credentialSubject"]["assetBinding"], &s.body()["asset"]["binding"]) {
            return Err(tampered("the credentials are for different files, or of different parties".into()));
        }
        let asked = c["validFrom"].as_str().and_then(owt_vc::time::parse_datetime);
        if asked.is_none_or(|at| at > (now_seconds() + CLOCK_SKEW) as i64) {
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

/// The parts of a request, by its mode: those it must have, and no others.
fn check_request_shape(mode: &str, message: &Message) -> std::result::Result<(), Refusal> {
    let payload = |m: String| Refusal(problem::PAYLOAD_MISMATCH, m);
    let (must, may, attached): (&[&str], &[&str], &[&str]) = match mode {
        "direct" => (&["asset", "assertions"], &["role", "consent", "signer_key"], &["thumb", "consent", "agreement"]),
        "delegated" => (&["asset", "assertions", "delegation"], &["role", "consent"], &["thumb", "delegation", "consent", "agreement"]),
        "delegate" => (&["delegation"], if message.body["delegation"]["format"].is_null() { &[] } else { &["cards", "signer_key"] }, &[]),
        "accept" => (&["delegation"], &[], &["delegation", "principal_x5c"]),
        "identify" => (&[], &["cards", "signer_key"], &[]),
        _ => (&["asset"], &["cards", "signer_key"], &["thumb"]),
    };
    let common = ["mode", "purpose", "requester_did", "challenge", "x509"];
    let fields: Vec<&str> = common.iter().chain(must).chain(may).copied().collect();
    let numbered = |id: &str| {
        let n = id.strip_prefix("credential-").or_else(|| id.strip_prefix("agreement-"));
        n.and_then(|n| n.parse::<usize>().ok().filter(|i| i.to_string() == n)).is_some_and(|i| i < MAX_CREDENTIALS && message.attachment(&credential_attachment(i)).is_some())
    };
    let evidence = |id: &str| id == "asset-layout" || vc::is_hard_binding(id);
    check_shape(message, &fields, |id| id == REQUESTER_PROOF || attached.contains(&id) || (mode == "cosign" && (numbered(id) || evidence(id))))?;
    if let Some(missing) = must.iter().find(|f| message.body.get(**f).is_none_or(Value::is_null)) {
        return Err(payload(format!("the request has no `{missing}`")));
    }
    let credentials = message.attachments.iter().flatten().filter(|a| a.id.as_deref().is_some_and(|id| id.starts_with("credential-"))).count();
    if (0..credentials).any(|n| message.attachment(&credential_attachment(n)).is_none()) {
        return Err(payload("the credentials are not numbered from 0".into()));
    }
    if let Some(asset) = message.body.get("asset") {
        let binding = if mode == "cosign" { Some("binding") } else { None };
        let known = |k: &String| ["format", "sha256", "thumbnail", "active_manifest"].contains(&k.as_str()) || Some(k.as_str()) == binding;
        if let Some(field) = asset.as_object().and_then(|a| a.keys().find(|k| !known(k))) {
            return Err(payload(format!("the asset has an unknown field `{field}`")));
        }
        if !asset["format"].is_string() || !asset["sha256"].is_string() || asset["thumbnail"] != "#thumb" || !has_picture(message) {
            return Err(payload("the asset needs its format, its SHA-256 and a thumbnail".into()));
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
        "direct" | "delegated" | "delegate" | "accept" | "identify" | "cosign" => {}
        other => return Err(Refusal(problem::UNSUPPORTED_MODE, format!("mode `{other}` is not supported"))),
    }
    check_request_shape(mode, message)?;
    check_lifetime(message, if matches!(mode, "delegate" | "accept") { 7 * DAY } else { DAY })?;
    if message.pthid.as_deref() != Some(s.invitation_id.as_str()) {
        return Err(payload("the request is not tied to the invitation this wallet accepted"));
    }
    if !body["x509"]["alg"].as_array().is_some_and(|a| a.iter().any(|v| v == "Ed25519")) {
        return Err(Refusal(problem::UNTRUSTED_CERT, "the requester does not accept Ed25519".into()));
    }
    if body["challenge"].as_str().and_then(|c| URL_SAFE_NO_PAD.decode(c).ok()).is_none_or(|c| c.len() != 32) {
        return Err(Refusal(problem::INVALID_CHALLENGE, "the request has no challenge of 32 bytes".into()));
    }
    if body["purpose"].as_str().is_none_or(|p| p.trim().is_empty()) {
        return Err(payload("the request doesn't say what it is for"));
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
            if zcap::is_zcap(s) {
                return zcap::check_terms(body, now as u64);
            }
            let known = ["agent", "scope", "valid_from", "valid_until", "status"];
            if body["delegation"].as_object().is_none_or(|d| d.keys().any(|k| !known.contains(&k.as_str()))) {
                return Err(invalid("the delegation has parts that this wallet doesn't know".into()));
            }
            delegation.as_ref().ok_or_else(|| invalid("a delegate request needs `delegation`".into()))?.check_grantable(now).map_err(|e| invalid(e.to_string()))?;
        }
        "accept" => {
            let known = ["agent", "principal", "scope", "valid_from", "valid_until", "status"];
            if body["delegation"].as_object().is_none_or(|d| d.keys().any(|k| !known.contains(&k.as_str()))) {
                return Err(invalid("the delegation has parts that this wallet doesn't know".into()));
            }
            let d = delegation.as_ref().ok_or_else(|| invalid("an accept request needs `delegation`".into()))?;
            let offered = s.delegation.as_ref().ok_or_else(|| invalid("no delegation credential is attached".into()))?;
            // By whom it really is: see `check_principal`
            vc::check_offered_delegation(offered, d, offered["issuer"].as_str().unwrap_or_default(), now).map_err(|e| invalid(e.to_string()))?;
        }
        "delegated" => {
            let d = delegation.as_ref().ok_or_else(|| invalid("a delegated request needs `delegation`".into()))?;
            let held = s.delegation.as_ref().ok_or_else(|| invalid("no delegation credential is attached".into()))?;
            vc::check_held_delegation(held, &d.agent, d.principal.as_deref(), &d.scope, now).map_err(|p| match p {
                DelegationProblem::OutOfScope(m) => Refusal(problem::OUT_OF_SCOPE, m),
                DelegationProblem::Invalid(m) => invalid(m),
            })?;
            let entry = serde_json::from_value::<vc::StatusEntry>(held["credentialStatus"].clone()).ok();
            if entry.is_none() || entry != d.status {
                return Err(invalid("the delegation has another status entry than the request says, or none".into()));
            }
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
    check_terms(credential, s.agreement.as_ref())?;
    if s.mode.as_deref() == Some("delegated") {
        let d = delegation.ok_or_else(|| tampered("no delegation".into()))?;
        let subject = credential["credentialSubject"]["id"].as_str().unwrap_or_default();
        let principal = d.principal.as_deref().unwrap_or_default();
        if !subject.eq_ignore_ascii_case(principal) {
            return Err(Refusal(problem::EMAIL_MISMATCH, format!("the consent names {subject}, not the principal {principal}")));
        }
        let held = vc::consent_evidence(credential).ok_or_else(|| tampered("the consent does not carry the delegation as evidence".into()))?;
        if Some(held) != s.delegation.as_ref() {
            return Err(tampered("the consent's evidence is not the delegation that this wallet signs under".into()));
        }
        let granted: Scope = serde_json::from_value(held["credentialSubject"]["scope"].clone()).map_err(|e| tampered(format!("scope: {e}")))?;
        let uses = vc::consent_uses(credential);
        if uses.is_empty() || !uses.iter().all(|u| granted.uses.contains(u)) {
            return Err(Refusal(problem::OUT_OF_SCOPE, format!("the consent allows {} but the delegation covers {}", uses.join(", "), granted.uses.join(", "))));
        }
    }
    Ok(())
}

/// An attachment's `data.base64`: unpadded base64url (DIDComm v2), or the standard base64 some agents send.
pub(crate) fn attachment_bytes(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=').replace('+', "-").replace('/', "_")).ok()
}

/// An attached picture as a `data:` URL. Those take standard base64 only, and attachments come in base64url.
fn picture(media_type: &str, base64: &str) -> Option<String> {
    Some(format!("data:{media_type};base64,{}", STANDARD.encode(attachment_bytes(base64)?)))
}

fn has_picture(message: &Message) -> bool {
    message.attachment("thumb").and_then(|a| attachment_bytes(a.data.get("base64")?.as_str()?)).is_some()
}

#[cfg(test)]
mod tests {
    use super::{attachment_bytes, picture};

    #[test]
    fn a_picture_is_shown_from_either_base64() {
        for text in ["_9j_4A", "/9j/4A=="] {
            assert_eq!(picture("image/jpeg", text).as_deref(), Some("data:image/jpeg;base64,/9j/4A=="));
        }
        assert_eq!(picture("image/jpeg", "not base64!"), None);
    }

    #[test]
    fn attachments_are_read_in_either_base64() {
        let bytes = vec![0xfb, 0xff, 0xfe, 0x01];
        for text in ["-__-AQ", "-__-AQ==", "+//+AQ==", "+//+AQ"] {
            assert_eq!(attachment_bytes(text), Some(bytes.clone()), "{text}");
        }
        assert_eq!(attachment_bytes("not base64!"), None);
    }
}
