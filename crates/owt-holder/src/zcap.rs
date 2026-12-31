//! Letting an agent sign for the person with a capability (ZCAP): the `zcap` form of `delegate` in CAWG Sign-off 1.0,
//! draft revision 3 (did-com-o-tron's `cawg-zcap-delegation-1.0.md`). [`crate::signoff`] has the exchange around it.
//!
//! The person answers with an identity card or a signing certificate, and chooses whether files say who they are
//! ([`Attribution`]). If not, a key made for this permission alone signs it, so files name a key that nothing else has.
//! That key is made when the request comes, so that the person can see it, and deleted once the permission is signed (or
//! refused, or the request ends). The service that asked still learns who they are.
//!
//! The answer is kept before it is sent, and sent again, unchanged, until the service confirms it or the request
//! expires. Without a confirmation the wallet can't know whether the permission exists, so it still lists it, to revoke.

use std::time::Duration;

use owt_didcomm::did::did_of;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{Ed25519KeyPair, Message};
use owt_vc::cawg as vc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agent::{Agent, AgentEvent};
use crate::error::{AgentError, Result};
use crate::exchange::{attach_proofs, check_shape, CLOCK_SKEW, DAY, PROOF};
use crate::signoff::{attach, card_of, on_requesters_host, problem, Grant, Refusal, Signoff, SignoffState, GRANT, PIURI};

const PRINCIPAL_PROOF: &str = "principal-proof";
/// The contexts of a permission, exactly these: the service refuses any others.
pub const CONTEXT: [&str; 4] = [
    "https://w3id.org/zcap/v1",
    "https://w3id.org/security/data-integrity/v2",
    "https://cawg.io/identity/1.5/delegation/context/",
    "https://cawg.io/delegation/status/v3",
];
const ROLES: [&str; 7] = ["cawg.creator", "cawg.contributor", "cawg.editor", "cawg.producer", "cawg.publisher", "cawg.sponsor", "cawg.translator"];
/// How often an answer that wasn't confirmed is sent again.
const RETRY: Duration = Duration::from_secs(15);

/// Whether the files an agent signs say who let it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Attribution {
    /// They do: the name on the card, or the certificate.
    Public,
    /// They only name a key made for this permission.
    Pseudonymous,
}

impl Attribution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Pseudonymous => "pseudonymous",
        }
    }
}

/// With what the person shows who they are.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "kebab-case")]
pub enum Evidence {
    /// An enrollment with a signing certificate.
    Certificate(String),
    /// A credential: an identity card.
    Card(String),
}

/// Something that can answer a request, and what files would say of the person if they choose [`Attribution::Public`].
#[derive(Clone, Debug, Serialize)]
pub struct GrantIdentity {
    pub kind: &'static str,
    pub id: String,
    /// Label and value, all of them.
    pub public: Vec<(&'static str, String)>,
    /// None: the person has to choose, each time.
    pub default: Option<Attribution>,
}

/// A permission that was signed, until the service confirms it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Pending {
    pub attribution: Attribution,
    pub signer_key: String,
    pub capability: Value,
    /// The whole message, as it goes out every time.
    pub message: Message,
}

/// Whether a request is for a capability, not for the credential form of `delegate`.
pub(crate) fn is_zcap(s: &Signoff) -> bool {
    s.mode.as_deref() == Some("delegate") && s.request.as_ref().is_some_and(|body| !body["delegation"]["format"].is_null())
}

/// For the ways to approve that don't ask whether files say who the person is.
pub(crate) fn not_here(s: &Signoff) -> Result<()> {
    if is_zcap(s) { Err(refuse("choose with what to answer, and whether files say who you are")) } else { Ok(()) }
}

fn invalid(why: impl Into<String>) -> Refusal {
    Refusal(problem::DELEGATION_INVALID, why.into())
}
fn refuse(why: impl Into<String>) -> AgentError {
    AgentError::Protocol(why.into())
}

/// One line, with nothing invisible and nothing that changes the direction of the text around it.
fn is_plain_name(name: &str) -> bool {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c as u32,
                0xAD | 0x34F | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x890..=0x891 | 0x8E2 | 0x115F..=0x1160 | 0x17B4..=0x17B5
                | 0x180B..=0x180F | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0x3164 | 0xE000..=0xF8FF | 0xFE00..=0xFE0F
                | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1345F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..)
    };
    let length = name.chars().count();
    (1..=80).contains(&length) && name.trim() == name && !name.contains(hidden)
}

fn is_ed25519_did_key(did: &str) -> bool {
    vc::ed25519_of_did_key(did).is_ok_and(|key| owt_didcomm::did::key::did_key(&key) == did)
}

/// What the wallet requires of `delegation` in a request, before the person sees it.
pub(crate) fn check_terms(body: &Value, now: u64) -> std::result::Result<(), Refusal> {
    let d = &body["delegation"];
    let known = ["format", "agent", "delegate_type", "delegate_name", "allowed_action", "valid_until", "status"];
    if d["format"] != "zcap" {
        return Err(invalid("the request wants a kind of permission that this wallet doesn't know"));
    }
    if let Some(field) = d.as_object().and_then(|d| d.keys().find(|k| !known.contains(&k.as_str()))) {
        return Err(invalid(format!("the permission has an unknown field `{field}`")));
    }
    if !d["agent"].as_str().is_some_and(is_ed25519_did_key) {
        return Err(invalid("the agent is not an Ed25519 did:key"));
    }
    let days = match d["delegate_type"].as_str() {
        Some("cawg.ai_agent") => 7,
        Some("cawg.human" | "cawg.organization") => 90,
        _ => return Err(invalid("the request doesn't say what kind of agent it is")),
    };
    if !d["delegate_name"].as_str().is_some_and(is_plain_name) {
        return Err(invalid("the agent's name is missing, or can't be shown as it is"));
    }
    let roles: Vec<&str> = d["allowed_action"].as_array().into_iter().flatten().map(|r| r.as_str().unwrap_or_default()).collect();
    if roles.is_empty() || roles.iter().enumerate().any(|(i, r)| !ROLES.contains(r) || roles[..i].contains(r)) {
        return Err(invalid("the roles are missing, or not all known"));
    }
    let until = d["valid_until"].as_str().and_then(|text| owt_vc::time::parse_datetime(text).filter(|t| owt_vc::time::format_datetime(*t) == text));
    let until = until.ok_or_else(|| invalid("the permission doesn't say when it ends"))?;
    if until <= now as i64 {
        return Err(invalid("the permission has ended already"));
    }
    if until > (now + days * DAY + CLOCK_SKEW) as i64 {
        return Err(invalid(format!("the permission is for more than {days} days")));
    }
    let status = d["status"].as_object();
    let fields = ["statusListCredential", "statusListIssuer", "statusListIndex"];
    if status.is_none_or(|s| s.len() != fields.len() || fields.iter().any(|f| s.get(*f).and_then(Value::as_str).is_none_or(str::is_empty))) {
        return Err(invalid("the permission doesn't say where it is revoked"));
    }
    if body["cards"].as_array().is_none_or(Vec::is_empty) && body["x509"]["accepted_roots"].as_array().is_none_or(Vec::is_empty) {
        return Err(Refusal(problem::UNTRUSTED_CERT, "the request accepts no card and no certificate".into()));
    }
    Ok(())
}

/// The permission, signed by `principal`. The request says all of it but the id, the key and when.
fn sign(d: &Value, principal: &Ed25519KeyPair, now: u64) -> owt_vc::Result<Value> {
    let did = vc::did_key_of(principal);
    // As encodeURIComponent has it: a did:key has no other character to escape
    let root = format!("urn:zcap:root:{}", did.replace(':', "%3A"));
    let status = &d["status"];
    let mut zcap = json!({
        "@context": CONTEXT,
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "parentCapability": root,
        "invocationTarget": did,
        "controller": d["agent"],
        "allowedAction": d["allowed_action"],
        "expires": d["valid_until"],
        "caveat": [
            { "type": "CawgDelegatePolicy", "delegateType": d["delegate_type"], "delegateName": d["delegate_name"] },
            {
                "type": "CawgDelegationStatus", "statusPurpose": "revocation",
                "statusListCredential": status["statusListCredential"], "statusListIssuer": status["statusListIssuer"], "statusListIndex": status["statusListIndex"],
            },
        ],
    });
    vc::add_capability_proof(&mut zcap, principal, &owt_vc::time::format_datetime(now as i64), &root)?;
    Ok(zcap)
}

impl Agent {
    /// What can answer a request for a permission: the certificates and cards that the service takes.
    pub fn grant_identities(&self, id: &str) -> Result<Vec<GrantIdentity>> {
        let signoff = self.signoff(id)?;
        if !is_zcap(&signoff) {
            return Ok(vec![]);
        }
        let mut found: Vec<GrantIdentity> = self
            .enrollments()
            .into_iter()
            .filter(|e| e.state == crate::cawg::EnrollmentState::Issued && self.fits(&signoff, e).is_ok())
            .filter_map(|e| {
                let c = e.certificate.as_ref()?;
                // The whole certificate goes in the file: these are its fields that say who the person is
                let named = match &e.preview {
                    Some(preview) => preview.certificate.fields(),
                    None => vec![("Name", c.subject.clone()), ("Email", c.email.clone())],
                };
                let public = named.into_iter().chain([("Key", e.key_did())]).collect();
                Some(GrantIdentity { kind: "certificate", id: e.id.clone(), public, default: Some(Attribution::Public) })
            })
            .collect();
        let cards = self.signoff_cards(id)?;
        let store = self.store();
        found.extend(cards.into_iter().filter_map(|summary| {
            let record = store.data.credentials.iter().find(|c| c.id == summary.id)?;
            let card = card_of(record)?;
            let public = vec![("Name", card_name(card)?), ("Key", card.holder.clone())];
            Some(GrantIdentity { kind: "card", id: summary.id, public, default: None })
        }));
        Ok(found)
    }

    /// Give the permission a request asks for, showing `evidence` to the service. `attribution` is the person's choice. It
    /// may only be left out for a certificate: that is made to be shown, so it means [`Attribution::Public`].
    pub async fn approve_grant(&self, id: &str, evidence: &Evidence, attribution: Option<Attribution>) -> Result<Signoff> {
        let signoff = self.awaiting_approval(id)?;
        if !is_zcap(&signoff) {
            return Err(refuse("this request is not for a permission of this kind"));
        }
        let attribution = match (attribution, evidence) {
            (Some(chosen), _) => chosen,
            (None, Evidence::Certificate(_)) => Attribution::Public,
            (None, Evidence::Card(_)) => return Err(refuse("choose whether files may say your name")),
        };
        let (key, attachment) = match evidence {
            Evidence::Certificate(e) => {
                let e = self.enrollment(e)?;
                self.fits(&signoff, &e).map_err(|Refusal(_, why)| refuse(why))?;
                let chain = Self::x5c(&e).map_err(|Refusal(_, why)| refuse(why))?;
                (e.key.clone(), attach("x5c", "application/pkix-cert", json!({ "json": chain })))
            }
            Evidence::Card(c) => {
                let (key, shown) = self.show_card(&signoff, c).await?;
                (key, attach("card", "application/vc", json!({ "json": shown })))
            }
        };
        let body = signoff.request.clone().unwrap_or_default();
        let d = &body["delegation"];
        let signer_key = vc::did_key_of(&key);
        if d["agent"] == signer_key.as_str() {
            return Err(refuse("the agent has your own key: this permission would say who you are"));
        }
        let principal = match attribution {
            Attribution::Public => key.clone(),
            Attribution::Pseudonymous => signoff.fresh_key.clone().ok_or_else(|| refuse("the key for this permission is gone: the service has to ask again"))?,
        };
        let principal_key = vc::did_key_of(&principal);
        let capability = sign(d, &principal, now_seconds()).map_err(|e| refuse(e.to_string()))?;

        let answer = json!({ "challenge": body["challenge"], "attribution": attribution.as_str(), "signer_key": signer_key, "principal_key": principal_key });
        let mut message = signoff.until(Message::new(GRANT, answer).thid(signoff.request_id.clone().unwrap_or_default()));
        message.attachments = Some(vec![attach("delegation", "application/json", json!({ "json": capability })), attachment]);
        self.address(&signoff.connection_id, &mut message)?;
        match attribution {
            Attribution::Public => attach_proofs(&mut message, PIURI, &[(PROOF, &key)])?,
            Attribution::Pseudonymous => attach_proofs(&mut message, PIURI, &[(PROOF, &key), (PRINCIPAL_PROOF, &principal)])?,
        }
        let pending = Pending { attribution, signer_key, capability, message };
        {
            // On disk before it goes out. An answer that can't be kept isn't sent
            let mut store = self.store();
            let s = store.data.signoffs.iter_mut().find(|s| s.id == id && s.state == SignoffState::RequestReceived).ok_or_else(|| refuse("this request was answered already"))?;
            s.state = SignoffState::Approved;
            s.pending = Some(pending);
            // It has signed all it ever will
            let fresh = s.fresh_key.take();
            match evidence {
                Evidence::Certificate(e) => s.enrollment_id = Some(e.clone()),
                Evidence::Card(c) => s.card_id = Some(c.clone()),
            }
            if let Err(error) = store.save() {
                let s = store.data.signoffs.iter_mut().find(|s| s.id == id).expect("just changed");
                (s.state, s.pending, s.fresh_key) = (SignoffState::RequestReceived, None, fresh);
                return Err(error);
            }
        }
        self.keep_sending(id);
        self.update_signoff(id, |_| ());
        self.signoff(id)
    }

    /// Send a signed permission, the same message each time, until the service answers or the request expires.
    pub(crate) fn keep_sending(&self, id: &str) {
        let (agent, id) = (self.clone(), id.to_string());
        tokio::spawn(async move {
            while let Some((connection, message)) = agent.unconfirmed(&id) {
                if let Err(error) = agent.send(&connection, message).await {
                    tracing::warn!(%error, "could not send a permission; it will be tried again");
                }
                tokio::time::sleep(RETRY).await;
            }
        });
    }

    /// Answers that weren't confirmed when the wallet was closed go out again.
    pub(crate) fn resume_grants(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let waiting: Vec<(String, String)> = {
            let store = self.store();
            store.data.signoffs.iter().filter(|s| s.pending.is_some()).map(|s| (s.id.clone(), s.connection_id.clone())).collect()
        };
        for (id, connection) in waiting {
            if self.inner.websocket_only.lock().unwrap().insert(connection) {
                self.keep_sending(&id);
            }
        }
    }

    fn unconfirmed(&self, id: &str) -> Option<(String, Message)> {
        self.end_stale_grants();
        let store = self.store();
        let s = store.data.signoffs.iter().find(|s| s.id == id && s.state == SignoffState::Approved)?;
        Some((s.connection_id.clone(), s.pending.as_ref()?.message.clone()))
    }

    /// Requests for permissions that ran out: the keys made for them go, and those that were answered become permissions
    /// that may exist.
    pub(crate) fn end_stale_grants(&self) {
        let now = now_seconds();
        let stale: Vec<Signoff> = {
            let store = self.store();
            let open = |s: &&Signoff| matches!(s.state, SignoffState::RequestReceived | SignoffState::Approved) && is_zcap(s);
            store.data.signoffs.iter().filter(open).filter(|s| s.expires_time.is_none_or(|t| now >= t)).cloned().collect()
        };
        for s in stale {
            match s.state {
                SignoffState::Approved => self.unresolved(&s, "the service did not confirm it in time"),
                _ => {
                    self.update_signoff(&s.id, |s| {
                        s.state = SignoffState::Failed;
                        s.error = Some("the request has expired: the service has to ask again".into());
                    });
                }
            }
        }
    }

    /// Whether the permission exists is not known. It is listed, so that the person can revoke it.
    fn unresolved(&self, s: &Signoff, why: &str) {
        self.keep_grant(s, Some(why.to_string()), None, None);
        self.update_signoff(&s.id, |s| {
            s.state = SignoffState::Unconfirmed;
            s.error = Some(format!("{why}: the permission may exist. Look on the service's own page, or revoke it here"));
        });
    }

    fn keep_grant(&self, s: &Signoff, unconfirmed: Option<String>, delegation_url: Option<String>, link_url: Option<String>) {
        let Some(pending) = &s.pending else { return };
        let grant = Grant {
            id: pending.capability["id"].as_str().unwrap_or_default().to_string(),
            connection_id: s.connection_id.clone(),
            signoff_id: s.id.clone(),
            enrollment_id: s.enrollment_id.clone().unwrap_or_default(),
            requester_did: s.request.as_ref().and_then(|b| b["requester_did"].as_str()).map(str::to_string),
            request_id: s.request_id.clone(),
            credential: pending.capability.clone(),
            notices: vec![],
            revoked: None,
            created_at: now_seconds(),
            attribution: Some(pending.attribution),
            signer_key: Some(pending.signer_key.clone()),
            delegation_url,
            link_url,
            unconfirmed,
        };
        {
            let mut store = self.store();
            if store.data.grants.iter().any(|g| g.id == grant.id) {
                return;
            }
            store.data.grants.push(grant.clone());
            if let Err(error) = store.save() {
                tracing::warn!(%error, "could not save a grant");
            }
        }
        self.emit(AgentEvent::GrantUpdated { grant: serde_json::to_value(&grant).unwrap_or_default() });
    }

    /// The service says that the permission is granted: ours, on the terms we signed.
    pub(crate) async fn take_grant_ack(&self, s: &Signoff, message: &Message) {
        let Some(pending) = s.pending.as_ref().filter(|_| s.state == SignoffState::Approved) else {
            return self.fail_signoff(&s.id, "the service says it is granted before we did");
        };
        let text = |field: &str| message.body_str(field).unwrap_or_default();
        let page = text("delegation_url");
        let matches = check_shape(message, &["status", "grant_id", "attribution", "delegation_url", "link_url"], |_| false).is_ok()
            && text("status") == "granted"
            && pending.capability["id"] == text("grant_id")
            && pending.attribution.as_str() == text("attribution")
            && (page.starts_with("https://") || page.starts_with("http://"));
        if !matches {
            return self.unresolved(s, "the service confirmed something else than what you approved");
        }
        // Only a page of the service that asked, and only for a card
        let link = message.body.get("link_url").map(|link| link.as_str().unwrap_or_default().to_string());
        let ours = |link: &String| s.card_id.is_some() && on_requesters_host(s, link);
        let refused = link.as_ref().is_some_and(|link| !ours(link));
        let grant_link = link.filter(ours);
        self.keep_grant(s, None, Some(page.to_string()), grant_link);
        self.update_signoff(&s.id, |s| {
            s.state = SignoffState::Granted;
            s.ack = Some(message.body.clone());
            s.error = refused.then(|| "the service wanted to open a page that is not its own: the wallet will not open it".into());
        });
    }

    /// The key that gave a permission, to revoke it with: a certificate's or a card's, never one made for the permission.
    pub(crate) fn grant_key(&self, grant: &Grant) -> Result<Ed25519KeyPair> {
        let Some(did) = &grant.signer_key else { return Ok(self.enrollment(&grant.enrollment_id)?.key) };
        if let Some(e) = self.enrollments().into_iter().find(|e| e.key_did() == *did) {
            return Ok(e.key);
        }
        let store = self.store();
        let key = store.data.holder_keys.iter().find(|k| k.kid.as_deref().is_some_and(|kid| did_of(kid) == did)).and_then(|k| k.key.ed25519());
        key.cloned().ok_or_else(|| AgentError::NotFound("the key that gave this permission; revoke it on the service's own page".into()))
    }
}

/// The name on a card, as its two fields have it: all that is ever shown of it here.
fn card_name(card: &owt_vc::sdvc::VerifiedSdCredential) -> Option<String> {
    let subject = &card.base_credential["credentialSubject"];
    Some(format!("{} {}", subject["given_name"].as_str()?, subject["family_name"].as_str()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn vector(name: &str) -> (Value, Value) {
        let path = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        (file["messages"][0].clone(), file["messages"][1].clone())
    }

    #[test]
    fn signs_what_the_examples_of_the_protocol_say() {
        for name in ["zcap-card-public", "zcap-card-pseudonymous", "zcap-public", "zcap-pseudonymous"] {
            let (request, grant) = vector(name);
            check_terms(&request["body"], NOW).unwrap_or_else(|Refusal(_, why)| panic!("{name}: {why}"));
            let theirs = &grant["attachments"][0]["data"]["json"];
            assert!(vc::capability_proof_holds(theirs), "{name}");
            let key = Ed25519KeyPair::generate();
            let mut ours = sign(&request["body"]["delegation"], &key, NOW).unwrap();
            assert!(vc::capability_proof_holds(&ours));
            // The same, but for the key, the id and the signature
            let did = vc::did_key_of(&key);
            let text = serde_json::to_string(&ours).unwrap();
            let principal = theirs["invocationTarget"].as_str().unwrap();
            let fragment = |did: &str| did.trim_start_matches("did:key:").to_string();
            ours = serde_json::from_str(&text.replace(&fragment(&did), &fragment(principal))).unwrap();
            ours["id"] = theirs["id"].clone();
            ours["proof"]["proofValue"] = theirs["proof"]["proofValue"].clone();
            assert_eq!(&ours, theirs, "{name}");
        }
    }

    #[test]
    fn refuses_terms_it_should() {
        let (request, _) = vector("zcap-card-public");
        type Change = fn(&mut Value);
        let cases: [(&str, Change); 15] = [
            ("kind of permission", |d| d["format"] = json!("other")),
            ("unknown field `scope`", |d| d["scope"] = json!({})),
            ("Ed25519", |d| d["agent"] = json!("did:web:agent.example")),
            ("Ed25519", |d| d["agent"] = json!("did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc")),
            ("what kind of agent", |d| d["delegate_type"] = json!("cat")),
            ("name", |d| d["delegate_name"] = json!("")),
            ("name", |d| d["delegate_name"] = json!("Alice\u{202e}")),
            ("name", |d| d["delegate_name"] = json!("a\nb")),
            ("name", |d| d["delegate_name"] = json!("x".repeat(81))),
            ("roles", |d| d["allowed_action"] = json!([])),
            ("roles", |d| d["allowed_action"] = json!(["cawg.editor", "cawg.king"])),
            ("ended", |d| d["valid_until"] = json!("2026-01-01T00:00:00Z")),
            ("90 days", |d| d["valid_until"] = json!("2027-06-01T00:00:00Z")),
            ("7 days", |d| (d["delegate_type"], d["valid_until"]) = (json!("cawg.ai_agent"), json!("2027-01-25T00:00:00Z"))),
            ("revoked", |d| drop(d["status"].as_object_mut().unwrap().remove("statusListIssuer"))),
        ];
        for (why, change) in cases {
            let mut body = request["body"].clone();
            change(&mut body["delegation"]);
            let Err(Refusal(code, message)) = check_terms(&body, NOW) else { panic!("{why} was taken") };
            assert_eq!(code, problem::DELEGATION_INVALID);
            assert!(message.contains(why), "{why}: {message}");
        }
    }
}
