//! CAWG Sign-off against a running did-com-o-tron, with signing certificates the wallet enrolls for at a running
//! ca-example-cawg that issues under did-com-o-tron's CAWG test root:
//! `direct` (with and without consent, declined, consent for someone else), `delegate` with notices and revocation
//! from the wallet, and `delegated` (this wallet as the remote agent, with consent under the delegation).
//!
//! Start the CA (in its checkout) and did-com-o-tron (in its checkout):
//!
//!   PORT=4011 CA_CERT=../did-com-o-tron/pki/cawg-root.pem CA_KEY=../did-com-o-tron/pki/cawg-root.key cargo run
//!   PORT=8080 STUB_WALLET=0 cargo run -p api --bin did-com-o-tron
//!
//! then:
//!
//!   OWT_CAWG_CA=http://localhost:4011 OWT_SIGNOFF_REQUESTER=http://localhost:8080 cargo test -p owt-holder --test signoff_interop
//!
//! `OWT_SIGNOFF_ASSET` names the JPEG to sign (default: did-com-o-tron's fixtures/sample.jpg beside this checkout).
//! Without the two URLs the tests skip.

#[path = "common/saved.rs"]
mod saved;

use std::time::Duration;

use owt_holder::oid4vp::TrustUse;
use owt_holder::{Agent, AgentConfig, Enrollment, EnrollmentState, Hosts, RequesterCheck, SignoffState};
use serde_json::{json, Value};

struct Servers {
    ca: String,
    requester: String,
    http: reqwest::Client,
}

fn servers() -> Option<Servers> {
    match (std::env::var("OWT_CAWG_CA"), std::env::var("OWT_SIGNOFF_REQUESTER")) {
        (Ok(ca), Ok(requester)) => Some(Servers {
            ca: ca.trim_end_matches('/').into(),
            requester: requester.trim_end_matches('/').into(),
            http: reqwest::Client::new(),
        }),
        _ => {
            eprintln!("skipping: set OWT_CAWG_CA and OWT_SIGNOFF_REQUESTER (see the file's header)");
            None
        }
    }
}

const SHOOT: &str = "urn:example:production:summer-shoot";

impl Servers {
    async fn post(&self, url: String, body: Value) -> Value {
        let response = self.http.post(&url).json(&body).send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{url}: {status} {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    async fn get(&self, url: String) -> Value {
        self.http.get(&url).send().await.unwrap().json().await.unwrap()
    }

    /// A wallet with a signing certificate for a fresh email, enrolled with an emailed code.
    async fn wallet(&self) -> (Agent, Enrollment) {
        // A requester on this machine has a did:web that is only fetched when it is mapped
        let hosts = self.requester.strip_prefix("http://").map(|host| Hosts::parse(&format!("{host}={}", self.requester)).unwrap());
        let agent = Agent::open(AgentConfig { hosts: hosts.unwrap_or_default(), ..Default::default() }).unwrap();
        let root = self.http.get(format!("{}/ca.pem", self.ca)).send().await.unwrap().text().await.unwrap();
        agent.trust_certificate_for(&root, &[TrustUse::Signing]).unwrap();
        let email = format!("owt-{}@example.com", &uuid::Uuid::new_v4().to_string()[..8]);
        let invitation = self.post(format!("{}/api/invitations", self.ca), json!({})).await["url"].as_str().unwrap().to_string();
        let e = agent.enroll_certificate(&invitation, &email, None).await.unwrap();
        wait(|| agent.enrollment(&e.id).unwrap().state == EnrollmentState::CodeNeeded).await;
        let code = loop {
            let outbox: Vec<Value> = self.get(format!("{}/api/outbox", self.ca)).await.as_array().cloned().unwrap();
            let code = outbox.iter().filter(|m| m["to"] == email.as_str()).find_map(|m| {
                m["body"].as_str()?.replace(&email, "").split(|c: char| !c.is_ascii_digit()).find(|r| r.len() == 6).map(str::to_string)
            });
            if let Some(code) = code {
                break code;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        agent.submit_enrollment_code(&e.id, &code, true).await.unwrap();
        wait(|| agent.enrollment(&e.id).unwrap().state == EnrollmentState::Issued).await;
        let e = agent.enrollment(&e.id).unwrap();
        (agent, e)
    }

    async fn upload(&self) -> String {
        let path = std::env::var("OWT_SIGNOFF_ASSET")
            .unwrap_or_else(|_| format!("{}/../../../did-com-o-tron/fixtures/sample.jpg", env!("CARGO_MANIFEST_DIR")));
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let boundary = "owt-boundary-7d3a";
        let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n").into_bytes();
        body.extend(bytes);
        body.extend(format!("\r\n--{boundary}--\r\n").into_bytes());
        let response = self
            .http
            .post(format!("{}/api/sessions", self.requester))
            .header("content-type", format!("multipart/form-data; boundary={boundary}"))
            .body(body)
            .send()
            .await
            .unwrap();
        let view: Value = response.json().await.unwrap();
        view["session_id"].as_str().unwrap_or_else(|| panic!("upload: {view}")).to_string()
    }

    /// Ask for a sign-off of a new upload; returns the session and the invitation.
    async fn signoff(&self, options: Value) -> (String, String) {
        let session = self.upload().await;
        let view = self.post(format!("{}/api/sessions/{session}/signoff", self.requester), options).await;
        (session, view["invitation_url"].as_str().unwrap().to_string())
    }

    /// The requester, as the wallet shows it once it has proven its did:web.
    fn verified(&self) -> Option<RequesterCheck> {
        Some(RequesterCheck::Verified { host: self.requester.split_once("://").unwrap().1.into() })
    }

    async fn session(&self, session: &str) -> Value {
        self.get(format!("{}/api/sessions/{session}", self.requester)).await
    }
}

async fn wait(mut done: impl FnMut() -> bool) {
    for _ in 0..400 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out");
}

async fn wait_state(agent: &Agent, id: &str, state: SignoffState) -> owt_holder::Signoff {
    for _ in 0..400 {
        let s = agent.signoff(id).unwrap();
        if s.state == state {
            return s;
        }
        assert!(!matches!(s.state, SignoffState::Failed | SignoffState::Unconfirmed) || s.state == state, "sign-off ended {:?}: {:?}", s.state, s.error);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("sign-off never reached {state:?}: {:?}", agent.signoff(id).unwrap());
}

fn consent(email: &str) -> Value {
    json!({ "consent": {
        "template": "editorial-release",
        "subject_email": email,
        "public": { "territory": "GB", "permittedUses": ["editorial", "archival"] },
        "private": { "fee": "750.00", "engagement": "Portrait session" }
    }})
}

#[tokio::test]
async fn direct_signoff_with_and_without_consent() {
    let Some(s) = servers() else { return };
    let (agent, e) = s.wallet().await;
    let email = e.email.clone();

    // Without consent
    let (session, invitation) = s.signoff(json!({})).await;
    let signoff = agent.accept_signoff_invitation(&invitation).await.unwrap();
    let shown = wait_state(&agent, &signoff.id, SignoffState::RequestReceived).await;
    assert_eq!(shown.mode.as_deref(), Some("direct"));
    assert_eq!(shown.requester, s.verified());
    assert!(shown.blocker.is_none(), "{:?}", shown.blocker);
    assert!(shown.thumbnail.is_some());
    assert!(shown.request.as_ref().unwrap()["purpose"].is_string());
    agent.approve_signoff(&signoff.id, None).await.unwrap();
    let done = wait_state(&agent, &signoff.id, SignoffState::Signed).await;
    assert_eq!(done.enrollment_id.as_deref(), Some(e.id.as_str()));
    let view = s.session(&session).await;
    assert_eq!(view["signoff"]["status"], "signed", "{view}");
    assert_eq!(view["inspection"]["validation_state"], "Trusted", "{view}");
    let identity = &view["inspection"]["identities"][0];
    assert_eq!(identity["status"], "trusted", "{identity}");
    assert_eq!(identity["emails"][0], email.as_str());
    assert_eq!(done.ack.as_ref().unwrap()["manifest_label"], view["inspection"]["active_manifest"]);

    // With a consent credential to cosign
    let (session, invitation) = s.signoff(consent(&email.to_uppercase())).await;
    let signoff = agent.accept_signoff_invitation(&invitation).await.unwrap();
    let shown = wait_state(&agent, &signoff.id, SignoffState::RequestReceived).await;
    assert!(shown.consent.is_some() && shown.agreement.is_some());
    agent.approve_signoff(&signoff.id, None).await.unwrap();
    wait_state(&agent, &signoff.id, SignoffState::Signed).await;
    let view = s.session(&session).await;
    assert_eq!(view["signoff"]["status"], "signed", "{view}");

    // Declined
    let (session, invitation) = s.signoff(json!({})).await;
    let signoff = agent.accept_signoff_invitation(&invitation).await.unwrap();
    wait_state(&agent, &signoff.id, SignoffState::RequestReceived).await;
    agent.decline_signoff(&signoff.id, Some("not mine")).await.unwrap();
    for _ in 0..100 {
        if s.session(&session).await["signoff"]["status"] == "declined" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(s.session(&session).await["signoff"]["status"], "declined");

    // Consent for someone else: shown, but the wallet won't approve it
    let (_, invitation) = s.signoff(consent("someone-else@example.com")).await;
    let signoff = agent.accept_signoff_invitation(&invitation).await.unwrap();
    let shown = wait_state(&agent, &signoff.id, SignoffState::RequestReceived).await;
    assert!(shown.blocker.as_deref().unwrap().contains("someone-else@example.com"), "{:?}", shown.blocker);
    assert!(agent.approve_signoff(&signoff.id, None).await.is_err());
}

#[tokio::test]
async fn delegation_notices_and_revocation() {
    let Some(s) = servers() else { return };
    let (agent, e) = s.wallet().await;

    let view = s.post(format!("{}/api/grants", s.requester), json!({ "production": SHOOT, "uses": ["editorial", "social"], "days": 30 })).await;
    let invitation = view["invitation"]["invitation_url"].as_str().unwrap();
    let signoff = agent.accept_signoff_invitation(invitation).await.unwrap();
    let shown = wait_state(&agent, &signoff.id, SignoffState::RequestReceived).await;
    assert_eq!(shown.mode.as_deref(), Some("delegate"));
    assert_eq!(shown.requester, s.verified());
    assert_eq!(shown.request.as_ref().unwrap()["delegation"]["scope"]["production"], SHOOT);
    agent.approve_signoff(&signoff.id, None).await.unwrap();
    wait_state(&agent, &signoff.id, SignoffState::Granted).await;
    let grant = agent.grants().pop().unwrap();
    assert_eq!(grant.credential["issuer"], e.key_did().as_str());
    assert_eq!(grant.credential["credentialSubject"]["principal"], format!("mailto:{}", e.email));
    assert_eq!(grant.credential["proof"].as_array().unwrap().len(), 2, "countersigned by did-com-o-tron's agent");

    // did-com-o-tron signs under it; the wallet hears of it
    let session = s.upload().await;
    let body = json!({ "grant_id": grant.id, "production": SHOOT, "uses": ["social"], "roles": ["cawg.creator"] });
    s.post(format!("{}/api/sessions/{session}/sign-under-grant", s.requester), body).await;
    wait(|| agent.grants().iter().any(|g| g.id == grant.id && g.notices.len() == 1)).await;
    let notice = &agent.grants().into_iter().find(|g| g.id == grant.id).unwrap().notices[0];
    assert_eq!(notice["grant_id"], grant.id.as_str());

    // Revoked from the wallet: did-com-o-tron refuses to sign under it
    let revoked = agent.revoke_grant(&grant.id, Some("shoot over")).await.unwrap();
    assert!(revoked.revoked.is_some());
    let detail = s.get(format!("{}/api/grants/{}", s.requester, grant.id)).await;
    assert!(detail.to_string().contains("revoked"), "{detail}");
    let session = s.upload().await;
    let response = s.http.post(format!("{}/api/sessions/{session}/sign-under-grant", s.requester))
        .json(&json!({ "grant_id": grant.id, "production": SHOOT, "uses": ["social"], "roles": ["cawg.creator"] }))
        .send().await.unwrap();
    assert!(!response.status().is_success());
    assert!(agent.revoke_grant(&grant.id, None).await.is_err(), "already revoked");
    saved::save("cawg", &agent);
}

#[tokio::test]
async fn a_remote_agent_signs_under_the_delegation() {
    let Some(s) = servers() else { return };
    let (principal, p) = s.wallet().await;
    let (agent, a) = s.wallet().await;

    // The principal grants this agent wallet's key a delegation
    let form = json!({ "agent": a.key_did(), "production": SHOOT, "uses": ["editorial", "archival"], "days": 30 });
    let view = s.post(format!("{}/api/grants", s.requester), form).await;
    let signoff = principal.accept_signoff_invitation(view["invitation"]["invitation_url"].as_str().unwrap()).await.unwrap();
    wait_state(&principal, &signoff.id, SignoffState::RequestReceived).await;
    principal.approve_signoff(&signoff.id, None).await.unwrap();
    wait_state(&principal, &signoff.id, SignoffState::Granted).await;
    let grant = principal.grants().pop().unwrap();
    assert_eq!(grant.credential["proof"].as_array().unwrap().len(), 1, "the remote agent countersigns later");

    // The agent signs under it, giving consent for the principal within it
    let mut options = json!({ "delegated": { "grant_id": grant.id, "production": SHOOT, "uses": ["editorial"] } });
    options["consent"] = consent(&p.email)["consent"].clone();
    let (session, invitation) = s.signoff(options).await;
    let job = agent.accept_signoff_invitation(&invitation).await.unwrap();
    let shown = wait_state(&agent, &job.id, SignoffState::RequestReceived).await;
    assert_eq!(shown.mode.as_deref(), Some("delegated"));
    assert_eq!(shown.requester, s.verified());
    assert!(shown.delegation.is_some() && shown.consent.is_some());
    assert!(shown.blocker.is_none(), "{:?}", shown.blocker);
    agent.approve_signoff(&job.id, None).await.unwrap();
    wait_state(&agent, &job.id, SignoffState::Signed).await;
    let view = s.session(&session).await;
    assert_eq!(view["signoff"]["status"], "signed", "{view}");
    assert_eq!(view["signoff"]["signer"]["emails"][0], a.email.as_str());

    // The principal hears of it
    wait(|| principal.grants().iter().any(|g| g.id == grant.id && !g.notices.is_empty())).await;

    // A wallet without the delegated key can't answer
    let (other, _) = s.wallet().await;
    let (_, invitation) = s.signoff(json!({ "delegated": { "grant_id": grant.id, "production": SHOOT, "uses": ["editorial"] } })).await;
    let job = other.accept_signoff_invitation(&invitation).await.unwrap();
    let outcome = loop {
        let s = other.signoff(&job.id).unwrap();
        if s.state != SignoffState::Connecting {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(outcome.state == SignoffState::Failed || outcome.blocker.is_some(), "{outcome:?}");
}
