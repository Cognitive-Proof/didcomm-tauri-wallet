//! CAWG Certificate Enrollment against a running ca-example-cawg (github.com/Cognitive-Proof/ca-example-cawg):
//! email code (with a wrong code first), web enrollment confirmed on the CA's site, renewal, revocation, and the
//! refusals.
//!
//! Start the CA (`cargo run` in its checkout, http://localhost:4011), then:
//!
//!   OWT_CAWG_CA=http://localhost:4011 cargo test -p owt-holder --test cawg_interop
//!
//! Without OWT_CAWG_CA the tests skip.

use std::time::Duration;

use owt_holder::oid4vp::TrustUse;
use owt_holder::{Agent, AgentConfig, AgentEvent, Enrollment, EnrollmentState, Hosts};
use serde_json::{json, Value};

fn ca() -> Option<String> {
    match std::env::var("OWT_CAWG_CA") {
        Ok(url) => Some(url.trim_end_matches('/').to_string()),
        Err(_) => {
            eprintln!("skipping: set OWT_CAWG_CA to a running ca-example-cawg");
            None
        }
    }
}

/// The CA's did:web is on this machine, over http.
fn config(ca: &str) -> AgentConfig {
    let host = ca.split_once("://").unwrap().1;
    AgentConfig { hosts: Hosts::parse(&format!("{host}={ca}")).unwrap(), ..Default::default() }
}

async fn wallet(ca: &str) -> Agent {
    let agent = Agent::open(config(ca)).unwrap();
    let root = reqwest::get(format!("{ca}/ca.pem")).await.unwrap().text().await.unwrap();
    agent.trust_certificate_for(&root, &[TrustUse::Signing]).unwrap();
    agent
}

async fn post(url: String, body: Value) -> Value {
    let response = reqwest::Client::new().post(&url).json(&body).send().await.unwrap();
    assert!(response.status().is_success(), "{url}: {}", response.text().await.unwrap());
    response.json().await.unwrap()
}

/// The subscriber agreement that the person accepts on the CA's site, by its digest.
async fn agreement(ca: &str) -> Value {
    let info: Value = reqwest::get(format!("{ca}/api/ca")).await.unwrap().json().await.unwrap();
    info["agreement"]["sha256"].clone()
}

async fn public_invitation(ca: &str) -> String {
    post(format!("{ca}/api/invitations"), json!({ "agreement": agreement(ca).await })).await["url"].as_str().unwrap().to_string()
}

/// The newest code the CA "emailed" to `email`, other than `not`.
async fn code_for(ca: &str, email: &str, not: Option<&str>) -> String {
    for _ in 0..50 {
        let outbox: Vec<Value> = reqwest::get(format!("{ca}/api/outbox")).await.unwrap().json().await.unwrap();
        let code = outbox.iter().filter(|m| m["to"] == email).find_map(|m| {
            let body = m["body"].as_str()?;
            let digits: String = body.replace(email, "").split(|c: char| !c.is_ascii_digit()).find(|run| run.len() == 6)?.to_string();
            Some(digits)
        });
        if let Some(code) = code.filter(|c| Some(c.as_str()) != not) {
            return code;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no code for {email} in the outbox");
}

async fn wait_for(agent: &Agent, id: &str, state: EnrollmentState) -> Enrollment {
    for _ in 0..200 {
        let e = agent.enrollment(id).unwrap();
        if e.state == state {
            return e;
        }
        assert!(e.state != EnrollmentState::Failed || state == EnrollmentState::Failed, "enrollment failed: {:?}", e.error);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("enrollment {id} never reached {state:?}: {:?}", agent.enrollment(id).unwrap());
}

fn email() -> String {
    format!("owt-{}@example.com", &uuid::Uuid::new_v4().to_string()[..8])
}

async fn certificate_status(ca: &str, serial: &str) -> Value {
    let list: Value = reqwest::get(format!("{ca}/api/certificates")).await.unwrap().json().await.unwrap();
    let list = list.as_array().cloned().or_else(|| list["certificates"].as_array().cloned()).unwrap_or_default();
    list.into_iter().find(|c| c["serial"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(serial))).unwrap_or(Value::Null)
}

#[tokio::test]
async fn email_code_renewal_and_revocation() {
    let Some(ca) = ca() else { return };
    let agent = wallet(&ca).await;
    let mut events = agent.subscribe();
    let email = email();

    let e = agent.enroll_certificate(&public_invitation(&ca).await, &email, None).await.unwrap();
    let e = wait_for(&agent, &e.id, EnrollmentState::CodeNeeded).await;
    assert_eq!(e.method.as_deref(), Some("email-code"));
    assert_eq!(e.sent_to.as_deref(), Some(email.as_str()));
    assert_eq!(e.ca_host().as_deref(), ca.split_once("://").map(|(_, host)| host));
    assert!(agent.submit_enrollment_code(&e.id, "123456", false).await.is_err(), "the person must compare the email");
    let code = code_for(&ca, &email, None).await;
    let wrong = if code == "000000" { "111111" } else { "000000" };
    agent.submit_enrollment_code(&e.id, wrong, true).await.unwrap();
    let e = wait_for(&agent, &e.id, EnrollmentState::CodeNeeded).await;
    assert!(e.retry.is_some(), "a wrong code may be tried again");
    agent.submit_enrollment_code(&e.id, &code, true).await.unwrap();
    let e = wait_for(&agent, &e.id, EnrollmentState::Issued).await;
    let first = e.certificate.clone().unwrap();
    assert_eq!(first.email, email);
    assert!(first.assurance.is_some());
    assert!(first.chain_pem.matches("BEGIN CERTIFICATE").count() >= 2);
    let mut saw = false;
    while let Ok(event) = events.try_recv() {
        saw |= matches!(event, AgentEvent::EnrollmentUpdated { ref enrollment } if enrollment["state"] == "issued");
    }
    assert!(saw, "the app hears of the certificate");
    assert!(!agent.enrollments()[0].public().to_string().contains("secret"));

    // Renewal: a new key, no new code, and the old certificate still good
    let renewal = agent.enroll_certificate(&public_invitation(&ca).await, &email, Some(&e.id)).await.unwrap();
    let renewal = wait_for(&agent, &renewal.id, EnrollmentState::Issued).await;
    assert_eq!(renewal.method.as_deref(), Some("renewal"));
    assert_ne!(renewal.key_did(), e.key_did());
    assert_eq!(agent.enrollment(&e.id).unwrap().certificate.unwrap().revoked, None, "grants made with it still stand");
    let renewed = renewal.certificate.clone().unwrap();
    assert_ne!(renewed.serial, first.serial);

    // Revocation, signed by the renewed certificate's key
    let revoked = agent.revoke_certificate(&renewal.id, &public_invitation(&ca).await, "keyCompromise").await.unwrap();
    assert_eq!(revoked.certificate.unwrap().revoked.as_deref(), Some("keyCompromise"));
    let status = certificate_status(&ca, &renewed.serial).await;
    assert!(status.to_string().contains("revoked") || status.to_string().contains("keyCompromise"), "{status}");
    // Nothing left to revoke or renew
    assert!(agent.revoke_certificate(&renewal.id, &public_invitation(&ca).await, "keyCompromise").await.is_err());
    assert!(agent.enroll_certificate(&public_invitation(&ca).await, &email, Some(&renewal.id)).await.is_err());
}

#[tokio::test]
async fn web_enrollment_confirmed_on_the_site() {
    let Some(ca) = ca() else { return };
    let agent = wallet(&ca).await;
    let email = email();

    // The person's side on the CA's website
    let id = post(format!("{ca}/api/enrollments"), json!({ "email": email, "agreement": agreement(&ca).await })).await["id"].as_str().unwrap().to_string();
    let code = code_for(&ca, &email, None).await;
    post(format!("{ca}/api/enrollments/{id}/code"), json!({ "code": code })).await;
    let invitation = post(format!("{ca}/api/enrollments/{id}/invitation"), json!({})).await["url"].as_str().unwrap().to_string();

    let e = agent.enroll_certificate(&invitation, &email, None).await.unwrap();
    wait_for(&agent, &e.id, EnrollmentState::ApproveCa).await;
    agent.approve_enrollment_ca(&e.id).await.unwrap();
    let e = wait_for(&agent, &e.id, EnrollmentState::ConfirmOnSite).await;
    assert_eq!(e.method.as_deref(), Some("enrollment"));
    assert_eq!(e.fingerprint().len(), 39);
    // "Yes, it matches"
    post(format!("{ca}/api/enrollments/{id}/confirm"), json!({ "fingerprint": e.fingerprint() })).await;
    let e = wait_for(&agent, &e.id, EnrollmentState::Issued).await;
    assert_eq!(e.certificate.unwrap().email, email);
}

#[tokio::test]
async fn refusals() {
    let Some(ca) = ca() else { return };

    // Not trusting any CA: refused before anything is sent
    let untrusting = Agent::open(config(&ca)).unwrap();
    let error = untrusting.enroll_certificate(&public_invitation(&ca).await, &email(), None).await.unwrap_err();
    assert!(error.to_string().contains("Trusted certificates"), "{error}");

    // Trusting another CA: the chain is refused, and the CA revokes what it issued
    let other = Agent::open(config(&ca)).unwrap();
    other.trust_certificate_for(include_str!("../../owt-vc/tests/x509/root.pem"), &[TrustUse::Signing]).unwrap();
    let email = email();
    let e = other.enroll_certificate(&public_invitation(&ca).await, &email, None).await.unwrap();
    wait_for(&other, &e.id, EnrollmentState::CodeNeeded).await;
    other.submit_enrollment_code(&e.id, &code_for(&ca, &email, None).await, true).await.unwrap();
    let e = wait_for(&other, &e.id, EnrollmentState::Failed).await;
    assert!(e.error.as_deref().unwrap().contains("refused"), "{:?}", e.error);
    assert!(e.certificate.is_none());

    // A web-enrollment invitation is bound to the email verified on the site
    let agent = wallet(&ca).await;
    let verified = self::email();
    let id = post(format!("{ca}/api/enrollments"), json!({ "email": verified, "agreement": agreement(&ca).await })).await["id"].as_str().unwrap().to_string();
    post(format!("{ca}/api/enrollments/{id}/code"), json!({ "code": code_for(&ca, &verified, None).await })).await;
    let invitation = post(format!("{ca}/api/enrollments/{id}/invitation"), json!({})).await["url"].as_str().unwrap().to_string();
    let e = agent.enroll_certificate(&invitation, &self::email(), None).await.unwrap();
    let e = wait_for(&agent, &e.id, EnrollmentState::Failed).await;
    assert!(e.error.as_deref().unwrap().contains("enrollment-not-found"), "{:?}", e.error);

    // Not an enrollment invitation, and not an email
    assert!(agent.enroll_certificate(&public_invitation(&ca).await, "nobody", None).await.is_err());
    let didcomm = agent.create_invitation(None, None, false).await.unwrap();
    assert!(agent.enroll_certificate(&didcomm.url, "a@example.com", None).await.is_err());
}
