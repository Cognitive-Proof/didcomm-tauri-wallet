//! Credo and our own wallet present to the verifier, over DIDComm and OpenID4VP. The credentials are issued by Credo.
//!
//! See `interop/credo`: needs Node 22+ and `npm install` there, or the tests are skipped (a failure with
//! OWT_REQUIRE_INTEROP=1).

#[path = "../../../interop/credo/peer.rs"]
mod peer;


use owt_agent::{Agent, AgentConfig, Hosts};
use owt_didcomm::did::key::did_key_url;
use owt_didcomm::{Ed25519KeyPair, P256KeyPair, SigningKey};
use owt_holder::oid4vp::TrustUse;
use owt_holder::AgentEvent;
use owt_vc::status::Status;
use owt_vc::x509::Certificate;
use owt_verifier::{
    CredentialStatus, IssuerTrust, OpenIdConfig, OpenIdOptions, OpenIdRequest, PresentedCredential, Question, ResponseMode, Session, SessionState,
    TrustedIssuer, Verifier, VerifierConfig,
};
use peer::{Credo, TIMEOUT};
use serde_json::{json, Value};
use tokio::sync::broadcast;

const VCT: &str = "https://example.org/credentials/identity";
const MDL: &str = "org.iso.18013.5.1.mDL";
const NS: &str = "org.iso.18013.5.1";
/// Credo's status lists, as published.
const LISTS: &str = "https://status.example";

/// How the verifier names itself over OpenID4VP.
#[derive(Clone, Copy, Debug)]
enum Known {
    DidEd25519,
    DidP256,
    DnsName,
    Certificate,
}

fn file(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/x509/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn hosts(credo: &Credo) -> Hosts {
    Hosts::parse(&format!("status.example={}", credo.openid)).unwrap()
}

/// A verifier that trusts these issuers.
async fn verifier(credo: &Credo, known: Known, trusted_issuers: Vec<TrustedIssuer>) -> (Agent, Verifier) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}/openid", listener.local_addr().unwrap().port());
    let agent = Agent::new(AgentConfig { hosts: hosts(credo), ..Default::default() }).unwrap();
    agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let with_did = |key: SigningKey| OpenIdConfig::with_did(&url, &did_key_url(&key.public()), key);
    let chain = [Certificate::parse(&file("verifier.pem")).unwrap()];
    let certified = || SigningKey::from(P256KeyPair::from_pem(&file("verifier.key")).unwrap());
    let openid = match known {
        Known::DidEd25519 => with_did(Ed25519KeyPair::generate().into()),
        Known::DidP256 => with_did(P256KeyPair::generate().into()),
        Known::DnsName => OpenIdConfig::with_dns_name(&url, &chain, certified()),
        Known::Certificate => OpenIdConfig::with_certificate(&url, &chain, certified()),
    };
    let config = VerifierConfig { trusted_issuers, openid: Some(openid.unwrap().named("Test verifier")), ..Default::default() };
    let verifier = Verifier::new(&agent, config).unwrap();
    let app = axum::Router::new().nest("/openid", verifier.openid_router());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (agent, verifier)
}

async fn finished(verifier: &Verifier, session: &Session) -> Session {
    tokio::time::timeout(TIMEOUT, verifier.finished(&session.id)).await.expect("no answer in time").unwrap()
}

/// The one credential that was shown.
async fn shown(verifier: &Verifier, session: &Session) -> PresentedCredential {
    match finished(verifier, session).await.state {
        SessionState::Verified { mut credentials } if credentials.len() == 1 => credentials.remove(0),
        other => panic!("{other:?}"),
    }
}

/// Of a connection between the verifier and Credo: the verifier's side.
async fn connect_credo(credo: &Credo, agent: &Agent) -> String {
    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    credo.wait_for_connection(|did| owt_didcomm::did::same_did(did, &connection.our_did)).await;
    connection.id
}

fn identity_query() -> Value {
    json!({ "credentials": [{
        "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] },
        "claims": [{ "path": ["given_name"] }, { "path": ["age_over_18"], "values": [true] }]
    }] })
}

fn mdl_query() -> Value {
    json!({ "credentials": [{
        "id": "mdl", "format": "mso_mdoc", "meta": { "doctype_value": MDL },
        "claims": [{ "path": [NS, "given_name"], "intent_to_retain": false }]
    }] })
}

fn adult_definition() -> Value {
    json!({ "id": "identity-check", "input_descriptors": [{ "id": "identity", "constraints": { "fields": [
        { "path": ["$.type"], "filter": { "type": "array", "contains": { "const": "IdentityCredential" } } },
        { "path": ["$.credentialSubject.age"], "filter": { "type": "number", "minimum": 18 } }
    ] } }] })
}

/// A JSON-LD credential from `issuer`, with entry 7 of a status list of its own.
async fn ld_credential(credo: &Credo, issuer: &str) -> (Value, String) {
    let list = credo.call("POST", "/bitstring-list", json!({ "issuer": issuer, "base": LISTS })).await;
    let uri = list["uri"].as_str().unwrap();
    let credential = json!({
        "@context": ["https://www.w3.org/2018/credentials/v1", list["context"], { "@vocab": "https://example.org/vocab#" }],
        "type": ["VerifiableCredential", "IdentityCredential"],
        "issuer": issuer,
        "issuanceDate": "2026-01-01T00:00:00Z",
        "credentialSubject": { "givenName": "Ann", "age": 42 },
        "credentialStatus": {
            "id": format!("{uri}#7"), "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
            "statusListIndex": "7", "statusListCredential": uri
        }
    });
    (credential, list["id"].as_str().unwrap().to_string())
}

/// The credential was as its issuer made it: check what was shown, then again once it is revoked.
fn check_identity(shown: &PresentedCredential, issuer: &str, status: Status) {
    assert_eq!(Value::Object(shown.claims.clone()), json!({ "given_name": "Ann", "age_over_18": true }), "only what was asked for");
    assert_eq!((shown.issuer.as_str(), &shown.types), (issuer, &vec![VCT.to_string()]));
    assert!(matches!(shown.trust, IssuerTrust::Trusted { .. }));
    assert_eq!(shown.is_acceptable(), status == Status::Valid);
    assert_eq!(shown.status, CredentialStatus::Checked { status });
}

fn check_ld(shown: &PresentedCredential, issuer: &str, status: Status) {
    assert_eq!((shown.format.as_str(), shown.issuer.as_str(), &shown.claims["age"]), ("ldp_vc", issuer, &json!(42)));
    assert!(matches!(shown.trust, IssuerTrust::Trusted { .. }));
    assert_eq!(shown.is_acceptable(), status == Status::Valid);
    assert_eq!(shown.status, CredentialStatus::Checked { status });
}

fn check_mdl(shown: &PresentedCredential, status: Status) {
    assert_eq!(Value::Object(shown.claims.clone()), json!({ (NS): { "given_name": "Ann" } }), "only what was asked for");
    assert_eq!((shown.format.as_str(), &shown.types), ("mso_mdoc", &vec![MDL.to_string()]));
    assert!(shown.holder.as_ref().unwrap().starts_with("did:key:"));
    assert_eq!(shown.is_acceptable(), status == Status::Valid);
    assert_eq!(shown.status, CredentialStatus::Checked { status });
}

// --- Credo as the holder -------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credo_presents_over_didcomm() {
    let Some(credo) = Credo::start().await else { return };
    let list = credo.call("POST", "/status-list", json!({ "base": LISTS })).await;
    let claims = json!({ "given_name": "Ann", "family_name": "Lee", "age_over_18": true });
    let status = json!({ "idx": 5, "uri": list["uri"] });
    let held = credo.call("POST", "/hold", json!({ "vct": VCT, "claims": claims, "status": status })).await;
    let issuer = held["issuer"].as_str().unwrap();
    let ld_issuer = credo.call("POST", "/issuer-did", json!({})).await["did"].as_str().unwrap().to_string();
    let (credential, bits) = ld_credential(&credo, &ld_issuer).await;
    let held_ld = credo.call("POST", "/hold", json!({ "format": "ldp_vc", "credential": credential })).await;

    let (agent, verifier) = verifier(&credo, Known::DidP256, vec![TrustedIssuer::did(issuer), TrustedIssuer::did(&ld_issuer)]).await;
    let connection = connect_credo(&credo, &agent).await;
    let ask = |question| verifier.request_by_didcomm(&connection, question, Some("Who are you?"));

    for (status, value) in [(Status::Valid, 0), (Status::Revoked, 1)] {
        credo.call("POST", "/status-list/set", json!({ "id": list["id"], "index": 5, "status": value })).await;
        credo.call("POST", "/bitstring-list/set", json!({ "id": bits, "index": 7, "set": value == 1 })).await;
        verifier.forget_status_lists();

        let session = ask(Question::Dcql(identity_query())).await.unwrap();
        let shown_sd_jwt = shown(&verifier, &session).await;
        check_identity(&shown_sd_jwt, issuer, status.clone());
        assert_eq!(shown_sd_jwt.holder.as_deref(), held["holder"].as_str());
        // Credo has our acknowledgement
        credo.wait_for_received(|r| r["kind"] == "proof-state" && r["threadId"] == json!(session.id) && r["state"] == "done").await;

        let session = ask(Question::PresentationExchange(adult_definition())).await.unwrap();
        let shown_ld = shown(&verifier, &session).await;
        check_ld(&shown_ld, &ld_issuer, status);
        assert_eq!(shown_ld.holder.as_deref(), held_ld["holder"].as_str());
        credo.wait_for_received(|r| r["kind"] == "proof-state" && r["threadId"] == json!(session.id) && r["state"] == "done").await;
    }
    credo.assert_no_failures().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credo_presents_over_openid4vp() {
    let Some(credo) = Credo::start().await else { return };
    let list = credo.call("POST", "/status-list", json!({ "base": LISTS })).await;
    let mdoc_list = credo.call("POST", "/status-list", json!({ "base": LISTS, "format": "cwt", "signer": "mdoc", "expires": true })).await;
    let claims = json!({ "given_name": "Ann", "family_name": "Lee", "age_over_18": true });
    // Bound to a bare P-256 key
    let status = json!({ "idx": 5, "uri": list["uri"] });
    let held = credo.call("POST", "/hold", json!({ "vct": VCT, "claims": claims, "status": status, "binding": "jwk" })).await;
    let issuer = held["issuer"].as_str().unwrap();
    let status = json!({ "idx": 6, "uri": mdoc_list["uri"] });
    let namespaces = json!({ (NS): { "given_name": "Ann", "family_name": "Hidden" } });
    credo.call("POST", "/hold", json!({ "format": "mso_mdoc", "doctype": MDL, "claims": namespaces, "status": status })).await;
    let ca = credo.call("GET", "/x509/issuer-root", json!({})).await;
    let ca = Certificate::parse(ca["root"].as_str().unwrap()).unwrap();
    let trusted = || vec![TrustedIssuer::did(issuer).only_for([VCT]), TrustedIssuer::certificate(ca.clone()).only_for([MDL])];
    let answer = |asked: &OpenIdRequest| credo.call("POST", "/oid4vp/answer", json!({ "link": asked.link, "trust": file("ca.pem") }));

    for (known, response_mode) in [
        (Known::DidEd25519, ResponseMode::Encrypted),
        (Known::DidP256, ResponseMode::Plain),
        (Known::DnsName, ResponseMode::Plain),
        (Known::Certificate, ResponseMode::Encrypted),
    ] {
        let (_agent, verifier) = verifier(&credo, known, trusted()).await;
        for query in [identity_query(), mdl_query()] {
            let options = OpenIdOptions { response_mode, redirect_uri: Some("https://shop.example/done".into()), ..Default::default() };
            let asked = verifier.request_by_openid(query.clone(), options).await.unwrap();
            let answered = answer(&asked).await;
            assert_eq!(answered["ok"], true, "{known:?}: {answered}");
            assert!(answered["redirectUri"].as_str().unwrap().starts_with("https://shop.example/done?response_code="), "{answered}");
            let credential = shown(&verifier, &asked.session).await;
            match credential.query_id.as_str() {
                "identity" => check_identity(&credential, issuer, Status::Valid),
                _ => check_mdl(&credential, Status::Valid),
            }
        }
    }

    // Revoked, and by an issuer that this verifier doesn't trust
    credo.call("POST", "/status-list/set", json!({ "id": list["id"], "index": 5, "status": 1 })).await;
    credo.call("POST", "/status-list/set", json!({ "id": mdoc_list["id"], "index": 6, "status": 1 })).await;
    let (_agent, strict) = verifier(&credo, Known::DidP256, trusted()).await;
    let (_agent, stranger) = verifier(&credo, Known::DidP256, vec![TrustedIssuer::did(issuer).only_for(["https://example.org/other"])]).await;
    for query in [identity_query(), mdl_query()] {
        let asked = strict.request_by_openid(query.clone(), OpenIdOptions::default()).await.unwrap();
        answer(&asked).await;
        let credential = shown(&strict, &asked.session).await;
        match credential.query_id.as_str() {
            "identity" => check_identity(&credential, issuer, Status::Revoked),
            _ => check_mdl(&credential, Status::Revoked),
        }
        let asked = stranger.request_by_openid(query, OpenIdOptions::default()).await.unwrap();
        answer(&asked).await;
        let credential = shown(&stranger, &asked.session).await;
        assert_eq!(credential.trust, IssuerTrust::NotTrusted);
    }

    // To a payment
    let payment = json!({ "type": "payment", "credential_ids": ["identity"], "transaction_data_hashes_alg": ["sha-256"], "amount": "42.00" });
    let asked = strict.request_by_openid(identity_query(), OpenIdOptions { transaction_data: vec![payment.clone()], ..Default::default() }).await.unwrap();
    answer(&asked).await;
    assert_eq!(shown(&strict, &asked.session).await.agreed_to, [payment]);

    let asked = strict.request_by_openid(identity_query(), OpenIdOptions::default()).await.unwrap();
    credo.call("POST", "/oid4vp/answer", json!({ "link": asked.link, "decline": true })).await;
    let declined = finished(&strict, &asked.session).await;
    assert!(matches!(&declined.state, SessionState::Declined { reason } if reason.contains("access_denied")), "{declined:?}");
}

// --- Our wallet as the holder --------------------------------------------------------------------------------------

struct Wallet {
    agent: owt_holder::Agent,
    events: broadcast::Receiver<AgentEvent>,
}

impl Wallet {
    async fn new(credo: &Credo) -> Self {
        let agent = owt_holder::Agent::open(owt_holder::AgentConfig { hosts: hosts(credo), ..Default::default() }).unwrap();
        agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let events = agent.subscribe();
        Self { agent, events }
    }

    async fn next<T>(&mut self, mut pick: impl FnMut(&AgentEvent) -> Option<T>) -> T {
        let next = async {
            loop {
                let event = self.events.recv().await.expect("event channel");
                if let AgentEvent::Error { error } = &event {
                    panic!("the wallet failed: {error}");
                }
                if let Some(found) = pick(&event) {
                    return found;
                }
            }
        };
        tokio::time::timeout(TIMEOUT, next).await.expect("timed out waiting for the wallet")
    }

    /// Take a credential from Credo's OpenID4VCI issuer.
    async fn take(&self, credo: &Credo, offer: Value) {
        let created = credo.call("POST", "/oid4vci/offer", offer).await;
        let offer = self.agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
        let done = self.agent.accept_openid_offer(&offer.id, None).await.unwrap();
        assert_eq!(done.state, owt_holder::OpenIdOfferState::Done, "{:?}", done.error);
    }

    async fn answer(&self, asked: &OpenIdRequest) -> owt_holder::Result<()> {
        let request = self.agent.receive_openid_request(&asked.link).await?;
        assert_eq!(request.verifier_name.as_deref(), Some("Test verifier"));
        self.agent.accept_openid_request(&request.id, &Default::default()).await?;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn our_wallet_presents_over_didcomm() {
    let Some(credo) = Credo::start().await else { return };
    let mut wallet = Wallet::new(&credo).await;
    let list = credo.call("POST", "/status-list", json!({ "base": LISTS })).await;
    let claims = json!({ "given_name": "Ann", "family_name": "Lee", "age_over_18": true });
    wallet.take(&credo, json!({ "vct": VCT, "claims": claims, "status": { "status_list": { "idx": 5, "uri": list["uri"] } } })).await;
    let issuer = wallet.agent.credentials()[0].issuer.clone();

    // The JSON-LD credential comes over DIDComm
    let ld_issuer = credo.call("POST", "/issuer-did", json!({})).await["did"].as_str().unwrap().to_string();
    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let to_credo = wallet.agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    let theirs = credo.wait_for_connection(|did| owt_didcomm::did::same_did(did, &to_credo.our_did)).await;
    let (credential, _) = ld_credential(&credo, &ld_issuer).await;
    credo.call("POST", "/offer-ld-credential", json!({ "connectionId": theirs["id"], "credential": credential })).await;
    let offer = wallet.next(|e| match e {
        AgentEvent::CredentialOffered { exchange } => Some(exchange.clone()),
        _ => None,
    });
    let offer = offer.await;
    wallet.agent.accept_credential_offer(&offer.id).await.unwrap();
    wallet.next(|e| matches!(e, AgentEvent::CredentialReceived { credential } if credential.issuer == ld_issuer).then_some(())).await;

    let (agent, verifier) = verifier(&credo, Known::DidP256, vec![TrustedIssuer::did(&issuer), TrustedIssuer::did(&ld_issuer)]).await;
    let invitation = agent.create_invitation(Some("Verifier"), None, false).await.unwrap();
    wallet.agent.accept_invitation(&invitation.url).await.unwrap();
    let connection = agent.connections().await.unwrap().remove(0).id;
    for question in [Question::Dcql(identity_query()), Question::PresentationExchange(adult_definition())] {
        let session = verifier.request_by_didcomm(&connection, question.clone(), Some("Who are you?")).await.unwrap();
        let request = wallet.next(|e| match e {
            AgentEvent::ProofRequested { exchange, can_answer: true } => Some(exchange.clone()),
            _ => None,
        });
        let request = request.await;
        wallet.agent.accept_proof_request(&request.id, &Default::default()).await.unwrap();
        let credential = shown(&verifier, &session).await;
        match question {
            Question::Dcql(_) => check_identity(&credential, &issuer, Status::Valid),
            Question::PresentationExchange(_) => check_ld(&credential, &ld_issuer, Status::Valid),
        }
        // The wallet has our acknowledgement
        wallet.next(|e| matches!(e, AgentEvent::ProofExchangeUpdated { exchange } if exchange.state == owt_holder::ProofExchangeState::Done).then_some(())).await;
    }

    let session = verifier.request_by_didcomm(&connection, Question::Dcql(identity_query()), None).await.unwrap();
    let request = wallet.next(|e| match e {
        AgentEvent::ProofRequested { exchange, .. } => Some(exchange.clone()),
        _ => None,
    });
    let request = request.await;
    wallet.agent.decline_proof_request(&request.id, Some("Not today")).await.unwrap();
    assert_eq!(finished(&verifier, &session).await.state, SessionState::Declined { reason: "Not today".into() });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn our_wallet_presents_over_openid4vp() {
    let Some(credo) = Credo::start().await else { return };
    let wallet = Wallet::new(&credo).await;
    let ca = credo.call("GET", "/x509/issuer-root", json!({})).await["root"].as_str().unwrap().to_string();
    wallet.agent.trust_certificate_for(&ca, &[TrustUse::Issuers]).unwrap();
    wallet.agent.trust_certificate_for(&file("ca.pem"), &[TrustUse::Verifiers]).unwrap();
    let list = credo.call("POST", "/status-list", json!({ "base": LISTS })).await;
    let mdoc_list = credo.call("POST", "/status-list", json!({ "base": LISTS, "format": "cwt", "signer": "mdoc", "expires": true })).await;
    let claims = json!({ "given_name": "Ann", "family_name": "Lee", "age_over_18": true });
    let status = |list: &Value| json!({ "status_list": { "idx": 5, "uri": list["uri"] } });
    wallet.take(&credo, json!({ "vct": VCT, "claims": claims, "status": status(&list) })).await;
    let issuer = wallet.agent.credentials()[0].issuer.clone();
    let namespaces = json!({ (NS): { "given_name": "Ann", "family_name": "Hidden" } });
    wallet.take(&credo, json!({ "doctype": MDL, "claims": namespaces, "status": status(&mdoc_list) })).await;
    let trusted = || vec![TrustedIssuer::did(&issuer), TrustedIssuer::certificate(Certificate::parse(&ca).unwrap())];

    for (known, response_mode) in [
        (Known::DidEd25519, ResponseMode::Plain),
        (Known::DidP256, ResponseMode::Encrypted),
        (Known::DnsName, ResponseMode::Encrypted),
        (Known::Certificate, ResponseMode::Plain),
    ] {
        let (_agent, verifier) = verifier(&credo, known, trusted()).await;
        for query in [identity_query(), mdl_query()] {
            let options = OpenIdOptions { response_mode, ..Default::default() };
            let asked = verifier.request_by_openid(query, options).await.unwrap();
            wallet.answer(&asked).await.unwrap_or_else(|error| panic!("{known:?}: {error}"));
            let credential = shown(&verifier, &asked.session).await;
            match credential.query_id.as_str() {
                "identity" => check_identity(&credential, &issuer, Status::Valid),
                _ => check_mdl(&credential, Status::Valid),
            }
        }
        // Declined
        let asked = verifier.request_by_openid(identity_query(), OpenIdOptions { response_mode, ..Default::default() }).await.unwrap();
        let request = wallet.agent.receive_openid_request(&asked.link).await.unwrap();
        wallet.agent.decline_openid_request(&request.id).await.unwrap();
        assert!(matches!(finished(&verifier, &asked.session).await.state, SessionState::Declined { .. }));
        // Once answered, the link is of no more use
        assert!(wallet.agent.receive_openid_request(&asked.link).await.is_err());
    }
}
