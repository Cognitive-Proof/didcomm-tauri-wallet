//! For trying the wallet app on a phone or an emulator: an issuer and a verifier on this machine, with new keys each time.
//!
//! ```bash
//! cargo run -p owt-issuer --example phone
//! adb reverse tcp:8490 tcp:8490
//! ```
//!
//! | | |
//! |---|---|
//! | `/offer` | a new offer of a credential, in three copies: opened on the phone, it goes to the wallet |
//! | `/ask` | a new request to show it, and to agree to a payment |
//! | `/result` | what came of the last request |
//!
//! It listens on 127.0.0.1 only.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::response::Redirect;
use axum::routing::get;
use owt_agent::{Agent, AgentConfig};
use owt_didcomm::did::key::{did_key, did_key_url};
use owt_didcomm::P256KeyPair;
use owt_issuer::{CredentialKind, Disclosable, Format, Issuer, IssuerConfig, LocalKeys, OpenIdConfig, OpenIdOptions, Order, Signer};
use owt_verifier::{OpenIdOptions as Asking, TrustedIssuer, Verifier, VerifierConfig};
use serde_json::json;

const VCT: &str = "https://example.org/identity";

struct Service {
    issuer: Issuer,
    verifier: Verifier,
    asked: Mutex<Option<String>>,
}

#[tokio::main]
async fn main() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8490").await.expect("port 8490");
    let url = "http://localhost:8490";
    let agent = Agent::new(AgentConfig::default()).unwrap();

    let key = P256KeyPair::generate();
    let (did, kid) = (did_key(&key.public()), did_key_url(&key.public()));
    let kinds = vec![CredentialKind::new("identity", Format::SdJwt { vct: VCT.into(), disclosable: Disclosable::All }, Signer::did(&kid, "key")).named("Identity")];
    let mut openid = OpenIdConfig::new(&format!("{url}/issuer")).unwrap();
    openid.name = Some("Test issuer".into());
    openid.batch_size = 3;
    let mut config = IssuerConfig::new(LocalKeys::new().with("key", key), kinds);
    config.openid = Some(openid);
    let issuer = Issuer::new(&agent, config).await.unwrap();

    let key = P256KeyPair::generate();
    let openid = owt_verifier::OpenIdConfig::with_did(url, &did_key_url(&key.public()), key.into()).unwrap().named("Test shop");
    let verifier = Verifier::new(&agent, VerifierConfig { openid: Some(openid), trusted_issuers: vec![TrustedIssuer::did(&did)], ..Default::default() }).unwrap();

    let routers = issuer.openid_router().unwrap().merge(verifier.openid_router());
    let service = Arc::new(Service { issuer, verifier, asked: Mutex::new(None) });
    let app = axum::Router::new().route("/offer", get(offer)).route("/ask", get(ask)).route("/result", get(result)).with_state(service).merge(routers);
    println!("{url}/offer, {url}/ask, {url}/result");
    axum::serve(listener, app).await.unwrap();
}

async fn offer(State(service): State<Arc<Service>>) -> Redirect {
    let order = Order::new("identity", json!({ "given_name": "Ann", "age_over_18": true }));
    let offer = service.issuer.offer_by_openid(vec![order], OpenIdOptions::default()).await.unwrap();
    Redirect::to(&offer.link)
}

async fn ask(State(service): State<Arc<Service>>) -> Redirect {
    let dcql = json!({ "credentials": [{ "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] }, "claims": [{ "path": ["age_over_18"] }] }] });
    let payment = json!({
        "type": "org.waltid.transaction-data.payment-authorization", "credential_ids": ["identity"], "transaction_data_hashes_alg": ["sha-256"],
        "merchant_name": "Test shop", "amount": "42.00", "currency": "EUR",
    });
    let asked = service.verifier.request_by_openid(dcql, Asking { transaction_data: vec![payment], ..Default::default() }).await.unwrap();
    *service.asked.lock().unwrap() = Some(asked.session.id);
    Redirect::to(&asked.link)
}

async fn result(State(service): State<Arc<Service>>) -> String {
    let asked = service.asked.lock().unwrap().clone();
    let Some(id) = asked else { return "nothing asked yet\n".into() };
    let session = service.verifier.session(&id).await.unwrap();
    match session.credentials() {
        Some(all) => all.iter().map(|c| format!("acceptable: {}\nclaims: {:?}\nagreed to: {:?}\n", c.is_acceptable(), c.claims, c.agreed_to)).collect(),
        None => format!("{:?}\n", session.state),
    }
}
