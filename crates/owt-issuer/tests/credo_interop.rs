//! Credo takes what we issue, verifies it, and refuses it once we revoked it.
//!
//! Credo reads the status of SD-JWT VCs and mdocs only: that a revoked JSON-LD credential or vc+jwt is refused is tested
//! in `issuance.rs`, with our own verifier.
//!
//! See `interop/credo`: needs Node 22+ and `npm install` there, or the tests are skipped (a failure with
//! OWT_REQUIRE_INTEROP=1).

#[path = "../../../interop/credo/peer.rs"]
mod peer;

use owt_agent::{Agent, AgentConfig, Hosts};
use owt_didcomm::did::key::did_key_url;
use owt_didcomm::{Ed25519KeyPair, P256KeyPair, SigningKey};
use owt_issuer::{
    Client, CredentialKind, Disclosable, Format, Holder, Issuer, IssuerConfig, ListConfig, LocalKeys, OpenIdConfig, OpenIdOptions, Order, Session,
    SessionState, Signer, State, StatusPolicy,
};
use owt_vc::w3c::{CREDENTIALS_V1_CONTEXT, CREDENTIALS_V2_CONTEXT};
use owt_vc::x509::Certificate;
use peer::{Credo, TIMEOUT};
use serde_json::{json, Value};

const VCT: &str = "https://example.org/credentials/identity";
const MDL: &str = "org.iso.18013.5.1.mDL";
const NS: &str = "org.iso.18013.5.1";

fn file(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/x509/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

struct World {
    agent: Agent,
    issuer: Issuer,
    url: String,
}

impl World {
    /// An issuer whose lists and certificates Credo knows.
    async fn new(credo: &Credo) -> Self {
        Self::with(credo, |_| {}).await
    }

    async fn with(credo: &Credo, change: impl FnOnce(&mut OpenIdConfig)) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let hosts = Hosts::parse(&format!("status.example={url}")).unwrap();
        let agent = Agent::new(AgentConfig { hosts, ..Default::default() }).unwrap();
        agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();

        let (ed, p256) = (SigningKey::from(Ed25519KeyPair::generate()), SigningKey::from(P256KeyPair::generate()));
        let by_ed = Signer::did(did_key_url(&ed.public()), "ed");
        let by_p256 = Signer::did(did_key_url(&p256.public()), "p256");
        let keys = LocalKeys::new().with("ed", ed).with("p256", p256).with("certified", P256KeyPair::from_pem(&file("signer.key")).unwrap());
        let by_certificate = Signer::certificate(vec![Certificate::parse(&file("signer.pem")).unwrap()], "certified");
        let sd_jwt = || Format::SdJwt { vct: VCT.into(), disclosable: Disclosable::All };
        let vocabulary = json!({ "@vocab": "https://example.org/vocab#" });
        let ld = Format::JsonLd {
            contexts: vec![json!(CREDENTIALS_V1_CONTEXT), vocabulary.clone()],
            types: vec!["IdentityCredential".into()],
            proof_type: "Ed25519Signature2018".into(),
        };
        let jwt = Format::Jwt { contexts: vec![json!(CREDENTIALS_V2_CONTEXT), vocabulary], types: vec!["Badge".into()] };
        let kinds = vec![
            CredentialKind::new("es256", sd_jwt(), by_p256.clone()).status(StatusPolicy::Suspendable),
            CredentialKind::new("eddsa", sd_jwt(), by_ed.clone()).status(StatusPolicy::Revocable),
            CredentialKind::new("certified", sd_jwt(), by_certificate.clone().known_as("https://issuer.example")).status(StatusPolicy::Revocable),
            CredentialKind::new("mdl", Format::mdoc(MDL), by_certificate).status(StatusPolicy::Revocable),
            CredentialKind::new("ld", ld, by_ed),
            CredentialKind::new("jwt", jwt, by_p256).status(StatusPolicy::Revocable),
        ];
        let mut openid = OpenIdConfig::new(&format!("{url}/issuer")).unwrap();
        openid.login_url = Some(format!("{url}/login").parse().unwrap());
        openid.clients = vec![Client { id: "credo".into(), redirect_uris: vec!["http://127.0.0.1/back".into()] }];
        openid.batch_size = 4;
        change(&mut openid);
        let mut config = IssuerConfig::new(keys, kinds);
        config.lists = Some(ListConfig::new("https://status.example/lists"));
        config.openid = Some(openid);
        let issuer = Issuer::new(&agent, config).await.unwrap();
        let app = axum::Router::new().nest("/lists", issuer.lists_router()).merge(issuer.openid_router().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        credo.call("POST", "/map-host", json!({ "origin": "https://status.example", "to": url })).await;
        credo.call("POST", "/trust", json!({ "certificate": file("ca.pem") })).await;
        Self { agent, issuer, url }
    }

    async fn accepted(&self, id: &str) -> Session {
        let done = self.issuer.once(id, |s| !matches!(s.state, SessionState::Offered | SessionState::Issuing | SessionState::Issued));
        let session = tokio::time::timeout(TIMEOUT, done).await.expect("not accepted in time").unwrap();
        assert_eq!(session.state, SessionState::Accepted);
        session
    }
}

fn order(kind: &str) -> Order {
    let claims = match kind {
        "mdl" => json!({ (NS): { "given_name": "Ann", "birth_date": "1990-02-03", "portrait": "AQID", "age_over_18": true } }),
        "ld" => json!({ "credentialSubject": { "givenName": "Ann" } }),
        _ => json!({ "given_name": "Ann", "age_over_18": true }),
    };
    Order::new(kind, claims)
}

async fn verify(credo: &Credo, id: &Value) -> Value {
    credo.call("POST", "/verify", json!({ "id": id })).await
}

/// Credo finds a credential good, and not so once it is revoked.
async fn good_until_revoked(credo: &Credo, world: &World, kind: &str, id: &Value, issuance: &str) {
    let result = verify(credo, id).await;
    assert_eq!(result["isValid"], true, "{kind}: {result}");
    if kind == "ld" {
        return;
    }
    if kind == "es256" {
        world.issuer.set_status(issuance, State::Suspended).await.unwrap();
        assert_eq!(verify(credo, id).await["isValid"], false, "suspended");
        world.issuer.set_status(issuance, State::Valid).await.unwrap();
        assert_eq!(verify(credo, id).await["isValid"], true, "restored");
    }
    world.issuer.set_status(issuance, State::Revoked).await.unwrap();
    let result = verify(credo, id).await;
    assert_eq!(result["isValid"], false, "{kind}");
    // For that reason, and no other
    assert!(result["error"].as_str().unwrap().to_lowercase().contains("status"), "{kind}: {result}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credo_takes_credentials_over_didcomm() {
    let Some(credo) = Credo::start_holder().await else { return };
    let world = World::new(&credo).await;
    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = world.agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    credo.wait_for_connection(|did| owt_didcomm::did::same_did(did, &connection.our_did)).await;
    for (kind, binding) in [("es256", json!("Ed25519")), ("eddsa", json!("P-256")), ("eddsa", json!("jwk")), ("ld", Value::Null)] {
        let session = world.issuer.offer_by_didcomm(&connection.id, order(kind), Some("For you")).await.unwrap();
        // The one offered last
        let thread = peer::poll(|| async {
            let received = credo.call("GET", "/received", json!({})).await;
            received.as_array().unwrap().iter().rev().find(|r| r["kind"] == "credential-state").filter(|r| r["state"] == "offer-received").map(|r| r["threadId"].clone())
        });
        let thread = thread.await.expect("Credo got no offer");
        credo.call("POST", "/accept-offer", json!({ "threadId": thread, "binding": binding })).await;
        let session = world.accepted(&session.id).await;
        let credential = credo.call("POST", "/received-credential", json!({ "threadId": thread })).await;
        good_until_revoked(&credo, &world, kind, &credential["id"], &session.issuances[0]).await;
    }
    credo.assert_no_failures().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credo_takes_credentials_over_openid4vci() {
    let Some(credo) = Credo::start_holder().await else { return };
    let world = World::new(&credo).await;
    for (kinds, binding, tx_code) in [
        (vec!["es256", "mdl", "ld"], "did", true),
        (vec!["eddsa"], "jwk", false),
        (vec!["certified"], "did", false),
    ] {
        let orders = kinds.iter().map(|kind| order(kind)).collect();
        let offer = world.issuer.offer_by_openid(orders, OpenIdOptions { tx_code }).await.unwrap();
        let taken = credo.call("POST", "/oid4vci/accept", json!({ "offer": offer.link, "txCode": offer.tx_code, "binding": binding })).await;
        let session = world.accepted(&offer.session.id).await;
        let taken = taken["credentials"].as_array().unwrap();
        assert_eq!(taken.len(), kinds.len());
        for (kind, issuance) in session.kinds.iter().zip(&session.issuances) {
            let credential = taken.iter().find(|c| c["kind"] == json!(kind)).unwrap();
            good_until_revoked(&credo, &world, kind, &credential["id"], issuance).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credo_takes_several_copies_at_once() {
    let Some(credo) = Credo::start_holder().await else { return };
    let world = World::new(&credo).await;
    for binding in ["did", "jwk"] {
        let offer = world.issuer.offer_by_openid(vec![order("es256"), order("mdl")], OpenIdOptions::default()).await.unwrap();
        let taken = credo.call("POST", "/oid4vci/accept", json!({ "offer": offer.link, "binding": binding, "copies": 4 })).await;
        let taken = taken["credentials"].as_array().unwrap();
        assert!(taken.len() == 2 && taken.iter().all(|c| c["copies"] == 4), "{taken:?}");
        let session = world.accepted(&offer.session.id).await;
        assert_eq!(session.issuances.len(), 8);
        assert_eq!(verify(&credo, &taken[1]["id"]).await["isValid"], true);
        // One of them revoked is that one alone
        world.issuer.set_status(&session.issuances[2], State::Revoked).await.unwrap();
        for copy in 0..4 {
            let result = credo.call("POST", "/verify", json!({ "id": taken[0]["id"], "copy": copy })).await;
            assert_eq!(result["isValid"], copy != 2, "{binding} {copy}: {result}");
        }
    }
}

/// Credo comes back for what was deferred, with a refreshed token; everything encrypted, because Credo wants it so or we do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credo_comes_back_for_deferred_credentials_and_takes_them_encrypted() {
    let Some(credo) = Credo::start_holder().await else { return };
    for (wanted, required) in [(false, false), (true, false), (false, true)] {
        let world = World::with(&credo, |openid| openid.require_encryption = required).await;
        let orders = vec![Order::later("eddsa"), order("mdl"), Order::later("ld")];
        let offer = world.issuer.offer_by_openid(orders, OpenIdOptions::default()).await.unwrap();
        let taken = credo.call("POST", "/oid4vci/accept", json!({ "offer": offer.link, "binding": "did", "encrypted": wanted })).await;
        assert_eq!(taken["credentials"].as_array().unwrap().len(), 1, "{taken}");
        assert_eq!(world.issuer.session(&offer.session.id).await.unwrap().state, SessionState::Deferred);

        let collect = || credo.call("POST", "/oid4vci/collect", json!({ "offer": taken["waiting"] }));
        world.issuer.provide(&offer.session.id, "eddsa", order("eddsa").claims.unwrap()).await.unwrap();
        let first = collect().await;
        assert_eq!((first["deferred"].as_u64(), first["refreshed"].as_bool()), (Some(1), Some(true)), "{first}");
        world.issuer.provide(&offer.session.id, "ld", order("ld").claims.unwrap()).await.unwrap();
        let second = collect().await;
        assert_eq!(second["deferred"], 0, "{second}");

        let session = world.accepted(&offer.session.id).await;
        let all = [&first["credentials"][0], &taken["credentials"][0], &second["credentials"][0]];
        for ((kind, issuance), credential) in session.kinds.iter().zip(&session.issuances).zip(all) {
            assert_eq!(credential["kind"], json!(kind));
            good_until_revoked(&credo, &world, kind, &credential["id"], issuance).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credo_signs_in_for_credentials() {
    let Some(credo) = Credo::start_holder().await else { return };
    let world = World::new(&credo).await;
    let link = world.issuer.openid_invitation(&["es256", "mdl"]).unwrap();
    let request = json!({ "offer": link, "clientId": "credo", "redirectUri": "http://127.0.0.1:5555/back" });
    let url = credo.call("POST", "/oid4vci/sign-in", request).await["url"].as_str().unwrap().to_string();
    assert!(url.starts_with(&format!("{}/issuer/authorize", world.url)));
    let browser = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let login = browser.get(&url).send().await.unwrap().headers()["location"].to_str().unwrap().to_string();
    let login = url::Url::parse(&login).unwrap();
    let asked = world.issuer.sign_in(&login.query_pairs().next().unwrap().1).await.unwrap();
    let (session, back) = world.issuer.approve_sign_in(&asked.id, vec![order("es256"), order("mdl")]).await.unwrap();
    let taken = credo.call("POST", "/oid4vci/signed-in", json!({ "offer": link, "url": back, "binding": "did" })).await;
    assert_eq!(taken["credentials"].as_array().unwrap().len(), 2);
    let session = world.accepted(&session.id).await;
    for (credential, issuance) in taken["credentials"].as_array().unwrap().iter().zip(&session.issuances) {
        good_until_revoked(&credo, &world, credential["kind"].as_str().unwrap(), &credential["id"], issuance).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credo_verifies_a_vc_jwt() {
    let Some(credo) = Credo::start_holder().await else { return };
    let world = World::new(&credo).await;
    let subject = Holder::did(&did_key_url(&Ed25519KeyPair::generate().public())).unwrap();
    let issued = world.issuer.issue("jwt", &json!({ "credentialSubject": { "level": 3 } }), Some(&subject)).await.unwrap();
    let jwt = issued.credential.as_str().unwrap();
    let result = credo.call("POST", "/verify", json!({ "vcJwt": jwt })).await;
    assert_eq!(result["isValid"], true, "{result}");
    // Its signature with a byte changed
    let (rest, signature) = jwt.rsplit_once('.').unwrap();
    let first = if signature.starts_with('A') { "B" } else { "A" };
    let result = credo.call("POST", "/verify", json!({ "vcJwt": format!("{rest}.{first}{}", &signature[1..]) })).await;
    assert_eq!(result["isValid"], false);
}
