//! The wallet with an OpenID4VCI issuer that answers as the test says: batches, deferred credentials, refresh tokens
//! and encryption, right and wrong. (With real issuers: `credo_interop.rs`, and owt-issuer's `issuance.rs`.)

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use owt_didcomm::did::key::did_key_url;
use owt_didcomm::encoding::b64url_decode;
use owt_didcomm::{jwe, Ed25519KeyPair, P256KeyPair};
use owt_holder::{Agent, AgentConfig, AgentEvent, OpenIdOffer, OpenIdOfferState, Unlock};
use serde_json::{json, Map, Value};

const VCT: &str = "https://example.org/Membership";

/// Makes the answer to a credential request (decrypted, if it was encrypted).
type Answer = Box<dyn FnOnce(&Value) -> (u16, Value) + Send>;
/// Changes the copies of a credential before they are given.
type Change = Box<dyn FnOnce(&mut Vec<Value>) + Send>;

struct Inner {
    metadata: Value,
    key: Ed25519KeyPair,
    /// What wallets encrypt requests to.
    request_key: P256KeyPair,
    /// Answers of the token endpoint, and of the (deferred) credential endpoint, in turn.
    tokens: VecDeque<(u16, Value)>,
    answers: VecDeque<Answer>,
    /// What the wallet sent: token requests, credential requests (with the path and token), notifications.
    asked_tokens: Vec<Vec<(String, String)>>,
    asked: Vec<(String, String, Value)>,
    events: Vec<String>,
    /// Encrypt answers, when asked to.
    encrypts: bool,
    dpop_algs: Vec<&'static str>,
    /// The DPoP proofs that came with credential requests.
    dpop: Vec<String>,
}

#[derive(Clone)]
struct Issuer {
    url: String,
    inner: Arc<Mutex<Inner>>,
}

fn encryption(key: &P256KeyPair, kid: &str) -> Value {
    let mut jwk = key.public().to_jwk();
    (jwk["kid"], jwk["alg"], jwk["use"]) = (json!(kid), json!("ECDH-ES"), json!("enc"));
    json!({ "jwks": { "keys": [jwk] }, "enc_values_supported": ["A256GCM"], "encryption_required": false })
}

impl Issuer {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let metadata = json!({
            "credential_issuer": url,
            "credential_endpoint": format!("{url}/credential"),
            "deferred_credential_endpoint": format!("{url}/deferred"),
            "notification_endpoint": format!("{url}/notification"),
            "batch_credential_issuance": { "batch_size": 3 },
            "credential_configurations_supported": {
                "a": { "format": "dc+sd-jwt", "vct": VCT, "cryptographic_binding_methods_supported": ["did:key"], "proof_types_supported": { "jwt": { "proof_signing_alg_values_supported": ["EdDSA"] } } },
                "b": { "format": "dc+sd-jwt", "vct": VCT, "cryptographic_binding_methods_supported": ["did:key"], "proof_types_supported": { "jwt": { "proof_signing_alg_values_supported": ["EdDSA"] } } },
            },
        });
        let inner = Inner {
            metadata,
            key: Ed25519KeyPair::generate(),
            request_key: P256KeyPair::generate(),
            tokens: Default::default(),
            answers: Default::default(),
            asked_tokens: vec![],
            asked: vec![],
            events: vec![],
            encrypts: true,
            dpop_algs: vec!["EdDSA"],
            dpop: vec![],
        };
        let issuer = Self { url, inner: Arc::new(Mutex::new(inner)) };
        let app = Router::new()
            .route("/.well-known/openid-credential-issuer", get(|State(i): State<Issuer>| async move { Json(i.lock().metadata.clone()) }))
            .route("/.well-known/oauth-authorization-server", get(|State(i): State<Issuer>| async move {
                Json(json!({ "issuer": i.url, "token_endpoint": format!("{}/token", i.url), "dpop_signing_alg_values_supported": i.lock().dpop_algs }))
            }))
            .route("/token", post(token))
            .route("/credential", post(|s: State<Issuer>, h: HeaderMap, b: Bytes| credential(s, "credential", h, b)))
            .route("/deferred", post(|s: State<Issuer>, h: HeaderMap, b: Bytes| credential(s, "deferred", h, b)))
            // As Google's servers, in front of every site on Cloud Run: no POST without its length, also when it is empty
            .route("/nonce", post(|h: HeaderMap| async move {
                match h.get("content-length") {
                    Some(length) if length == "0" => Json(json!({ "c_nonce": "fresh" })).into_response(),
                    _ => (StatusCode::LENGTH_REQUIRED, "<b>411.</b> That’s an error.").into_response(),
                }
            }))
            .route("/notification", post(|State(i): State<Issuer>, Json(note): Json<Value>| async move {
                i.lock().events.push(note["event"].as_str().unwrap().to_string());
                StatusCode::NO_CONTENT
            }))
            .with_state(issuer.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        issuer
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    fn answer(&self, answer: impl FnOnce(&Value) -> (u16, Value) + Send + 'static) {
        self.lock().answers.push_back(Box::new(answer));
    }

    /// Give the credential in a copy for each key asked for, after `change`d.
    fn gives(&self, change: impl FnOnce(&mut Vec<Value>) + Send + 'static) {
        let key = self.lock().key.clone();
        self.answer(move |request| {
            let mut copies = kids(request).iter().map(|kid| copy(&key, kid, "gold")).collect();
            change(&mut copies);
            (200, json!({ "credentials": copies, "notification_id": "n" }))
        });
    }

    fn defers(&self, interval: u64) {
        self.answer(move |_| (202, json!({ "transaction_id": "t", "interval": interval })));
    }

    fn link(&self, ids: &[&str]) -> String {
        let offer = json!({ "credential_issuer": self.url, "credential_configuration_ids": ids, "grants": { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code" } } });
        url::Url::parse_with_params("openid-credential-offer://", [("credential_offer", offer.to_string())]).unwrap().to_string()
    }

    /// Offer credentials to a wallet, which accepts.
    async fn offer(&self, wallet: &Agent, ids: &[&str]) -> OpenIdOffer {
        let offer = wallet.receive_openid_offer(&self.link(ids)).await.unwrap();
        let _ = wallet.accept_openid_offer(&offer.id, None).await;
        wallet.openid_offer(&offer.id).unwrap()
    }
}

async fn token(State(issuer): State<Issuer>, Form(form): Form<Vec<(String, String)>>) -> Response {
    let mut inner = issuer.lock();
    inner.asked_tokens.push(form);
    let (status, body) = inner.tokens.pop_front().unwrap_or((200, json!({ "access_token": "first", "token_type": "DPoP", "expires_in": 600 })));
    (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
}

async fn credential(State(issuer): State<Issuer>, path: &str, headers: HeaderMap, body: Bytes) -> Response {
    let mut inner = issuer.lock();
    let refuse = |error: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response();
    let request: Value = if headers["content-type"] == "application/jwt" {
        match inner.request_key.decrypt(std::str::from_utf8(&body).unwrap()) {
            Ok(request) => serde_json::from_slice(&request).unwrap(),
            Err(_) => return refuse("invalid_encryption_parameters"),
        }
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    let token = headers["authorization"].to_str().unwrap().strip_prefix("DPoP ").unwrap().to_string();
    inner.dpop.push(headers["dpop"].to_str().unwrap().into());
    inner.asked.push((path.to_string(), token, request.clone()));
    let Some(answer) = inner.answers.pop_front() else { return refuse("unexpected") };
    let (status, body) = answer(&request);
    let status = StatusCode::from_u16(status).unwrap();
    if let Value::String(page) = body {
        return (status, page).into_response();
    }
    let asked = &request["credential_response_encryption"];
    if status.is_success() && inner.encrypts && !asked.is_null() {
        let header = Map::from_iter([("kid".to_string(), asked["jwk"]["kid"].clone())]);
        let sealed = jwe::ecdh_es_compact(body.to_string().as_bytes(), &asked["jwk"], asked["enc"].as_str().unwrap(), &header).unwrap();
        return (status, [("content-type", "application/jwt")], sealed).into_response();
    }
    (status, Json(body)).into_response()
}

/// The keys a credential request has proofs of.
fn kids(request: &Value) -> Vec<String> {
    let kid = |proof: &Value| {
        let header: Value = serde_json::from_slice(&b64url_decode(proof.as_str().unwrap().split('.').next().unwrap()).unwrap()).unwrap();
        header["kid"].as_str().unwrap().to_string()
    };
    request["proofs"]["jwt"].as_array().unwrap().iter().map(kid).collect()
}

fn copy(key: &Ed25519KeyPair, kid: &str, level: &str) -> Value {
    let issuer = did_key_url(&key.public());
    let claims = json!({ "iss": issuer.split('#').next().unwrap(), "vct": VCT, "level": level });
    let sd_jwt = owt_vc::sdjwt::issue(claims.as_object().unwrap(), &[], &issuer, key, Some(json!({ "kid": kid }))).unwrap();
    json!({ "credential": sd_jwt })
}

fn wallet() -> Agent {
    Agent::open(AgentConfig::default()).unwrap()
}

#[tokio::test]
async fn copies_may_come_in_any_order_and_fewer_than_asked_for() {
    let issuer = Issuer::start().await;
    let wallet = wallet();
    issuer.gives(|copies| copies.reverse());
    assert_eq!(issuer.offer(&wallet, &["a"]).await.state, OpenIdOfferState::Done);
    assert_eq!(kids(&issuer.lock().asked[0].2).len(), 3);
    issuer.gives(|copies| copies.truncate(2));
    issuer.offer(&wallet, &["a"]).await;
    // An issuer without batches, and one with huge ones
    for size in [0, 1_000_000] {
        issuer.lock().metadata["batch_credential_issuance"]["batch_size"] = json!(size);
        issuer.gives(|_| {});
        issuer.offer(&wallet, &["a"]).await;
    }
    let copies: Vec<usize> = wallet.credentials().iter().map(|c| c.copies).collect();
    assert_eq!(copies, [3, 2, 1, 10]);
    assert_eq!(issuer.lock().events, ["credential_accepted"; 4]);
}

#[tokio::test]
async fn an_empty_request_says_that_it_is_empty() {
    let issuer = Issuer::start().await;
    issuer.lock().metadata["nonce_endpoint"] = json!(format!("{}/nonce", issuer.url));
    issuer.gives(|_| ());
    let offer = issuer.offer(&wallet(), &["a"]).await;
    assert_eq!((offer.state, offer.error), (OpenIdOfferState::Done, None));
    // The proof has the nonce
    let (_, _, request) = issuer.lock().asked[0].clone();
    let proof = request["proofs"]["jwt"][0].as_str().unwrap().split('.').nth(1).unwrap().to_string();
    let proof: Value = serde_json::from_slice(&b64url_decode(&proof).unwrap()).unwrap();
    assert_eq!(proof["nonce"], "fresh");
}

/// Ed25519 has two names (RFC 9864): the wallet uses the one the issuer knows.
#[tokio::test]
async fn algorithms_go_by_the_name_the_issuer_lists() {
    let alg = |jwt: &str| serde_json::from_slice::<Value>(&b64url_decode(jwt.split('.').next().unwrap()).unwrap()).unwrap()["alg"].clone();
    for (listed, expected) in [(vec!["Ed25519", "ES256"], "ES256"), (vec!["EdDSA", "Ed25519"], "Ed25519"), (vec!["EdDSA"], "EdDSA"), (vec!["ES256"], "ES256")] {
        let issuer = Issuer::start().await;
        {
            let mut inner = issuer.lock();
            inner.metadata["credential_configurations_supported"]["a"]["proof_types_supported"]["jwt"]["proof_signing_alg_values_supported"] = json!(listed);
            inner.dpop_algs = listed;
        }
        issuer.gives(|_| {});
        let wallet = wallet();
        assert_eq!(issuer.offer(&wallet, &["a"]).await.state, OpenIdOfferState::Done, "{expected}");
        {
            let inner = issuer.lock();
            assert_eq!((alg(inner.asked[0].2["proofs"]["jwt"][0].as_str().unwrap()), alg(&inner.dpop[0])), (json!(expected), json!(expected)));
        }
        // Only a verifier that takes signatures by the key it is bound to gets the credential
        for (takes, answered) in [(json!(["ES256"]), expected == "ES256"), (json!(["Ed25519", "ES384"]), expected != "ES256"), (json!(null), true)] {
            let mut link = url::Url::parse("openid4vp://").unwrap();
            let query = json!({ "credentials": [{ "id": "a", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] } }] });
            link.query_pairs_mut()
                .append_pair("client_id", "redirect_uri:https://verifier.example/post")
                .append_pair("response_type", "vp_token")
                .append_pair("response_mode", "direct_post")
                .append_pair("response_uri", "https://verifier.example/post")
                .append_pair("nonce", "n")
                .append_pair("dcql_query", &query.to_string())
                .append_pair("client_metadata", &json!({ "vp_formats_supported": { "dc+sd-jwt": { "kb-jwt_alg_values": takes } } }).to_string());
            let request = wallet.receive_openid_request(link.as_str()).await.unwrap();
            match wallet.openid_request_preview(&request.id, &Default::default()) {
                Ok(_) => assert!(answered, "{expected} to {takes}"),
                Err(error) => assert!(!answered && error.to_string().contains("doesn't take"), "{expected} to {takes}: {error}"),
            }
        }
    }
}

#[tokio::test]
async fn bad_batches_are_refused_whole() {
    let issuer = Issuer::start().await;
    let wallet = wallet();
    let key = issuer.lock().key.clone();
    let other = did_key_url(&Ed25519KeyPair::generate().public());
    let bad: Vec<(&str, Change)> = vec![
        ("no credential", Box::new(|copies| copies.clear())),
        ("4 copies", Box::new(|copies| copies.push(copies[0].clone()))),
        ("another key", Box::new(|copies| copies[1] = copies[0].clone())),
        ("another key", Box::new({ let key = key.clone(); move |copies| copies[2] = copy(&key, &other, "gold") })),
        ("no credential", Box::new(|copies| copies[1] = json!({}))),
    ];
    for (reason, change) in bad {
        issuer.gives(change);
        let offer = issuer.offer(&wallet, &["a"]).await;
        assert_eq!(offer.state, OpenIdOfferState::Failed);
        assert!(offer.error.as_ref().unwrap().contains(reason), "{reason}: {:?}", offer.error);
    }
    // Copies that say different things
    issuer.answer(move |request| {
        let copies: Vec<Value> = kids(request).iter().zip(["gold", "gold", "silver"]).map(|(kid, level)| copy(&key, kid, level)).collect();
        (200, json!({ "credentials": copies, "notification_id": "n" }))
    });
    assert!(issuer.offer(&wallet, &["a"]).await.error.unwrap().contains("don't say the same"));
    assert!(wallet.credentials().is_empty());
    assert_eq!(issuer.lock().events, ["credential_failure"; 6]);
}

fn temp_wallet() -> AgentConfig {
    let dir = std::env::temp_dir().join(format!("owt-oid4vci-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    AgentConfig { data_file: Some(PathBuf::from(&dir).join("wallet.owt.json")), unlock: Some(Unlock::passphrase("correct horse battery")), ..Default::default() }
}

async fn second() {
    tokio::time::sleep(Duration::from_millis(1100)).await;
}

/// A deferred credential, for a wallet that closes in between, with a token that ends and refresh tokens that work once.
#[tokio::test]
async fn deferred_credentials_are_collected_after_a_restart() {
    let issuer = Issuer::start().await;
    let config = temp_wallet();
    let wallet = Agent::open(config.clone()).unwrap();
    issuer.lock().tokens.push_back((200, json!({ "access_token": "first", "token_type": "DPoP", "expires_in": 1, "refresh_token": "r1" })));
    issuer.defers(3);
    issuer.gives(|_| {});
    let offer = issuer.offer(&wallet, &["a", "b"]).await;
    assert_eq!((offer.state, offer.credential_ids.len(), &offer.error), (OpenIdOfferState::Waiting, 1, &None));
    let shown = offer.public();
    assert!(shown["check_at"].is_u64());
    for secret in ["r1", "first", "\"t\"", "secret"] {
        assert!(!shown.to_string().contains(secret), "the app sees {secret}");
    }
    let early = wallet.collect_openid_offer(&offer.id).await.unwrap_err().to_string();
    assert!(early.contains("left alone"), "{early}");
    assert_eq!(wallet.collect_openid_offers().await, 0);
    assert_eq!(issuer.lock().asked.len(), 2, "nothing was asked early");
    drop(wallet);

    let wallet = Agent::open(config.clone()).unwrap();
    tokio::time::sleep(Duration::from_millis(3100)).await;
    issuer.lock().tokens.push_back((200, json!({ "access_token": "second", "token_type": "DPoP", "expires_in": 600, "refresh_token": "r2" })));
    issuer.answer(|_| (202, json!({ "transaction_id": "t2", "interval": 1 })));
    assert_eq!(wallet.collect_openid_offers().await, 0);
    assert_eq!(wallet.openid_offer(&offer.id).unwrap().state, OpenIdOfferState::Waiting);
    drop(wallet);

    // The token is refused before its time: the wallet gets another
    let wallet = Agent::open(config.clone()).unwrap();
    second().await;
    issuer.answer(|_| (401, json!({ "error": "invalid_token" })));
    issuer.lock().tokens.push_back((200, json!({ "access_token": "third", "token_type": "DPoP", "expires_in": 600 })));
    let request = issuer.lock().asked[0].2.clone();
    let key = issuer.lock().key.clone();
    issuer.answer(move |_| (200, json!({ "credentials": kids(&request).iter().map(|kid| copy(&key, kid, "gold")).collect::<Vec<_>>(), "notification_id": "n" })));
    // Two at once: one asks
    let (one, two) = tokio::join!(wallet.collect_openid_offer(&offer.id), wallet.collect_openid_offer(&offer.id));
    assert_eq!((one.unwrap().state, two.unwrap().state), (OpenIdOfferState::Done, OpenIdOfferState::Done));
    let copies: Vec<usize> = wallet.credentials().iter().map(|c| c.copies).collect();
    assert_eq!(copies, [3, 3]);

    let inner = issuer.lock();
    let polls: Vec<(&str, &str)> = inner.asked[2..].iter().map(|(_, token, request)| (token.as_str(), request["transaction_id"].as_str().unwrap())).collect();
    assert_eq!(polls, [("second", "t"), ("second", "t2"), ("third", "t2")]);
    let refreshed: Vec<&str> = inner.asked_tokens[1..].iter().map(|form| form.iter().find(|(name, _)| name == "refresh_token").unwrap().1.as_str()).collect();
    assert_eq!(refreshed, ["r1", "r2"]);
    assert_eq!(inner.events, ["credential_accepted"; 2]);
    let _ = std::fs::remove_dir_all(config.data_file.unwrap().parent().unwrap());
}

#[tokio::test]
async fn waiting_outlasts_errors_that_pass_and_ends_with_the_others() {
    let issuer = Issuer::start().await;
    let wallet = wallet();
    let mut events = wallet.subscribe();
    let collect = |id: String| {
        let wallet = wallet.clone();
        async move {
            second().await;
            let _ = wallet.collect_openid_offer(&id).await;
            wallet.openid_offer(&id).unwrap()
        }
    };
    // Refused
    issuer.defers(1);
    let offer = issuer.offer(&wallet, &["a"]).await;
    issuer.answer(|_| (400, json!({ "error": "issuance_pending", "interval": 1 })));
    assert_eq!(collect(offer.id.clone()).await.state, OpenIdOfferState::Waiting, "earlier drafts");
    issuer.answer(|_| (400, json!({ "error": "credential_request_denied" })));
    let refused = collect(offer.id.clone()).await;
    assert_eq!(refused.state, OpenIdOfferState::Failed);
    assert!(refused.error.unwrap().contains("credential_request_denied"));
    assert!(wallet.collect_openid_offer(&offer.id).await.is_err());

    // Refused, but another came
    issuer.defers(1);
    issuer.gives(|_| {});
    let offer = issuer.offer(&wallet, &["a", "b"]).await;
    issuer.answer(|_| (400, json!({ "error": "invalid_transaction_id" })));
    let partly = collect(offer.id).await;
    assert_eq!((partly.state, partly.credential_ids.len()), (OpenIdOfferState::Done, 1));
    assert!(partly.error.unwrap().contains("invalid_transaction_id"));

    // Out of order for a while, with a proxy's page
    issuer.defers(1);
    let offer = issuer.offer(&wallet, &["a"]).await;
    issuer.answer(|_| (502, json!("<h1>Bad gateway</h1>")));
    let later = collect(offer.id.clone()).await;
    assert_eq!(later.state, OpenIdOfferState::Waiting);
    assert!(later.error.unwrap().contains("502"));
    assert!(later.check_at.unwrap() > later.created_at + 20, "an issuer in trouble is left alone for longer");
    // The user stops waiting
    let stopped = wallet.decline_openid_offer(&offer.id).unwrap();
    assert_eq!((stopped.state, stopped.check_at), (OpenIdOfferState::Declined, None));
    assert!(wallet.collect_openid_offer(&offer.id).await.is_err());

    // No place to ask
    issuer.lock().metadata.as_object_mut().unwrap().remove("deferred_credential_endpoint");
    issuer.defers(1);
    assert!(issuer.offer(&wallet, &["a"]).await.error.unwrap().contains("names no place to ask"));
    assert_eq!(wallet.credentials().len(), 1);
    let mut received = 0;
    while let Ok(event) = events.try_recv() {
        received += usize::from(matches!(event, AgentEvent::CredentialReceived { .. }));
    }
    assert_eq!(received, 1);
}

#[tokio::test]
async fn requests_and_answers_are_encrypted_when_the_issuer_can() {
    let issuer = Issuer::start().await;
    let wallet = wallet();
    {
        let mut inner = issuer.lock();
        inner.metadata["credential_request_encryption"] = encryption(&inner.request_key, "one");
        inner.metadata["credential_response_encryption"] = json!({ "alg_values_supported": ["ECDH-ES"], "enc_values_supported": ["A128GCM"], "encryption_required": false });
    }
    issuer.gives(|_| {});
    assert_eq!(issuer.offer(&wallet, &["a"]).await.state, OpenIdOfferState::Done);
    assert_eq!(issuer.lock().asked[0].2["credential_response_encryption"]["enc"], "A128GCM", "it was encrypted, and asks for that");

    // The issuer has a new key by the time the user accepts: also while a credential is deferred
    let rotate = |kid: &str| {
        let mut inner = issuer.lock();
        inner.request_key = P256KeyPair::generate();
        inner.metadata["credential_request_encryption"] = encryption(&inner.request_key, kid);
    };
    let offer = wallet.receive_openid_offer(&issuer.link(&["a"])).await.unwrap();
    rotate("two");
    issuer.defers(1);
    assert_eq!(wallet.accept_openid_offer(&offer.id, None).await.unwrap().state, OpenIdOfferState::Waiting);
    rotate("three");
    second().await;
    let request = issuer.lock().asked[1].2.clone();
    let key = issuer.lock().key.clone();
    issuer.answer(move |_| (200, json!({ "credentials": kids(&request).iter().map(|kid| copy(&key, kid, "gold")).collect::<Vec<_>>() })));
    assert_eq!(wallet.collect_openid_offer(&offer.id).await.unwrap().state, OpenIdOfferState::Done);
    assert!(issuer.lock().asked[2].2["credential_response_encryption"]["jwk"].is_object());

    // An answer in the clear is not what was asked for
    issuer.lock().encrypts = false;
    issuer.gives(|_| {});
    assert!(issuer.offer(&wallet, &["a"]).await.error.unwrap().contains("didn't encrypt"));
    assert_eq!(wallet.credentials().len(), 2);

    // And an issuer that insists on what we can't do isn't asked
    issuer.lock().metadata["credential_request_encryption"] = json!({ "jwks": { "keys": [] }, "enc_values_supported": ["A256GCM"], "encryption_required": true });
    let offer = wallet.receive_openid_offer(&issuer.link(&["a"])).await.unwrap();
    assert!(offer.credentials[0].unsupported.as_ref().unwrap().contains("insists on encryption"));
}

/// An issuer at `/tenant/`, with a slash at the end, whose authorization server says that it is `server`.
async fn tenant(server: impl Fn(&str) -> String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/tenant/", listener.local_addr().unwrap());
    let metadata = json!({
        "credential_issuer": url, "credential_endpoint": format!("{url}credential"),
        "credential_configurations_supported": { "a": { "format": "dc+sd-jwt", "vct": "https://example.org/a" } },
    });
    let ours = json!({ "issuer": server(&url), "token_endpoint": format!("{url}token") });
    let app = Router::new()
        // OpenID4VCI keeps the slash, and RFC 8414 drops it
        .route("/.well-known/openid-credential-issuer/tenant/", get(|| async { Json(metadata) }))
        .route("/.well-known/oauth-authorization-server/tenant", get(|| async { Json(ours) }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let offer = json!({ "credential_issuer": url, "credential_configuration_ids": ["a"], "grants": { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code" } } });
    url::Url::parse_with_params("openid-credential-offer://", [("credential_offer", offer.to_string())]).unwrap().to_string()
}

#[tokio::test]
async fn metadata_must_be_that_of_who_was_asked() {
    let wallet = wallet();
    let good = tenant(|url| url.to_string()).await;
    assert!(wallet.receive_openid_offer(&good).await.is_ok());
    let without_slash = tenant(|url| url.trim_end_matches('/').to_string()).await;
    assert!(wallet.receive_openid_offer(&without_slash).await.is_ok());
    let other = tenant(|_| "https://elsewhere.example".into()).await;
    assert!(wallet.receive_openid_offer(&other).await.unwrap_err().to_string().contains("another server"));
}
