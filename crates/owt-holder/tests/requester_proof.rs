//! Who asks for a sign-off: requesters that prove their did:web, that don't, and that pretend to be another.

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use owt_agent::{AgentConfig as ServiceConfig, AgentEvent as ServiceEvent};
use owt_didcomm::did::web::{did_web_of, WebDid};
use owt_didcomm::{Attachment, Ed25519KeyPair, Message, X25519KeyPair};
use owt_holder::{Agent, AgentConfig, Hosts, RequesterCheck, Signoff, SignoffState};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const REQUEST: &str = "https://cawg.io/protocols/cawg-signoff/1.0/request";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn digest(value: &Value) -> String {
    b64(Sha256::digest(serde_json_canonicalizer::to_vec(value).unwrap()))
}

/// The proof as the specification has it, written apart from the wallet's own code.
fn prove(message: &mut Message, kid: &str, key: &Ed25519KeyPair) {
    let attachments: Map<String, Value> =
        message.attachments.iter().flatten().map(|a| (a.id.clone().unwrap(), json!(digest(&a.data)))).collect();
    let statement = json!({
        "type": "https://cawg.io/protocols/cawg-signoff/1.0/proof",
        "revision": 3,
        "message": {
            "id": message.id, "type": message.type_, "pthid": message.pthid, "from": message.from, "to": message.to,
            "created_time": message.created_time, "expires_time": message.expires_time,
        },
        "body_sha256": digest(&message.body),
        "attachments_sha256": attachments,
    });
    let header = b64(json!({ "alg": "EdDSA", "kid": kid }).to_string());
    let payload = b64(serde_json_canonicalizer::to_vec(&statement).unwrap());
    let signature = b64(key.sign(format!("{header}.{payload}").as_bytes()));
    let mut proof = Attachment::json("requester-proof", statement);
    proof.data["jws"] = json!(format!("{header}..{signature}"));
    message.attachments.get_or_insert_with(Vec::new).push(proof);
}

/// A site with a did:web, whose document is served on this machine.
struct Site {
    web: WebDid,
    key: Ed25519KeyPair,
    /// For [`Hosts`].
    mapping: String,
}

async fn site(origin: &str) -> Site {
    let key = Ed25519KeyPair::generate();
    let web = WebDid { did: did_web_of(origin), authentication: key.public(), key_agreement: X25519KeyPair::generate().public(), endpoints: vec![] };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mapping = format!("{}=http://{}", origin.trim_start_matches("https://"), listener.local_addr().unwrap());
    let document = web.document();
    let app = axum::Router::new().route("/.well-known/did.json", axum::routing::get(move || async move { axum::Json(document) }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Site { web, key, mapping }
}

/// A requester sends the wallet a `request` that says it is `claimed`, changed by `prepare` once it is addressed. Returns
/// the sign-off as the wallet has it then.
async fn ask(hosts: &str, claimed: &str, prepare: impl FnOnce(&mut Message)) -> Signoff {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/didcomm", listener.local_addr().unwrap());
    let requester = owt_agent::Agent::new(ServiceConfig::service(&url)).unwrap();
    let app = axum::Router::new().nest("/didcomm", requester.router());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut events = requester.subscribe();
    let invitation = requester.create_invitation(Some("Sign"), Some("cawg.signoff"), false).await.unwrap();

    let wallet = Agent::open(AgentConfig { hosts: Hosts::parse(hosts).unwrap(), ..Default::default() }).unwrap();
    let signoff = wallet.accept_signoff_invitation(&invitation.url).await.unwrap();
    let connection = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let ServiceEvent::TrustPingReceived { connection_id, .. } = events.recv().await.unwrap() {
                return requester.connection(&connection_id).await.unwrap();
            }
        }
    })
    .await
    .unwrap();

    let body = json!({
        "mode": "direct", "purpose": "Sign off", "requester_did": claimed, "challenge": b64([7; 32]),
        "asset": { "format": "image/jpeg", "sha256": "x", "thumbnail": "#thumb" }, "assertions": [], "role": [], "x509": { "accepted_roots": [], "alg": ["Ed25519"] },
    });
    let mut message = Message::new(REQUEST, body).pthid(invitation.id.clone());
    message.expires_time = message.created_time.map(|t| t + 600);
    message.from = Some(connection.our_did.clone());
    message.to = Some(vec![connection.their_did.clone()]);
    message.attachments = Some(vec![Attachment::base64("thumb", b"jpeg")]);
    prepare(&mut message);
    requester.send(&connection.id, message).await.unwrap();
    for _ in 0..200 {
        let now = wallet.signoff(&signoff.id).unwrap();
        if now.state != SignoffState::Connecting && !(now.state == SignoffState::Failed && now.error.is_none()) {
            return now;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the wallet never took the request");
}

fn assert_refused(signoff: &Signoff, why: &str) {
    assert_eq!(signoff.state, SignoffState::Failed);
    assert_eq!(signoff.requester, None);
    let error = signoff.error.as_deref().unwrap();
    assert!(error.contains(why), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requester_shows_who_it_is() {
    let real = site("https://registry.example").await;
    let (did, kid) = (real.web.did.clone(), real.web.authentication_kid());
    let shown = ask(&real.mapping, &did, |m| prove(m, &kid, &real.key)).await;
    assert_eq!(shown.state, SignoffState::RequestReceived, "{:?}", shown.error);
    assert_eq!(shown.requester, Some(RequesterCheck::Verified { host: "registry.example".into() }));
    assert_eq!(shown.public()["requester"], json!({ "state": "verified", "host": "registry.example" }));

    // A request without a proof
    assert_refused(&ask(&real.mapping, &did, |_| {}).await, "no proof");
    // Its host is not there: nobody listens on the port
    let gone = "registry.example=http://127.0.0.1:1";
    assert_refused(&ask(gone, &did, |m| prove(m, &kid, &real.key)).await, "registry.example could not be asked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requester_that_pretends_is_refused() {
    let real = Arc::new(site("https://registry.example").await);
    let fake = site("https://fake.example").await;
    let hosts = format!("{},{}", real.mapping, fake.mapping);
    let (did, kid) = (real.web.did.clone(), real.web.authentication_kid());

    // It names the real site, and signs with a key of its own: under the real key's name, or its own
    assert_refused(&ask(&hosts, &did, |m| prove(m, &kid, &fake.key)).await, "signature is wrong");
    assert_refused(&ask(&hosts, &did, |m| prove(m, &fake.web.authentication_kid(), &fake.key)).await, "by did:web:fake.example");
    assert_refused(&ask(&hosts, &did, |m| prove(m, &format!("{did}#other"), &fake.key)).await, "doesn't list the key");
    // It passes on what the real site signed for it: the proof names another connection
    let passed_on = |m: &mut Message| {
        let mut theirs = m.clone();
        theirs.from = Some("did:peer:2.Ez6LSreal".into());
        theirs.to = Some(vec!["did:peer:2.Ez6LSfake".into()]);
        prove(&mut theirs, &kid, &real.key);
        m.attachments = theirs.attachments;
    };
    assert_refused(&ask(&hosts, &did, passed_on).await, "not about this message");
    // It changes what the real site signed
    let changed_body = |m: &mut Message| {
        prove(m, &kid, &real.key);
        m.body["purpose"] = json!("Something else");
    };
    assert_refused(&ask(&hosts, &did, changed_body).await, "not about this message");
    let changed_picture = |m: &mut Message| {
        prove(m, &kid, &real.key);
        m.attachments.as_mut().unwrap()[0] = Attachment::base64("thumb", b"another");
    };
    assert_refused(&ask(&hosts, &did, changed_picture).await, "not about this message");
    // Two proofs, of which one is right
    let twice = |m: &mut Message| {
        prove(m, &kid, &real.key);
        let again = m.attachments.as_ref().unwrap()[1].clone();
        m.attachments.as_mut().unwrap().push(again);
    };
    assert_refused(&ask(&hosts, &did, twice).await, "several attachments");
    // The host it names answers with another site's document
    let wrong = format!("registry.example={}", fake.mapping.split_once('=').unwrap().1);
    assert_refused(&ask(&wrong, &did, |m| prove(m, &kid, &real.key)).await, "doesn't have the DID document");
    // As itself it may ask, under its own name
    let honest = ask(&hosts, &fake.web.did, |m| prove(m, &fake.web.authentication_kid(), &fake.key)).await;
    assert_eq!(honest.requester, Some(RequesterCheck::Verified { host: "fake.example".into() }));
}

/// Refused before anyone is asked: what a request may not have, or must have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_breaks_the_rules_is_refused() {
    let site = site("https://registry.example").await;
    let kid = site.web.authentication_kid();
    type Change = fn(&mut Message);
    let cases: [(&str, Change); 9] = [
        ("unknown field `requester`", |m| m.body["requester"] = json!({ "name": "The Registry" })),
        ("unknown field `title`", |m| m.body["asset"]["title"] = json!("a.jpg")),
        ("unknown attachment `extra`", |m| m.attachments.as_mut().unwrap().push(Attachment::json("extra", json!({})))),
        ("no `assertions`", |m| drop(m.body.as_object_mut().unwrap().remove("assertions"))),
        ("a thumbnail", |m| m.attachments = None),
        ("32 bytes", |m| m.body["challenge"] = json!("c")),
        ("from the future", |m| m.created_time = m.created_time.map(|t| t + 90)),
        ("expires", |m| m.expires_time = None),
        ("at most 24 hours", |m| m.expires_time = m.created_time.map(|t| t + 90_000)),
    ];
    for (why, change) in cases {
        let refused = ask(&site.mapping, &site.web.did, |m| {
            change(m);
            prove(m, &kid, &site.key);
        })
        .await;
        assert_eq!(refused.state, SignoffState::Failed, "{why}");
        assert!(refused.error.as_deref().unwrap().contains(why), "{why}: {:?}", refused.error);
    }
}
