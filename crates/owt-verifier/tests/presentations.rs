//! What the verifier takes and refuses, from a holder that does as the test says: right, and wrong in one thing at a time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use owt_agent::protocols::{
    FORMAT_DCQL_PRESENTATION, FORMAT_PEX_PRESENTATION, PRESENT_PROOF_ACK, PRESENT_PROOF_PRESENTATION, PRESENT_PROOF_PROBLEM_REPORT, PRESENT_PROOF_REQUEST,
};
use owt_agent::{Agent, AgentConfig, Hosts, Inbound, Outcome, Protocol};
use owt_didcomm::did::key::{did_key, did_key_url};
use owt_didcomm::did::{did_of, resolve_local, LocalResolver};
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::jws::{sign_jwt_with, Jwt};
use owt_didcomm::message::now_seconds;
use owt_didcomm::{jwe, Attachment, Ed25519KeyPair, Message, P256KeyPair, PublicKey, SigningKey};
use owt_vc::jsonld::StaticLoader;
use owt_vc::sdjwt::{issue, KeyBinding, SdJwt};
use owt_vc::status::Status;
use owt_vc::time::format_datetime;
use owt_vc::{ldp, w3c, PathElement};
use owt_verifier::{
    CredentialStatus, IssuerTrust, OpenIdConfig, OpenIdOptions, Question, ResponseMode, Session, SessionState, TrustedIssuer, Verifier, VerifierConfig,
};
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;

const VCT: &str = "https://example.org/identity";
const LIST: &str = "https://issuer.example/lists/1";

type Lists = Arc<Mutex<HashMap<String, String>>>;

/// Hands the test the proof requests that come in.
struct Requests(mpsc::UnboundedSender<Message>);

#[async_trait]
impl Protocol for Requests {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/present-proof/2.0"]
    }
    async fn handle(&self, _: &Agent, inbound: &Inbound) -> owt_agent::Result<Outcome> {
        if inbound.message.type_ != PRESENT_PROOF_REQUEST {
            return Ok(Outcome::NotMine);
        }
        self.0.send(inbound.message.clone()).unwrap();
        Ok(Outcome::Done)
    }
}

/// A holder's agent, connected to the verifier's.
struct Holder {
    agent: Agent,
    connection: String,
    /// The verifier's side of the connection.
    theirs: String,
    requests: mpsc::UnboundedReceiver<Message>,
}

struct World {
    service: Agent,
    verifier: Verifier,
    issuer: Ed25519KeyPair,
    /// The holder's key.
    key: SigningKey,
    lists: Lists,
    url: String,
    http: reqwest::Client,
}

async fn list(State(lists): State<Lists>, Path(id): Path<String>) -> Result<String, StatusCode> {
    lists.lock().unwrap().get(&id).cloned().ok_or(StatusCode::NOT_FOUND)
}

impl World {
    async fn new() -> Self {
        Self::with(Duration::from_secs(600)).await
    }

    async fn with(lifetime: Duration) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let hosts = Hosts::parse(&format!("issuer.example={url}")).unwrap();
        let service = Agent::new(AgentConfig { hosts, ..Default::default() }).unwrap();
        service.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let issuer = Ed25519KeyPair::generate();
        let ours = P256KeyPair::generate();
        let openid = OpenIdConfig::with_did(&format!("{url}/openid"), &did_key_url(&ours.public()), ours.into()).unwrap();
        let config = VerifierConfig {
            trusted_issuers: vec![TrustedIssuer::did(did_key(&issuer.public())).only_for([VCT, "IdentityCredential"])],
            lifetime,
            openid: Some(openid.named("Test verifier")),
            ..Default::default()
        };
        let verifier = Verifier::new(&service, config).unwrap();
        let lists = Lists::default();
        let app = axum::Router::new()
            .route("/lists/{id}", axum::routing::get(list))
            .with_state(lists.clone())
            .nest("/openid", verifier.openid_router());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let world = Self { service, verifier, issuer, key: Ed25519KeyPair::generate().into(), lists, url, http: reqwest::Client::new() };
        world.set_status(0);
        world
    }

    /// Publish the status of the credential at index 3.
    fn set_status(&self, status: u8) {
        use std::io::Write;
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(&[status << 6, 0, 0, 0]).unwrap();
        let claims = json!({ "sub": LIST, "iat": now_seconds(), "ttl": 60, "status_list": { "bits": 2, "lst": b64url_encode(zlib.finish().unwrap()) } });
        let header = json!({ "typ": "statuslist+jwt", "kid": did_key_url(&self.issuer.public()) });
        let jwt = sign_jwt_with(header.as_object().unwrap(), &claims, &self.issuer.clone().into()).unwrap();
        self.lists.lock().unwrap().insert("1".into(), jwt);
        self.verifier.forget_status_lists();
    }

    async fn holder(&self) -> Holder {
        let agent = Agent::new(AgentConfig::default()).unwrap();
        agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (tx, requests) = mpsc::unbounded_channel();
        agent.register(Arc::new(Requests(tx)));
        let invitation = self.service.create_invitation(None, None, false).await.unwrap();
        let before: Vec<String> = self.service.connections().await.unwrap().into_iter().map(|c| c.id).collect();
        let connection = agent.accept_invitation(&invitation.url).await.unwrap();
        let theirs = self.service.connections().await.unwrap().into_iter().find(|c| !before.contains(&c.id)).expect("the ping made a connection");
        Holder { agent, connection: connection.id, theirs: theirs.id, requests }
    }

    /// An SD-JWT VC, with these claims over the usual ones.
    fn credential(&self, issuer: &Ed25519KeyPair, claims: Value) -> String {
        let mut all = json!({
            "iss": did_key(&issuer.public()), "vct": VCT, "iat": 1_700_000_000, "exp": now_seconds() + 3600,
            "given_name": "Ann", "age_over_18": true,
            "status": { "status_list": { "idx": 3, "uri": LIST } },
        });
        for (name, value) in claims.as_object().unwrap() {
            all[name] = value.clone();
        }
        let hidden = [vec![PathElement::Key("given_name".into())], vec![PathElement::Key("age_over_18".into())]];
        let cnf = json!({ "jwk": self.key.public().to_jwk() });
        issue(all.as_object().unwrap(), &hidden, &did_key_url(&issuer.public()), issuer, Some(cnf)).unwrap()
    }

    fn present(&self, credential: &str, audience: &str, nonce: &str) -> String {
        // An expired credential doesn't verify now, but its holder may present it all the same
        let vc = SdJwt::parse(credential).unwrap().verify_with(&LocalResolver, &[], 1_750_000_000).unwrap();
        vc.present(&[vec![PathElement::Key("age_over_18".into())]], Some(KeyBinding { audience, nonce, key: &self.key, algs: &[], transactions: &[] })).unwrap()
    }

    async fn ask(&self, holder: &mut Holder) -> (Session, Message) {
        let session = self.verifier.request_by_didcomm(&holder.theirs, Question::Dcql(query()), Some("Are you an adult?")).await.unwrap();
        let request = tokio::time::timeout(Duration::from_secs(5), holder.requests.recv()).await.unwrap().unwrap();
        assert_eq!(request.id, session.id);
        (session, request)
    }

    async fn state(&self, id: &str) -> SessionState {
        self.verifier.session(id).await.unwrap().state
    }

    async fn failure(&self, id: &str) -> String {
        match self.state(id).await {
            SessionState::Failed { reason } => reason,
            other => panic!("{other:?}"),
        }
    }

    // --- OpenID4VP

    async fn link(&self, options: OpenIdOptions) -> Ask {
        let created = self.verifier.request_by_openid(query(), options).await.unwrap();
        let link = url::Url::parse(&created.link).unwrap();
        let outer: HashMap<String, String> = link.query_pairs().into_owned().collect();
        let response = self.http.get(&outer["request_uri"]).send().await.unwrap();
        assert_eq!(response.headers()["content-type"], "application/oauth-authz-req+jwt");
        assert_eq!(response.headers()["cache-control"], "no-store");
        let jwt = Jwt::parse(&response.text().await.unwrap()).unwrap();
        assert_eq!(jwt.claims["client_id"], json!(outer["client_id"]));
        Ask { session: created.session, request_uri: outer["request_uri"].clone(), jwt }
    }

    async fn post(&self, ask: &Ask, form: &[(&str, &str)]) -> (u16, Value) {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        body.extend_pairs(form);
        let request = self.http.post(ask.claim("response_uri")).header("content-type", "application/x-www-form-urlencoded").body(body.finish());
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    }

    /// The answer that `ask` wants.
    fn vp_token(&self, ask: &Ask) -> Value {
        let credential = self.credential(&self.issuer, json!({}));
        json!({ "identity": [self.present(&credential, ask.claim("client_id"), ask.claim("nonce"))] })
    }
}

/// An OpenID4VP request as a wallet reads it.
struct Ask {
    session: Session,
    request_uri: String,
    jwt: Jwt,
}

impl Ask {
    fn claim(&self, name: &str) -> &str {
        self.jwt.claims[name].as_str().unwrap()
    }

    fn encrypt(&self, answer: &Value) -> String {
        let jwk = &self.jwt.claims["client_metadata"]["jwks"]["keys"][0];
        jwe::ecdh_es_compact(answer.to_string().as_bytes(), jwk, "A256GCM", &Map::new()).unwrap()
    }
}

fn query() -> Value {
    json!({ "credentials": [{
        "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] },
        "claims": [{ "path": ["age_over_18"], "values": [true] }]
    }] })
}

/// The nonce and audience of a DCQL request, or challenge and domain of a presentation definition.
fn asked(request: &Message) -> (String, String) {
    let data = request.attachments.as_ref().unwrap()[0].json_data().unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    match data.get("options") {
        Some(options) => (text(&options["challenge"]), text(&options["domain"])),
        None => (text(&data["nonce"]), text(&data["audience"])),
    }
}

impl Holder {
    /// Answer the request with this id, and return what the verifier says to it.
    async fn answer(&self, id: &str, format: &str, presentation: Value) -> Message {
        let mut attachment = Attachment::json("vp", presentation);
        attachment.format = Some(format.into());
        let message = Message::new(PRESENT_PROOF_PRESENTATION, json!({})).thid(id).attach(attachment);
        self.agent.send_and_wait(&self.connection, message).await.unwrap()
    }

    async fn show(&self, id: &str, presentation: &str) -> Message {
        self.answer(id, FORMAT_DCQL_PRESENTATION, json!({ "vp_token": { "identity": [presentation] } })).await
    }
}

fn refused(reply: &Message, why: &str) {
    assert_eq!(reply.type_, PRESENT_PROOF_PROBLEM_REPORT);
    assert!(reply.body["description"].to_string().contains(why), "{why}: {}", reply.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_good_presentation_over_didcomm() {
    let world = World::new().await;
    let mut holder = world.holder().await;
    let mut events = world.verifier.subscribe();
    let (session, request) = world.ask(&mut holder).await;
    assert_eq!((&session.state, session.connection_id.as_deref()), (&SessionState::Requested, Some(holder.theirs.as_str())));
    let (nonce, audience) = asked(&request);
    let presentation = world.present(&world.credential(&world.issuer, json!({})), &audience, &nonce);
    assert_eq!(holder.show(&session.id, &presentation).await.type_, PRESENT_PROOF_ACK);

    let done = world.verifier.finished(&session.id).await.unwrap();
    assert_eq!(events.recv().await.unwrap(), done);
    let [shown] = done.credentials().unwrap() else { panic!("{done:?}") };
    assert_eq!((shown.query_id.as_str(), shown.format.as_str(), &shown.types), ("identity", "dc+sd-jwt", &vec![VCT.to_string()]));
    // What was disclosed, and nothing else
    assert_eq!(Value::Object(shown.claims.clone()), json!({ "age_over_18": true }));
    assert_eq!(shown.issuer, did_key(&world.issuer.public()));
    assert_eq!(shown.holder, Some(did_key(&world.key.public())));
    assert_eq!(shown.issued_at, Some(1_700_000_000));
    assert_eq!(shown.status, CredentialStatus::Checked { status: Status::Valid });
    assert_eq!(shown.trust, IssuerTrust::Trusted { by: shown.issuer.clone() });
    assert!(shown.is_acceptable());

    // The same answer again
    refused(&holder.show(&session.id, &presentation).await, "already answered");
    assert_eq!(world.verifier.session(&session.id).await.unwrap(), done);
    // and to another request
    let (next, again) = world.ask(&mut holder).await;
    refused(&holder.show(&next.id, &presentation).await, "abandoned");
    assert!(world.failure(&next.id).await.contains("nonce"), "{}", world.failure(&next.id).await);
    // That one is used up: a good answer comes too late
    let (nonce, _) = asked(&again);
    refused(&holder.show(&next.id, &world.present(&world.credential(&world.issuer, json!({})), &audience, &nonce)).await, "already answered");

    world.verifier.delete_session(&session.id).await.unwrap();
    assert!(world.verifier.session(&session.id).await.is_err());
    assert_eq!(world.verifier.delete_expired(Duration::ZERO).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_presentations_over_didcomm() {
    let world = World::new().await;
    let mut holder = world.holder().await;
    let good = world.credential(&world.issuer, json!({}));
    let minor = world.credential(&world.issuer, json!({ "age_over_18": false }));
    let expired = world.credential(&world.issuer, json!({ "exp": 1_760_000_000 }));
    let other = world.credential(&world.issuer, json!({ "vct": "https://example.org/library-card" }));
    type Make = Box<dyn Fn(&World, &str, &str) -> String>;
    let cases: Vec<(&str, &str, Make)> = vec![
        ("for another verifier", "audience", Box::new({ let c = good.clone(); move |w, _, n| w.present(&c, "didcomm:did:example:other", n) })),
        ("expired", "expired", Box::new(move |w, a, n| w.present(&expired, a, n))),
        ("not over 18", "does not answer", Box::new(move |w, a, n| w.present(&minor, a, n))),
        ("another credential", "does not answer", Box::new(move |w, a, n| w.present(&other, a, n))),
        ("without its key", "Key Binding", Box::new({ let c = good.clone(); move |w, a, n| { let p = w.present(&c, a, n); p[..=p.rfind('~').unwrap()].to_string() } })),
        ("by a thief", "signature", Box::new({ let c = good.clone(); move |_, a, n| {
            let thief = Ed25519KeyPair::generate().into();
            let vc = SdJwt::parse(&c).unwrap().verify(&LocalResolver).unwrap();
            vc.present(&[vec![PathElement::Key("age_over_18".into())]], Some(KeyBinding { audience: a, nonce: n, key: &thief, algs: &[], transactions: &[] })).unwrap()
        } })),
        // The disclosure says something else than the issuer signed
        ("altered", "does not refer to", Box::new({ let c = good.clone(); move |w, a, n| {
            let p = w.present(&c, a, n);
            let parts: Vec<&str> = p.split('~').collect();
            let forged = b64url_encode(json!(["c2FsdA", "age_over_18", true]).to_string());
            [parts[0], &forged, parts[2]].join("~")
        } })),
        ("not a credential", "SD-JWT", Box::new(|_, _, _| "nonsense".into())),
    ];
    for (what, why, make) in cases {
        let (session, request) = world.ask(&mut holder).await;
        let (nonce, audience) = asked(&request);
        let reply = holder.show(&session.id, &make(&world, &audience, &nonce)).await;
        refused(&reply, "");
        let reason = world.failure(&session.id).await;
        assert!(reason.contains(why), "{what}: {reason}");
        assert!(world.verifier.session(&session.id).await.unwrap().credentials().is_none());
    }

    // More than was asked for, and nothing at all
    for vp_token in [json!({}), json!(null), json!({ "identity": [] }), json!({ "identity": "x" }), json!({ "other": ["x"] })] {
        let (session, _) = world.ask(&mut holder).await;
        refused(&holder.answer(&session.id, FORMAT_DCQL_PRESENTATION, json!({ "vp_token": vp_token })).await, "");
        world.failure(&session.id).await;
    }
    // In another format than asked
    let (session, _) = world.ask(&mut holder).await;
    refused(&holder.answer(&session.id, FORMAT_PEX_PRESENTATION, json!({})).await, "no presentation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_and_trust_are_reported_apart() {
    let world = World::new().await;
    let mut holder = world.holder().await;
    let stranger = Ed25519KeyPair::generate();
    let ours = world.credential(&world.issuer, json!({}));
    let nowhere = world.credential(&world.issuer, json!({ "status": { "status_list": { "idx": 3, "uri": "https://issuer.example/lists/none" } } }));
    let private = world.credential(&world.issuer, json!({ "status": { "status_list": { "idx": 3, "uri": "https://127.0.0.1/lists/1" } } }));
    let odd = world.credential(&world.issuer, json!({ "status": { "custom": {} } }));
    let theirs = world.credential(&stranger, json!({}));
    let known = |status| CredentialStatus::Checked { status };
    let cases = [
        (&ours, 0, Some(known(Status::Valid)), true, true),
        (&ours, 1, Some(known(Status::Revoked)), true, false),
        (&ours, 2, Some(known(Status::Suspended)), true, false),
        (&ours, 3, Some(known(Status::Other { value: 3, message: None })), true, false),
        (&nowhere, 0, None, true, false),
        (&private, 0, None, true, false),
        (&odd, 0, None, true, false),
        // The list isn't this issuer's
        (&theirs, 0, None, false, false),
    ];
    for (credential, status, expected, trusted, acceptable) in cases {
        world.set_status(status);
        let (session, request) = world.ask(&mut holder).await;
        let (nonce, audience) = asked(&request);
        // Genuine, all of them
        assert_eq!(holder.show(&session.id, &world.present(credential, &audience, &nonce)).await.type_, PRESENT_PROOF_ACK);
        let session = world.verifier.session(&session.id).await.unwrap();
        let shown = &session.credentials().unwrap()[0];
        match expected {
            Some(expected) => assert_eq!(shown.status, expected),
            None => assert!(matches!(shown.status, CredentialStatus::Unknown { .. }), "{:?}", shown.status),
        }
        assert_eq!(matches!(shown.trust, IssuerTrust::Trusted { .. }), trusted);
        assert_eq!(shown.is_acceptable(), acceptable, "{shown:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_for_one_connection() {
    let world = World::new().await;
    let (mut holder, other) = (world.holder().await, world.holder().await);
    let (session, request) = world.ask(&mut holder).await;
    let (nonce, audience) = asked(&request);
    let presentation = world.present(&world.credential(&world.issuer, json!({})), &audience, &nonce);
    refused(&other.show(&session.id, &presentation).await, "no request of ours");
    refused(&other.show("made-up", &presentation).await, "no request of ours");
    // Nor can another decline it
    let decline = |id: &str| Message::new(PRESENT_PROOF_PROBLEM_REPORT, json!({ "description": { "code": "abandoned", "en": "No thanks" } })).thid(id);
    other.agent.send(&other.connection, decline(&session.id)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(world.state(&session.id).await, SessionState::Requested);
    assert_eq!(holder.show(&session.id, &presentation).await.type_, PRESENT_PROOF_ACK);

    let (session, _) = world.ask(&mut holder).await;
    holder.agent.send(&holder.connection, decline(&session.id)).await.unwrap();
    let declined = tokio::time::timeout(Duration::from_secs(5), world.verifier.finished(&session.id)).await.unwrap().unwrap();
    assert_eq!(declined.state, SessionState::Declined { reason: "No thanks".into() });
    refused(&holder.show(&session.id, &presentation).await, "already answered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_expires() {
    let world = World::with(Duration::ZERO).await;
    let mut holder = world.holder().await;
    let session = world.verifier.didcomm_request(&holder.theirs, Question::Dcql(query()), None).await.unwrap();
    let (nonce, audience) = asked(&session.1);
    let presentation = world.present(&world.credential(&world.issuer, json!({})), &audience, &nonce);
    refused(&holder.show(&session.0.id, &presentation).await, "expired");
    assert_eq!(world.state(&session.0.id).await, SessionState::Expired);
    assert!(holder.requests.try_recv().is_err());

    let created = world.verifier.request_by_openid(query(), OpenIdOptions::default()).await.unwrap();
    let link = url::Url::parse(&created.link).unwrap();
    let request_uri = link.query_pairs().find(|(k, _)| k == "request_uri").unwrap().1.into_owned();
    assert_eq!(world.http.get(request_uri).send().await.unwrap().status(), 400);
    assert_eq!(world.verifier.finished(&created.session.id).await.unwrap().state, SessionState::Expired);
    assert_eq!(world.verifier.delete_expired(Duration::from_secs(60)).await.unwrap(), 0);
    assert_eq!(world.verifier.delete_expired(Duration::ZERO).await.unwrap(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_ld_presentations() {
    let world = World::new().await;
    let mut holder = world.holder().await;
    let me = Ed25519KeyPair::generate();
    let (did, kid) = (did_key(&me.public()), did_key_url(&me.public()));
    let loader = StaticLoader::bundled();
    let sign = |issuer: &Ed25519KeyPair, age: u32, types: &[&str]| {
        let types = [&["VerifiableCredential"], types].concat();
        let credential = json!({
            "@context": ["https://www.w3.org/2018/credentials/v1", { "@vocab": "https://example.org/vocab#" }],
            "type": types,
            "issuer": did_key(&issuer.public()), "issuanceDate": "2026-01-01T00:00:00Z",
            "credentialSubject": { "id": did, "givenName": "Ann", "age": age }
        });
        let options = ldp::ProofOptions {
            proof_type: "Ed25519Signature2018".into(),
            verification_method: did_key_url(&issuer.public()),
            proof_purpose: "assertionMethod".into(),
            created: format_datetime(now_seconds() as i64),
            challenge: None,
            domain: None,
        };
        ldp::sign(&credential, &options, issuer, &loader).unwrap()
    };
    let present = |credential: &Value, challenge: &str, domain: &str| {
        let submission = owt_vc::pex::submission("adult", &[("identity".into(), 0)]);
        let vp = w3c::presentation(vec![credential.clone()], &did, Some(submission));
        w3c::sign_presentation(&vp, &kid, &me, challenge, Some(domain), now_seconds(), &loader).unwrap()
    };
    let definition = json!({ "id": "adult", "input_descriptors": [{ "id": "identity", "constraints": { "fields": [
        { "path": ["$.credentialSubject.age"], "filter": { "type": "number", "minimum": 18 } }
    ] } }] });
    let (adult, child) = (sign(&world.issuer, 42, &["IdentityCredential"]), sign(&world.issuer, 9, &["IdentityCredential"]));
    // An issuer that is trusted for one of the types only
    let mixed = sign(&world.issuer, 42, &["IdentityCredential", "Passport"]);
    let mut altered = child.clone();
    altered["credentialSubject"]["age"] = json!(42);

    let mut last = None;
    type Make<'a> = Box<dyn Fn(&str, &str) -> Value + 'a>;
    let cases: Vec<(&str, &str, Make)> = vec![
        ("good", "", Box::new(|c, d| present(&adult, c, d))),
        ("of a type too many", "", Box::new(|c, d| present(&mixed, c, d))),
        ("another challenge", "challenge", Box::new(|_, d| present(&adult, "other", d))),
        ("another domain", "domain", Box::new(|c, _| present(&adult, c, "did:example:other"))),
        ("too young", "does not fit", Box::new(|c, d| present(&child, c, d))),
        ("altered", "signature", Box::new(|c, d| present(&altered, c, d))),
        ("not signed by the holder", "no proof", Box::new(|c, d| { let mut vp = present(&adult, c, d); vp.as_object_mut().unwrap().remove("proof"); vp })),
    ];
    for (what, why, make) in cases {
        let good = why.is_empty();
        let question = Question::PresentationExchange(definition.clone());
        let session = world.verifier.request_by_didcomm(&holder.theirs, question, None).await.unwrap();
        let request = holder.requests.recv().await.unwrap();
        let (challenge, domain) = asked(&request);
        let vp = make(&challenge, &domain);
        let reply = holder.answer(&session.id, FORMAT_PEX_PRESENTATION, vp.clone()).await;
        assert_eq!(reply.type_ == PRESENT_PROOF_ACK, good, "{what}: {}", reply.body);
        if good {
            let session = world.verifier.session(&session.id).await.unwrap();
            let shown = &session.credentials().unwrap()[0];
            assert_eq!((shown.claims["age"].clone(), shown.holder.as_ref(), &shown.status), (json!(42), Some(&did), &CredentialStatus::NotRevocable));
            assert_eq!(shown.is_acceptable(), what == "good", "{what}");
            last = Some(vp);
        } else {
            let reason = world.failure(&session.id).await;
            assert!(reason.contains(why), "{what}: {reason}");
        }
    }
    // The good one, replayed
    let session = world.verifier.request_by_didcomm(&holder.theirs, Question::PresentationExchange(definition), None).await.unwrap();
    refused(&holder.answer(&session.id, FORMAT_PEX_PRESENTATION, last.unwrap()).await, "challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openid4vp_answers() {
    let world = World::new().await;
    let options = OpenIdOptions { redirect_uri: Some("https://shop.example/done?cart=1".into()), ..Default::default() };
    let ask = world.link(options).await;
    // Signed by who the client id says
    ask.jwt.verify(&signer(&ask.jwt)).unwrap();
    assert_eq!((ask.claim("response_mode"), ask.claim("aud")), ("direct_post.jwt", "https://self-issued.me/v2"));
    let with_nonce = world.http.post(&ask.request_uri).header("content-type", "application/x-www-form-urlencoded").body("wallet_nonce=abc").send().await.unwrap();
    assert_eq!(Jwt::parse(&with_nonce.text().await.unwrap()).unwrap().claims["wallet_nonce"], "abc");

    // These don't use the request up: whoever sends them hasn't read it, or can't encrypt
    let answer = json!({ "vp_token": world.vp_token(&ask), "state": ask.claim("state") });
    for (what, form) in [
        ("nothing", vec![]),
        ("no state", vec![("error", "access_denied".to_string())]),
        ("another state", vec![("response", ask.encrypt(&json!({ "vp_token": answer["vp_token"], "state": "guess" })))]),
        ("unencrypted", vec![("vp_token", answer["vp_token"].to_string()), ("state", ask.claim("state").to_string())]),
        ("not for our key", vec![("response", jwe::ecdh_es_compact(answer.to_string().as_bytes(), &P256KeyPair::generate().public().to_jwk(), "A256GCM", &Map::new()).unwrap())]),
        ("neither", vec![("response", ask.encrypt(&json!({ "state": ask.claim("state") })))]),
    ] {
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        assert_eq!(world.post(&ask, &form).await.0, 400, "{what}");
        assert_eq!(world.state(&ask.session.id).await, SessionState::Requested, "{what}");
    }

    // Many at once: one is taken
    let jwe = ask.encrypt(&answer);
    let form = [("response", jwe.as_str())];
    let answers = [world.post(&ask, &form), world.post(&ask, &form), world.post(&ask, &form), world.post(&ask, &form)];
    let [a, b, c, d] = answers;
    let answers: Vec<(u16, Value)> = <[_; 4]>::from(tokio::join!(a, b, c, d)).into();
    let taken: Vec<&Value> = answers.iter().filter(|(status, _)| *status == 200).map(|(_, body)| body).collect();
    assert_eq!(taken.len(), 1, "{answers:?}");
    let session = world.verifier.session(&ask.session.id).await.unwrap();
    assert!(session.credentials().unwrap()[0].is_acceptable());

    // Only who answered comes back with the code
    let back = url::Url::parse(taken[0]["redirect_uri"].as_str().unwrap()).unwrap();
    let code = back.query_pairs().find(|(k, _)| k == "response_code").unwrap().1.into_owned();
    assert!(back.query().unwrap().starts_with("cart=1&"));
    assert_eq!(world.verifier.returned(&session.id, &code).await.unwrap(), session);
    assert!(world.verifier.returned(&session.id, "guess").await.is_err());

    // Answered: no more to get or to say
    assert_eq!(world.http.get(&ask.request_uri).send().await.unwrap().status(), 400);
    assert_eq!(world.post(&ask, &form).await.0, 400);
    assert_eq!(world.http.get(format!("{}/openid/request/none", world.url)).send().await.unwrap().status(), 404);
}

fn payment(amount: &str) -> Value {
    json!({ "type": "org.waltid.transaction-data.payment-authorization", "credential_ids": ["identity"], "merchant_name": "Shop", "amount": amount, "currency": "EUR" })
}

/// Each transaction we ask about must be agreed to, as we wrote it, with a credential we asked for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openid4vp_transaction_data() {
    let world = World::new().await;
    let options = |transaction_data| OpenIdOptions { response_mode: ResponseMode::Plain, transaction_data, ..Default::default() };
    let credential = world.credential(&world.issuer, json!({}));
    let vc = SdJwt::parse(&credential).unwrap().verify_with(&LocalResolver, &[], now_seconds()).unwrap();
    let answer = |ask: &Ask, transactions: &[String]| {
        let binding = KeyBinding { audience: ask.claim("client_id"), nonce: ask.claim("nonce"), key: &world.key, algs: &[], transactions };
        let presentation = vc.present(&[vec![PathElement::Key("age_over_18".into())]], Some(binding)).unwrap();
        (json!({ "identity": [presentation] }).to_string(), ask.claim("state").to_string())
    };
    let both = vec![payment("42.00"), payment("1.50")];
    let entries = |ask: &Ask| -> Vec<String> { serde_json::from_value(ask.jwt.claims["transaction_data"].clone()).unwrap() };

    let ask = world.link(options(both.clone())).await;
    let (vp_token, state) = answer(&ask, &entries(&ask));
    assert_eq!(world.post(&ask, &[("vp_token", &vp_token), ("state", &state)]).await.0, 200);
    assert_eq!(world.verifier.session(&ask.session.id).await.unwrap().credentials().unwrap()[0].agreed_to, both);

    let other = b64url_encode(payment("4.20").to_string());
    for (what, agreed) in [("none", vec![]), ("one of two", vec![0]), ("one more", vec![0, 1, 2]), ("another instead", vec![0, 2])] {
        let ask = world.link(options(both.clone())).await;
        let mut all = entries(&ask);
        all.push(other.clone());
        let agreed: Vec<String> = agreed.into_iter().map(|i: usize| all[i].clone()).collect();
        let (vp_token, state) = answer(&ask, &agreed);
        assert_eq!(world.post(&ask, &[("vp_token", &vp_token), ("state", &state)]).await.0, 400, "{what}");
        assert!(world.failure(&ask.session.id).await.contains("agree"), "{what}");
    }

    // Without any, a request is as it was; and one that no wallet could answer isn't made
    assert!(world.link(options(vec![])).await.jwt.claims.get("transaction_data").is_none());
    let mut elsewhere = payment("1.00");
    elsewhere["credential_ids"] = json!(["card"]);
    for wrong in [elsewhere, json!({ "credential_ids": ["identity"] }), json!({ "type": "x" }), json!("x")] {
        assert!(world.verifier.request_by_openid(query(), options(vec![wrong.clone()])).await.is_err(), "{wrong}");
    }
}

/// The key that a request object's `kid` names, of the DID that its client id names.
fn signer(jwt: &Jwt) -> PublicKey {
    let kid = jwt.kid().unwrap();
    assert_eq!(jwt.claims["client_id"], format!("decentralized_identifier:{}", did_of(kid)));
    resolve_local(did_of(kid)).unwrap().authentication_key(kid).unwrap().key.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openid4vp_refusals() {
    let world = World::new().await;
    let plain = || OpenIdOptions { response_mode: ResponseMode::Plain, ..Default::default() };
    let first = world.link(plain()).await;
    assert!(first.jwt.claims["client_metadata"].get("jwks").is_none());
    let good = world.vp_token(&first);
    let credential = world.credential(&world.issuer, json!({}));

    async fn send(world: &World, ask: &Ask, vp_token: &Value) -> (u16, Value) {
        world.post(ask, &[("vp_token", &vp_token.to_string()), ("state", ask.claim("state"))]).await
    }
    assert_eq!(send(&world, &first, &good).await, (200, json!({})));

    let ask = world.link(plain()).await;
    assert_eq!(send(&world, &ask, &good).await.0, 400, "replayed");
    assert!(world.failure(&ask.session.id).await.contains("nonce"));

    let ask = world.link(plain()).await;
    let elsewhere = world.present(&credential, "decentralized_identifier:did:example:other", ask.claim("nonce"));
    assert_eq!(send(&world, &ask, &json!({ "identity": [elsewhere] })).await.0, 400, "for another verifier");
    assert!(world.failure(&ask.session.id).await.contains("audience"));

    let ask = world.link(plain()).await;
    let altered = world.vp_token(&ask)["identity"][0].as_str().unwrap().replacen('~', "~WyJ4IiwieSIsMV0~", 1);
    assert_eq!(send(&world, &ask, &json!({ "identity": [altered] })).await.0, 400, "altered");
    assert!(world.failure(&ask.session.id).await.contains("does not refer to"));

    // Genuine, but revoked: for the service to refuse
    world.set_status(1);
    let ask = world.link(plain()).await;
    assert_eq!(send(&world, &ask, &world.vp_token(&ask)).await.0, 200);
    let session = world.verifier.session(&ask.session.id).await.unwrap();
    assert_eq!(session.credentials().unwrap()[0].status, CredentialStatus::Checked { status: Status::Revoked });
    assert!(!session.credentials().unwrap()[0].is_acceptable());

    let ask = world.link(OpenIdOptions::default()).await;
    assert_eq!(world.post(&ask, &[("error", "access_denied"), ("state", ask.claim("state"))]).await.0, 200);
    assert_eq!(world.state(&ask.session.id).await, SessionState::Declined { reason: "access_denied".into() });
}

#[tokio::test]
async fn what_we_would_not_ask() {
    let world = World::new().await;
    let holder = world.holder().await;
    let mdoc = json!({ "credentials": [{ "id": "mdl", "format": "mso_mdoc", "meta": { "doctype_value": "d" }, "claims": [{ "path": ["n", "e"] }] }] });
    let refused = world.verifier.request_by_didcomm(&holder.theirs, Question::Dcql(mdoc.clone()), None).await.unwrap_err();
    assert!(refused.to_string().contains("over DIDComm"), "{refused}");
    world.verifier.request_by_openid(mdoc, OpenIdOptions::default()).await.unwrap();
    assert!(world.verifier.request_by_openid(json!({ "credentials": [] }), OpenIdOptions::default()).await.is_err());

    let key = || SigningKey::from(P256KeyPair::generate());
    let ours = key();
    let kid = did_key_url(&ours.public());
    assert!(OpenIdConfig::with_did("http://verifier.example", &kid, ours.clone()).is_err(), "not https");
    assert!(OpenIdConfig::with_did("https://verifier.example", &kid, key()).is_err(), "another key");
    assert!(OpenIdConfig::with_did("https://verifier.example", &kid, ours).is_ok());
}
