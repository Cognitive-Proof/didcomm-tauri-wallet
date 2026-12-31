//! Issuing to our own wallet, and to wallets that do as the test says: right, and wrong in one thing at a time.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use owt_agent::protocols::*;
use owt_agent::storage::{Tags, Write};
use owt_agent::{Agent, AgentConfig, AgentError, Hosts, Inbound, Outcome, Protocol};
use owt_didcomm::did::key::{did_key, did_key_url};
use owt_didcomm::did::LocalResolver;
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::jws::sign_jwt_with;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{jwe, Attachment, Ed25519KeyPair, Message, P256KeyPair, SigningKey};
use owt_holder::oid4vci::LoopbackRedirect;
use owt_holder::oid4vp::TrustUse;
use owt_holder::{AgentEvent, AttestedBy, CredentialExchangeState, KeyChip, OpenIdOfferState, StandInChip, Unlock};
use owt_issuer::lists::SignedList;
use owt_issuer::{
    Attester, Client, CredentialKind, Disclosable, Format, Holder, Issuer, IssuerConfig, KeyManager, ListConfig, ListPublisher, LocalKeys, OpenIdConfig, OpenIdOffer,
    OpenIdOptions, Order, SessionState, Signer, State, StatusPolicy,
};
use owt_vc::sdjwt::SdJwt;
use owt_vc::status::{sd_jwt_status, verify_list_for, verify_mdoc_list, Status, StatusReference};
use owt_vc::status_list::MIN_LIST_SIZE;
use owt_vc::x509::Certificate;
use owt_vc::{w3c, PathElement};
use owt_verifier::{CredentialStatus, Question, TrustedIssuer, Verifier, VerifierConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc};

const VCT: &str = "https://example.org/identity";
const MDL: &str = "org.iso.18013.5.1.mDL";
const NS: &str = "org.iso.18013.5.1";
const TIMEOUT: Duration = Duration::from_secs(10);

fn file(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/x509/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// A key manager that can be out of order.
#[derive(Clone)]
struct Keys {
    keys: Arc<LocalKeys>,
    down: Arc<AtomicBool>,
}

#[async_trait]
impl KeyManager for Keys {
    async fn public(&self, key: &str) -> owt_agent::Result<owt_didcomm::PublicKey> {
        self.keys.public(key).await
    }
    async fn sign(&self, key: &str, message: &[u8]) -> owt_agent::Result<Vec<u8>> {
        if self.down.load(Ordering::SeqCst) {
            return Err(AgentError::Io(std::io::Error::other("secret details of the key manager")));
        }
        self.keys.sign(key, message).await
    }
}

struct World {
    agent: Agent,
    issuer: Issuer,
    /// The issuer's DID with an Ed25519 key, and that with a P-256 key.
    ed: String,
    p256: String,
    keys: Keys,
    url: String,
    hosts: Hosts,
    http: reqwest::Client,
    /// What is served as the document of [`SCHOOL`]: at first, one with the key "ed".
    school: Arc<Mutex<Option<Value>>>,
}

const SCHOOL: &str = "did:web:status.example:school";

fn school_document(key: &SigningKey) -> Value {
    let kid = format!("{SCHOOL}#key");
    let method = json!({ "id": kid, "type": "JsonWebKey2020", "controller": SCHOOL, "publicKeyJwk": key.public().to_jwk() });
    json!({ "@context": "https://www.w3.org/ns/did/v1", "id": SCHOOL, "verificationMethod": [method], "assertionMethod": [kid] })
}

fn vocabulary() -> Vec<Value> {
    vec![json!(w3c::CREDENTIALS_V2_CONTEXT), json!({ "@vocab": "https://example.org/vocab#" })]
}

impl World {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(change: impl FnOnce(&mut IssuerConfig)) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let hosts = Hosts::parse(&format!("status.example={url}")).unwrap();
        let agent = Agent::new(AgentConfig { hosts: hosts.clone(), ..Default::default() }).unwrap();
        agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();

        let (ed, p256) = (SigningKey::from(Ed25519KeyPair::generate()), SigningKey::from(P256KeyPair::generate()));
        let (ed_url, p256_url) = (did_key_url(&ed.public()), did_key_url(&p256.public()));
        let school = Arc::new(Mutex::new(Some(school_document(&ed))));
        let (ed_did, p256_did) = (did_key(&ed.public()), did_key(&p256.public()));
        let local = LocalKeys::new().with("ed", ed).with("p256", p256).with("certified", P256KeyPair::from_pem(&file("signer.key")).unwrap());
        let keys = Keys { keys: Arc::new(local), down: Default::default() };
        let chain = vec![Certificate::parse(&file("signer.pem")).unwrap()];
        let sd_jwt = |disclosable| Format::SdJwt { vct: VCT.into(), disclosable };
        let nested = Disclosable::Paths(vec![vec![PathElement::Key("given_name".into())], vec![PathElement::Key("address".into()), PathElement::Key("street".into())]]);
        let kinds = vec![
            CredentialKind::new("identity", sd_jwt(Disclosable::All), Signer::did(&p256_url, "p256")).named("Identity").status(StatusPolicy::Suspendable),
            CredentialKind::new("certified", sd_jwt(nested), Signer::certificate(chain.clone(), "certified").known_as("https://issuer.example")).status(StatusPolicy::Revocable),
            CredentialKind::new("mdl", Format::mdoc(MDL), Signer::certificate(chain, "certified")).status(StatusPolicy::Revocable),
            CredentialKind::new(
                "diploma",
                Format::JsonLd { contexts: vocabulary(), types: vec!["Diploma".into()], proof_type: "Ed25519Signature2020".into() },
                Signer::did(&ed_url, "ed"),
            )
            .status(StatusPolicy::Suspendable),
            CredentialKind::new("badge", Format::Jwt { contexts: vocabulary(), types: vec!["Badge".into()] }, Signer::did(&p256_url, "p256"))
                .status(StatusPolicy::Suspendable)
                .valid_for(Duration::from_secs(3600)),
        ];
        let mut openid = OpenIdConfig::new(&format!("{url}/issuer")).unwrap();
        openid.name = Some("Test issuer".into());
        openid.batch_size = 3;
        openid.login_url = Some(format!("{url}/login?theme=dark").parse().unwrap());
        openid.clients = vec![Client { id: "open-wallet".into(), redirect_uris: vec!["http://127.0.0.1/sign-in".into()] }];
        let mut config = IssuerConfig::new(keys.clone(), kinds);
        config.lists = Some(ListConfig::new("https://status.example/lists"));
        config.openid = Some(openid);
        change(&mut config);
        let issuer = Issuer::new(&agent, config).await.unwrap();
        let served = school.clone();
        let document = move || async move { served.lock().unwrap().clone().map(axum::Json).ok_or(axum::http::StatusCode::NOT_FOUND) };
        let app = axum::Router::new()
            .nest("/lists", issuer.lists_router())
            .merge(issuer.openid_router().unwrap())
            .route("/school/did.json", axum::routing::get(document));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        Self { agent, issuer, ed: ed_did, p256: p256_did, keys, url, hosts, http, school }
    }

    async fn state(&self, session: &str) -> SessionState {
        self.issuer.session(session).await.unwrap().state
    }

    async fn becomes(&self, session: &str, state: SessionState) {
        let reached = tokio::time::timeout(TIMEOUT, self.issuer.once(session, |s| s.state == state)).await;
        assert_eq!(reached.unwrap_or_else(|_| panic!("not {state:?}")).unwrap().state, state);
    }

    /// The status of an SD-JWT VC as a verifier reads it.
    async fn published(&self, credential: &Value) -> Status {
        let vc = SdJwt::parse(credential.as_str().unwrap()).unwrap().verify_with(&LocalResolver, &[ca()], now_seconds()).unwrap();
        let Some(StatusReference::Token { uri, index }) = sd_jwt_status(&vc.claims).unwrap() else { panic!("no status") };
        let body = self.agent.http().get(self.hosts.locate(&uri).unwrap()).send().await.unwrap().bytes().await.unwrap();
        verify_list_for(&body, &uri, &vc.iss, &[], &LocalResolver, &[ca()], now_seconds()).unwrap().status(index).unwrap()
    }
}

fn ca() -> Certificate {
    Certificate::parse(&file("ca.pem")).unwrap()
}

fn identity() -> Order {
    Order::new("identity", json!({ "given_name": "Ann", "age_over_18": true }))
}

fn mdl() -> Order {
    Order::new("mdl", json!({ (NS): { "given_name": "Ann", "birth_date": "1990-02-03", "portrait": "AQID" } }))
}

fn diploma(subject: Option<&str>) -> Order {
    let mut claims = json!({ "credentialSubject": { "degree": "MSc" } });
    if let Some(id) = subject {
        claims["credentialSubject"]["id"] = json!(id);
    }
    Order::new("diploma", claims)
}

// --- Our wallet ----------------------------------------------------------------------------------------------------

struct Wallet {
    agent: owt_holder::Agent,
    events: broadcast::Receiver<AgentEvent>,
}

impl Wallet {
    async fn new(world: &World) -> Self {
        Self::attested(world, AttestedBy::default()).await
    }

    async fn attested(world: &World, attester: AttestedBy) -> Self {
        Self::with(world, owt_holder::AgentConfig { attester, ..Default::default() }).await
    }

    /// With OWT_STAND_IN_CHIP set, all these wallets keep their credentials' keys in a chip.
    async fn with(world: &World, config: owt_holder::AgentConfig) -> Self {
        let chip = config.chip.clone().or_else(|| std::env::var_os("OWT_STAND_IN_CHIP").map(|_| Arc::new(StandInChip::new()) as Arc<dyn KeyChip>));
        let agent = owt_holder::Agent::open(owt_holder::AgentConfig { hosts: world.hosts.clone(), chip, ..config }).unwrap();
        agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        agent.trust_certificate_for(&file("ca.pem"), &[TrustUse::Issuers]).unwrap();
        let events = agent.subscribe();
        Self { agent, events }
    }

    async fn connect(&self, world: &World) -> (String, String) {
        let invitation = world.agent.create_invitation(None, None, false).await.unwrap();
        let ours = self.agent.accept_invitation(&invitation.url).await.unwrap().id;
        (ours, world.agent.connections().await.unwrap().remove(0).id)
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

    async fn offered(&mut self) -> String {
        self.next(|e| match e {
            AgentEvent::CredentialOffered { exchange } => Some(exchange.id.clone()),
            _ => None,
        })
        .await
    }

    async fn received(&mut self) -> String {
        self.next(|e| match e {
            AgentEvent::CredentialReceived { credential } => Some(credential.id.clone()),
            _ => None,
        })
        .await
    }

    async fn status(&self, id: &str) -> Status {
        self.agent.forget_status_lists();
        let checked = self.agent.check_credential_status(id).await.unwrap().expect("a credential with a status");
        assert_eq!(checked.error, None);
        checked.status.unwrap()
    }
}

/// The user's way through a sign-in, up to the service's login page. Returns the id of the sign-in.
async fn sign_in(world: &World, url: &str) -> String {
    let response = world.http.get(url).send().await.unwrap();
    let login = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let id = login.query_pairs().find(|(name, _)| name == "sign_in").unwrap().1.into_owned();
    id
}

/// Suspend, restore and revoke a credential, as the wallet that has it sees it.
async fn change_status(world: &World, wallet: &Wallet, credential: &str, issuance: &str, suspendable: bool) {
    assert_eq!(wallet.status(credential).await, Status::Valid);
    if suspendable {
        world.issuer.set_status(issuance, State::Suspended).await.unwrap();
        assert_eq!(wallet.status(credential).await, Status::Suspended);
        world.issuer.set_status(issuance, State::Valid).await.unwrap();
        assert_eq!(wallet.status(credential).await, Status::Valid);
    } else {
        assert!(world.issuer.set_status(issuance, State::Suspended).await.is_err());
    }
    world.issuer.set_status(issuance, State::Revoked).await.unwrap();
    assert_eq!(wallet.status(credential).await, Status::Revoked);
    for undo in [State::Valid, State::Suspended] {
        assert!(world.issuer.set_status(issuance, undo).await.is_err());
    }
    // Again is fine
    assert_eq!(world.issuer.set_status(issuance, State::Revoked).await.unwrap().state, Some(State::Revoked));
    assert_eq!(wallet.status(credential).await, Status::Revoked);
}

#[tokio::test]
async fn our_wallet_takes_credentials_over_didcomm() {
    let world = World::new().await;
    let mut wallet = Wallet::new(&world).await;
    let (to_issuer, connection) = wallet.connect(&world).await;
    let certified = Order::new("certified", json!({ "given_name": "Ann", "address": { "street": "Main", "country": "US" } }));
    for (order, suspendable) in [(identity(), true), (certified, false), (diploma(None), true)] {
        let kind = order.kind.clone();
        let session = world.issuer.offer_by_didcomm(&connection, order, Some("For you")).await.unwrap();
        let offer = wallet.offered().await;
        wallet.agent.accept_credential_offer(&offer).await.unwrap();
        let credential = wallet.received().await;
        world.becomes(&session.id, SessionState::Accepted).await;
        let issuances = world.issuer.session(&session.id).await.unwrap().issuances;
        assert_eq!(world.issuer.issuance(&issuances[0]).await.unwrap().kind, kind);
        change_status(&world, &wallet, &credential, &issuances[0], suspendable).await;
    }

    // Declined
    let session = world.issuer.offer_by_didcomm(&connection, identity(), None).await.unwrap();
    let offer = wallet.offered().await;
    wallet.agent.decline_credential_offer(&offer, Some("not me")).await.unwrap();
    world.becomes(&session.id, SessionState::Declined { reason: "not me".into() }).await;

    // About a DID of the wallet's: it has to propose that
    let mut sessions = world.issuer.subscribe();
    let proposal = json!({ "@context": vocabulary(), "type": ["VerifiableCredential", "Diploma"], "issuer": world.ed, "credentialSubject": { "degree": "PhD" } });
    wallet.agent.propose_ld_credential(&to_issuer, proposal, Some("Ed25519Signature2020"), None).await.unwrap();
    let proposed = tokio::time::timeout(TIMEOUT, sessions.recv()).await.unwrap().unwrap();
    let SessionState::Proposed { credential } = &proposed.state else { panic!("{proposed:?}") };
    let subject = credential["credentialSubject"]["id"].as_str().unwrap();
    assert!(world.issuer.offer_as_proposed(&proposed.id, diploma(Some(&world.p256)), None).await.is_err());
    // Not the degree it wished for
    world.issuer.offer_as_proposed(&proposed.id, diploma(Some(subject)), None).await.unwrap();
    let offer = wallet.offered().await;
    wallet.agent.accept_credential_offer(&offer).await.unwrap();
    let credential = wallet.received().await;
    let document = wallet.agent.credential_document(&credential).unwrap();
    assert_eq!(document["credentialSubject"], json!({ "id": subject, "degree": "MSc" }));
    world.becomes(&proposed.id, SessionState::Accepted).await;

    // Withdrawn
    let session = world.issuer.offer_by_didcomm(&connection, identity(), None).await.unwrap();
    let offer = wallet.offered().await;
    world.issuer.withdraw(&session.id, "a mistake").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(wallet.agent.accept_credential_offer(&offer).await.is_err());
    assert!(world.issuer.withdraw(&session.id, "again").await.is_err());
}

/// A JSON-LD credential by a did:web: the wallet fetches the issuer's document, for the credential and for its status list.
#[tokio::test]
async fn our_wallet_takes_a_json_ld_credential_by_a_did_web() {
    let world = World::with(|config| {
        let format = Format::JsonLd { contexts: vec![json!(w3c::CREDENTIALS_V1_CONTEXT), vocabulary().remove(1)], types: vec!["Card".into()], proof_type: "Ed25519Signature2018".into() };
        config.kinds.push(CredentialKind::new("card", format, Signer::did(format!("{SCHOOL}#key"), "ed")).status(StatusPolicy::Suspendable));
    })
    .await;
    let mut wallet = Wallet::new(&world).await;
    let (_, connection) = wallet.connect(&world).await;
    let card = || Order::new("card", json!({ "credentialSubject": { "name": "Ann" } }));

    let session = world.issuer.offer_by_didcomm(&connection, card(), None).await.unwrap();
    let offer = wallet.offered().await;
    wallet.agent.accept_credential_offer(&offer).await.unwrap();
    let credential = wallet.received().await;
    assert_eq!(wallet.agent.credential_document(&credential).unwrap()["issuer"], SCHOOL);
    world.becomes(&session.id, SessionState::Accepted).await;
    let issuances = world.issuer.session(&session.id).await.unwrap().issuances;
    change_status(&world, &wallet, &credential, &issuances[0], true).await;

    // The issuer has just looked at its own document, and signs on: with a key that isn't there any more, and without a document
    let other = school_document(&Ed25519KeyPair::generate().into());
    for (document, why) in [(Some(other), "signature"), (None, "could not be fetched")] {
        *world.school.lock().unwrap() = document;
        world.issuer.offer_by_didcomm(&connection, card(), None).await.unwrap();
        let offer = wallet.offered().await;
        wallet.agent.accept_credential_offer(&offer).await.unwrap();
        let refused = async {
            loop {
                match wallet.events.recv().await.unwrap() {
                    AgentEvent::Error { error } => return error,
                    AgentEvent::CredentialReceived { .. } => panic!("taken, though: {why}"),
                    _ => {}
                }
            }
        };
        let error = tokio::time::timeout(TIMEOUT, refused).await.expect("neither taken nor refused");
        assert!(error.contains(why), "{error}");
        let exchange = wallet.agent.credential_exchanges().into_iter().find(|e| e.id == offer).unwrap();
        assert_eq!(exchange.state, CredentialExchangeState::Abandoned);
        assert!(exchange.error.unwrap().contains(why));
        assert_eq!(wallet.agent.credentials().len(), 1);
    }
}

#[tokio::test]
async fn our_wallet_takes_credentials_over_openid4vci() {
    let world = World::with(|config| config.openid.as_mut().unwrap().batch_size = 1).await;
    let wallet = Wallet::new(&world).await;
    let offered = world.issuer.offer_by_openid(vec![identity(), mdl()], OpenIdOptions { tx_code: true }).await.unwrap();
    let offer = wallet.agent.receive_openid_offer(&offered.link).await.unwrap();
    let right = offered.tx_code.unwrap();
    assert!(right.len() == 6 && right.bytes().all(|b| b.is_ascii_digit()));
    let wrong = if right == "000000" { "000001" } else { "000000" };
    let _ = wallet.agent.accept_openid_offer(&offer.id, Some(wrong)).await;
    assert_eq!(world.state(&offered.session.id).await, SessionState::Offered);
    let done = wallet.agent.accept_openid_offer(&offer.id, Some(&right)).await.unwrap();
    assert_eq!(done.state, OpenIdOfferState::Done, "{:?}", done.error);
    world.becomes(&offered.session.id, SessionState::Accepted).await;

    let session = world.issuer.session(&offered.session.id).await.unwrap();
    assert_eq!((session.kinds.len(), session.issuances.len()), (2, 2));
    let credentials = wallet.agent.credentials();
    for (credential, issuance) in credentials.iter().zip(&session.issuances) {
        let suspendable = credential.credential_type == VCT;
        change_status(&world, &wallet, &credential.id, issuance, suspendable).await;
    }
    assert_eq!(credentials[1].claims[NS], json!({ "given_name": "Ann", "birth_date": "1990-02-03", "portrait": "AQID" }));
}

/// Which holder key an SD-JWT VC the wallet is to present next is bound to.
fn next_key(wallet: &Wallet, credential: &str) -> String {
    let document = wallet.agent.credential_document(credential).unwrap();
    let vc = SdJwt::parse(document.as_str().unwrap()).unwrap().verify_with(&LocalResolver, &[ca()], now_seconds()).unwrap();
    // The key itself, as HAIP wants it, though the issuer takes a did:key too
    assert!(vc.claims["cnf"]["jwk"].is_object(), "{}", vc.claims["cnf"]);
    vc.claims["cnf"]["jwk"].to_string()
}

#[tokio::test]
async fn our_wallet_shows_each_verifier_another_copy() {
    let world = World::new().await;
    let mut wallet = Wallet::new(&world).await;
    let offered = world.issuer.offer_by_openid(vec![identity(), mdl()], OpenIdOptions::default()).await.unwrap();
    let offer = wallet.agent.receive_openid_offer(&offered.link).await.unwrap();
    assert_eq!(wallet.agent.accept_openid_offer(&offer.id, None).await.unwrap().state, OpenIdOfferState::Done);
    let credentials = wallet.agent.credentials();
    assert_eq!(credentials.iter().map(|c| (c.copies, c.unused_copies)).collect::<Vec<_>>(), [(3, 3), (3, 3)]);
    let issuances = world.issuer.session(&offered.session.id).await.unwrap().issuances;
    assert_eq!(issuances.len(), 6);

    let agent = Agent::new(AgentConfig { hosts: world.hosts.clone(), ..Default::default() }).unwrap();
    agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let verifier = Verifier::new(&agent, VerifierConfig { trusted_issuers: vec![TrustedIssuer::did(&world.p256)], ..Default::default() }).unwrap();
    let invitation = agent.create_invitation(None, None, false).await.unwrap();
    wallet.agent.accept_invitation(&invitation.url).await.unwrap();
    let connection = agent.connections().await.unwrap().remove(0).id;
    let id = credentials[0].id.clone();
    let mut keys = vec![];
    for unused in [2, 1, 0, 0] {
        keys.push(next_key(&wallet, &id));
        let dcql = json!({ "credentials": [{ "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] }, "claims": [{ "path": ["age_over_18"] }] }] });
        let asked = verifier.request_by_didcomm(&connection, Question::Dcql(dcql), None).await.unwrap();
        let request = wallet.next(|e| match e {
            AgentEvent::ProofRequested { exchange, .. } => Some(exchange.id.clone()),
            _ => None,
        });
        let request = request.await;
        wallet.agent.accept_proof_request(&request, &Default::default()).await.unwrap();
        let answered = tokio::time::timeout(TIMEOUT, verifier.finished(&asked.id)).await.unwrap().unwrap();
        assert!(answered.credentials().unwrap()[0].is_acceptable());
        assert_eq!(wallet.agent.credentials()[0].unused_copies, unused);
    }
    assert_eq!(keys[..3].iter().collect::<HashSet<_>>().len(), 3);
    assert!(keys[..3].contains(&keys[3]));

    // Copies are revoked apart: the credential is good while one is
    for (revoked, status) in [(0, Status::Valid), (1, Status::Valid), (2, Status::Revoked)] {
        world.issuer.set_status(&issuances[revoked], State::Revoked).await.unwrap();
        assert_eq!(wallet.status(&id).await, status, "{revoked}");
        let shown = wallet.agent.credential_document(&id).unwrap();
        assert_eq!(world.published(&shown).await, status);
    }
    for credential in credentials {
        wallet.agent.delete_credential(&credential.id).unwrap();
    }
    assert!(wallet.agent.credentials().is_empty());
}

#[tokio::test]
async fn our_wallet_waits_for_deferred_credentials() {
    // The wallet refreshes tokens with 5 seconds left: these, each time it asks again, though they outlast a slow machine
    let world = World::with(|config| {
        config.lifetime = Duration::from_secs(5);
        let openid = config.openid.as_mut().unwrap();
        (openid.poll_every, openid.require_encryption) = (Duration::from_secs(1), true);
    })
    .await;
    let wallet = Wallet::new(&world).await;
    let offered = world.issuer.offer_by_openid(vec![Order::later("identity"), mdl(), Order::later("certified")], OpenIdOptions::default()).await.unwrap();
    let id = offered.session.id.as_str();
    let offer = wallet.agent.receive_openid_offer(&offered.link).await.unwrap();
    let waiting = wallet.agent.accept_openid_offer(&offer.id, None).await.unwrap();
    assert_eq!((waiting.state, waiting.credential_ids.len(), waiting.error), (OpenIdOfferState::Waiting, 1, None));
    assert_eq!(world.state(id).await, SessionState::Deferred);

    let pause = || tokio::time::sleep(Duration::from_millis(1100));
    pause().await;
    assert_eq!(wallet.agent.collect_openid_offers().await, 0);
    let still = wallet.agent.openid_offer(&offer.id).unwrap();
    assert_eq!((still.state, still.error), (OpenIdOfferState::Waiting, None));
    world.issuer.provide(id, "identity", json!({ "given_name": "Ann" })).await.unwrap();
    pause().await;
    assert_eq!(wallet.agent.collect_openid_offers().await, 1);
    let credential = wallet.agent.credentials().remove(1);
    assert_eq!((credential.claims["given_name"].as_str(), credential.copies), (Some("Ann"), 3));
    assert_eq!(wallet.status(&credential.id).await, Status::Valid);

    // The last one won't come
    world.issuer.withdraw(id, "not a member").await.unwrap();
    pause().await;
    assert_eq!(wallet.agent.collect_openid_offers().await, 0);
    let done = wallet.agent.openid_offer(&offer.id).unwrap();
    assert_eq!((done.state, done.credential_ids.len(), done.check_at), (OpenIdOfferState::Done, 2, None));
    assert!(done.error.is_some());
    assert_eq!(wallet.agent.credentials().len(), 2);
}

#[tokio::test]
async fn our_wallet_signs_in_for_credentials() {
    let world = World::new().await;
    let wallet = Wallet::new(&world).await;
    let link = world.issuer.openid_invitation(&["identity", "mdl"]).unwrap();
    let browse = |url: String| {
        let http = world.http.clone();
        async move { http.get(url).send().await.unwrap().headers()["location"].to_str().unwrap().to_string() }
    };
    for approve in [true, false] {
        let offer = wallet.agent.receive_openid_offer(&link).await.unwrap();
        let redirect = LoopbackRedirect::bind().await.unwrap();
        let url = wallet.agent.begin_openid_sign_in(&offer.id, &redirect.redirect_uri()).await.unwrap();
        let login = url::Url::parse(&browse(url.clone()).await).unwrap();
        let query: HashMap<String, String> = login.query_pairs().into_owned().collect();
        assert_eq!((login.path(), query["theme"].as_str()), ("/login", "dark"));
        // The link to sign in is good once
        assert!(world.http.get(&url).send().await.unwrap().headers().get("location").is_none());
        let asked = world.issuer.sign_in(&query["sign_in"]).await.unwrap();
        assert_eq!((asked.client_id.as_str(), asked.kinds.clone()), ("open-wallet", vec!["identity".to_string(), "mdl".into()]));
        if approve {
            assert!(world.issuer.approve_sign_in(&asked.id, vec![diploma(None)]).await.is_err());
            let (session, back) = world.issuer.approve_sign_in(&asked.id, vec![identity(), mdl()]).await.unwrap();
            assert!(world.issuer.approve_sign_in(&asked.id, vec![identity()]).await.is_err());
            let done = wallet.agent.complete_openid_sign_in(&back).await.unwrap();
            assert_eq!(done.state, OpenIdOfferState::Done, "{:?}", done.error);
            world.becomes(&session.id, SessionState::Accepted).await;
            assert_eq!(wallet.agent.credentials().len(), 2);
        } else {
            let back = world.issuer.refuse_sign_in(&asked.id).await.unwrap();
            assert!(back.contains("error=access_denied"));
            let _ = wallet.agent.complete_openid_sign_in(&back).await;
            assert_eq!(wallet.agent.credentials().len(), 2);
        }
    }
}

/// A wallet provider.
struct Provider {
    key: SigningKey,
    /// How long its attestations are good for, in seconds.
    lifetime: u64,
    attested: Arc<Mutex<Vec<Value>>>,
}

const PROVIDER: &str = "https://provider.example";

impl Provider {
    /// It, and the keys that it will have attested.
    fn attester(key: &SigningKey, lifetime: u64) -> (AttestedBy, Arc<Mutex<Vec<Value>>>) {
        let attested = Arc::<Mutex<Vec<Value>>>::default();
        (AttestedBy::new(Self { key: key.clone(), lifetime, attested: attested.clone() }), attested)
    }
}

fn attestation(provider: &SigningKey, header: Value, key: &owt_didcomm::PublicKey, lifetime: u64, edit: Edit) -> String {
    let claims = json!({ "iss": PROVIDER, "sub": "attested-wallet", "exp": now_seconds() + lifetime, "cnf": { "jwk": key.to_jwk() } });
    signed("oauth-client-attestation+jwt", header, claims, provider, edit)
}

#[async_trait]
impl owt_holder::Attester for Provider {
    async fn attest(&self, key: &owt_didcomm::PublicKey) -> owt_holder::Result<String> {
        self.attested.lock().unwrap().push(key.to_jwk());
        Ok(attestation(&self.key, json!({}), key, self.lifetime, AS_IS))
    }
}

fn attesting(provider: &SigningKey) -> impl FnOnce(&mut IssuerConfig) {
    let attester = Attester::key(PROVIDER, provider.public());
    move |config| {
        let openid = config.openid.as_mut().unwrap();
        openid.attesters = vec![attester];
        openid.clients = vec![Client { id: "attested-wallet".into(), redirect_uris: vec!["http://127.0.0.1/sign-in".into()] }];
    }
}

#[tokio::test]
async fn our_wallet_shows_that_it_is_genuine() {
    let provider = SigningKey::from(P256KeyPair::generate());
    let world = World::with(|config| {
        attesting(&provider)(config);
        config.lifetime = Duration::from_secs(5);
        config.openid.as_mut().unwrap().poll_every = Duration::from_secs(1);
    })
    .await;
    // Attestations that are over when the wallet comes back for a deferred credential: it needs another for the same key
    let (attester, attested) = Provider::attester(&provider, 31);
    let wallet = Wallet::attested(&world, attester).await;

    let link = world.issuer.openid_invitation(&["identity"]).unwrap();
    let offer = wallet.agent.receive_openid_offer(&link).await.unwrap();
    let url = wallet.agent.begin_openid_sign_in(&offer.id, "http://127.0.0.1:4000/sign-in").await.unwrap();
    let id = sign_in(&world, &url).await;
    assert_eq!(world.issuer.sign_in(&id).await.unwrap().client_id, "attested-wallet");
    let (deferred, back) = world.issuer.approve_sign_in(&id, vec![Order::later("identity")]).await.unwrap();
    let waiting = wallet.agent.complete_openid_sign_in(&back).await.unwrap();
    assert_eq!((waiting.state, waiting.error.clone()), (OpenIdOfferState::Waiting, None));
    assert!(!waiting.public().to_string().contains("attest"), "{}", waiting.public());

    let offered = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions { tx_code: true }).await.unwrap();
    let offer = wallet.agent.receive_openid_offer(&offered.link).await.unwrap();
    let done = wallet.agent.accept_openid_offer(&offer.id, offered.tx_code.as_deref()).await.unwrap();
    assert_eq!(done.state, OpenIdOfferState::Done, "{:?}", done.error);

    world.becomes(&deferred.id, SessionState::Deferred).await;
    world.issuer.provide(&deferred.id, "identity", json!({ "given_name": "Ann" })).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(wallet.agent.collect_openid_offers().await, 1, "{:?}", wallet.agent.openid_offer(&waiting.id).unwrap().error);
    // A key for each offer
    let keys: HashSet<String> = attested.lock().unwrap().iter().map(Value::to_string).collect();
    assert_eq!(keys.len(), 2);
    assert!(attested.lock().unwrap().len() > 2);

    // A wallet that nobody vouches for learns so before anything is used up, and one that a stranger does gets nothing
    let offered = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let refused = Wallet::new(&world).await.agent.receive_openid_offer(&offered.link).await.unwrap_err().to_string();
    assert!(refused.contains("vouch"), "{refused}");
    let stranger = Wallet::attested(&world, Provider::attester(&P256KeyPair::generate().into(), 300).0).await;
    let offer = stranger.agent.receive_openid_offer(&offered.link).await.unwrap();
    let refused = stranger.agent.accept_openid_offer(&offer.id, None).await.unwrap_err().to_string();
    assert!(refused.contains("invalid_client_attestation"), "{refused}");
    assert_eq!(world.state(&offered.session.id).await, SessionState::Offered);

    // An issuer that doesn't care isn't told
    let world = World::new().await;
    let (attester, attested) = Provider::attester(&provider, 300);
    let wallet = Wallet::attested(&world, attester).await;
    let offered = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let offer = wallet.agent.receive_openid_offer(&offered.link).await.unwrap();
    assert_eq!(wallet.agent.accept_openid_offer(&offer.id, None).await.unwrap().state, OpenIdOfferState::Done);
    assert!(attested.lock().unwrap().is_empty());
}

/// A request that takes one of two answers: when the one that was previewed can't be given any more, the other isn't given
/// in its place.
#[tokio::test]
async fn our_wallet_shares_what_was_previewed_or_nothing() {
    let world = World::new().await;
    let mut wallet = Wallet::new(&world).await;
    let (_, connection) = wallet.connect(&world).await;
    let agent = Agent::new(AgentConfig { hosts: world.hosts.clone(), ..Default::default() }).unwrap();
    agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let trusted_issuers = vec![TrustedIssuer::did(&world.p256), TrustedIssuer::did(&world.ed)];
    let verifier = Verifier::new(&agent, VerifierConfig { trusted_issuers, ..Default::default() }).unwrap();
    let invitation = agent.create_invitation(None, None, false).await.unwrap();
    wallet.agent.accept_invitation(&invitation.url).await.unwrap();
    let to_verifier = agent.connections().await.unwrap().remove(0).id;

    let query = |id: &str| json!({ "id": id, "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] }, "claims": [{ "path": ["age_over_18"] }] });
    let dcql = json!({ "credentials": [query("a"), query("b")], "credential_sets": [{ "options": [["a"], ["b"]] }] });
    // Not in the order of their ids
    let descriptor = |id: &str| json!({ "id": id, "group": ["any"], "constraints": { "fields": [
        { "path": ["$.type"], "filter": { "type": "array", "contains": { "const": "Diploma" } } }
    ] } });
    let pex = json!({ "id": "d", "input_descriptors": [descriptor("b"), descriptor("a")], "submission_requirements": [{ "rule": "pick", "count": 1, "from": "any" }] });
    for (order, question) in [(identity(), Question::Dcql(dcql)), (diploma(None), Question::PresentationExchange(pex))] {
        for _ in 0..2 {
            let session = world.issuer.offer_by_didcomm(&connection, order.clone(), None).await.unwrap();
            let offer = wallet.offered().await;
            wallet.agent.accept_credential_offer(&offer).await.unwrap();
            world.becomes(&session.id, SessionState::Accepted).await;
        }
        let asked = verifier.request_by_didcomm(&to_verifier, question, None).await.unwrap();
        let request = wallet.next(|e| match e {
            AgentEvent::ProofRequested { exchange, .. } => Some(exchange.id.clone()),
            _ => None,
        });
        let request = request.await;
        let preview = || -> BTreeMap<String, String> {
            let preview = wallet.agent.proof_request_preview(&request, &Default::default()).unwrap();
            preview.into_iter().map(|(query, shared)| (query, shared.credential_id)).collect()
        };
        let first = preview();
        assert_eq!(first.len(), 1);
        wallet.agent.delete_credential(first.values().next().unwrap()).unwrap();
        let error = wallet.agent.accept_proof_request(&request, &first).await.unwrap_err().to_string();
        assert_eq!(verifier.session(&asked.id).await.unwrap().state, owt_verifier::SessionState::Requested, "{error}");
        // What is there now is another credential, to be looked at anew
        let second = preview();
        assert_ne!(first, second);
        wallet.agent.accept_proof_request(&request, &second).await.unwrap();
        let answered = tokio::time::timeout(TIMEOUT, verifier.finished(&asked.id)).await.unwrap().unwrap();
        assert!(answered.credentials().is_some(), "{answered:?}");
    }
}

/// A payment, from the verifier that asks for it to the wallet that agrees to it with a credential, and back.
#[tokio::test]
async fn our_wallet_agrees_to_a_payment() {
    use owt_holder::TransactionType;
    use owt_verifier::{OpenIdConfig, OpenIdOptions};
    let world = World::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let key = P256KeyPair::generate();
    let openid = OpenIdConfig::with_did(&url, &did_key_url(&key.public()), key.into()).unwrap();
    let verifier = Verifier::new(&world.agent, VerifierConfig { openid: Some(openid), ..Default::default() }).unwrap();
    let app = verifier.openid_router();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut wallet = Wallet::with(&world, owt_holder::AgentConfig { transaction_types: TransactionType::known(), ..Default::default() }).await;
    let (_, connection) = wallet.connect(&world).await;
    world.issuer.offer_by_didcomm(&connection, identity(), None).await.unwrap();
    let offer = wallet.offered().await;
    wallet.agent.accept_credential_offer(&offer).await.unwrap();
    wallet.received().await;

    // Either could be agreed with, but only the second is asked for in an answer
    let query = |id: &str, vct: &str| json!({ "id": id, "format": "dc+sd-jwt", "meta": { "vct_values": [vct] } });
    let dcql = json!({ "credentials": [query("card", "https://bank.example/card"), query("identity", VCT)], "credential_sets": [{ "options": [["card"], ["identity"]] }] });
    let payment = json!({
        "type": "org.waltid.transaction-data.payment-authorization", "credential_ids": ["card", "identity"], "transaction_data_hashes_alg": ["sha-256"],
        "merchant_name": "Shop", "amount": "42.00", "currency": "EUR",
    });
    let ask = |data: &Value| verifier.request_by_openid(dcql.clone(), OpenIdOptions { transaction_data: vec![data.clone()], ..Default::default() });
    let asked = ask(&payment).await.unwrap();
    let request = wallet.agent.receive_openid_request(&asked.link).await.unwrap();
    let details: Vec<_> = request.transactions[0].details.iter().map(|(label, value)| format!("{label}: {value}")).collect();
    assert_eq!((request.transactions[0].title.as_str(), details.join(", ").as_str()), ("Payment", "Pay to: Shop, Amount: 42.00, Currency: EUR"));
    let preview = wallet.agent.openid_request_preview(&request.id, &Default::default()).unwrap();
    assert_eq!(preview["identity"].agrees_to, [0]);
    let shown = preview.into_iter().map(|(query, shared)| (query, shared.credential_id)).collect();
    wallet.agent.accept_openid_request(&request.id, &shown).await.unwrap();
    let answered = verifier.session(&asked.session.id).await.unwrap();
    assert_eq!(answered.credentials().unwrap_or_else(|| panic!("{answered:?}"))[0].agreed_to, std::slice::from_ref(&payment));

    // What a wallet can't show, it refuses, and says so: a type it doesn't know, or any if its app has none
    let mut unknown = payment.clone();
    unknown["type"] = json!("urn:example:payment");
    let plain = Wallet::new(&world).await;
    for (wallet, data) in [(&wallet, &unknown), (&plain, &payment)] {
        let asked = ask(data).await.unwrap();
        let before = wallet.agent.openid_requests().len();
        assert!(wallet.agent.receive_openid_request(&asked.link).await.unwrap_err().to_string().contains("can't show"));
        assert_eq!(wallet.agent.openid_requests().len(), before);
        let declined = verifier.session(&asked.session.id).await.unwrap();
        assert_eq!(declined.state, owt_verifier::SessionState::Declined { reason: "invalid_transaction_data".into() });
    }
}

/// The same with an mdoc: one whose issuer lets it, whichever the wallet got first.
#[tokio::test]
async fn our_wallet_agrees_to_a_payment_with_an_mdoc() {
    use owt_holder::TransactionType;
    use owt_verifier::{OpenIdConfig, OpenIdOptions, TrustedIssuer};
    const PAYMENT: &str = "org.waltid.transaction-data.payment-authorization";
    const ACCESS: &str = "org.waltid.transaction-data.account-access";
    let world = World::with(|config| {
        let mut card = config.kinds.iter().find(|kind| kind.id == "mdl").unwrap().clone();
        card.id = "card".into();
        card.format = Format::Mdoc { doc_type: MDL.into(), types: Default::default(), transaction_types: vec![PAYMENT.into(), ACCESS.into()] };
        config.kinds.push(card);
    })
    .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let key = P256KeyPair::generate();
    let openid = OpenIdConfig::with_did(&url, &did_key_url(&key.public()), key.into()).unwrap();
    let trusted_issuers = vec![TrustedIssuer::certificate(ca())];
    let verifier = Verifier::new(&world.agent, VerifierConfig { openid: Some(openid), trusted_issuers, ..Default::default() }).unwrap();
    let app = verifier.openid_router();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let config = owt_holder::AgentConfig { transaction_types: TransactionType::known(), hosts: world.hosts.clone(), ..Default::default() };
    let wallet = Wallet::with(&world, config).await;
    let take = |kind: &'static str| {
        let (world, agent) = (&world, &wallet.agent);
        async move {
            let offer = world.issuer.offer_by_openid(vec![Order::new(kind, mdl().claims.unwrap())], Default::default()).await.unwrap();
            let offer = agent.receive_openid_offer(&offer.link).await.unwrap();
            agent.accept_openid_offer(&offer.id, None).await.unwrap();
        }
    };
    let dcql = json!({ "credentials": [{ "id": "mdl", "format": "mso_mdoc", "meta": { "doctype_value": MDL }, "claims": [{ "path": [NS, "given_name"] }] }] });
    let payment = |amount: &str| json!({ "type": PAYMENT, "credential_ids": ["mdl"], "transaction_data_hashes_alg": ["sha-256"], "merchant_name": "Shop", "amount": amount, "currency": "EUR" });
    let access = json!({ "type": ACCESS, "credential_ids": ["mdl"], "account_identifier": "1234", "access_scope": "balance" });
    let ask = |transaction_data: Vec<Value>| {
        let asked = verifier.request_by_openid(dcql.clone(), OpenIdOptions { transaction_data, ..Default::default() });
        async {
            let asked = asked.await.unwrap();
            (asked.session.id, wallet.agent.receive_openid_request(&asked.link).await.unwrap().id)
        }
    };

    // Its issuer doesn't let this one agree to anything
    take("mdl").await;
    let (_, request) = ask(vec![payment("42.00")]).await;
    let error = wallet.agent.openid_request_preview(&request, &Default::default()).unwrap_err().to_string();
    assert!(error.contains("agree to the payment"), "{error}");
    let plain = wallet.agent.credentials()[0].id.clone();

    take("card").await;
    let all = vec![payment("42.00"), access];
    let (session, request) = ask(all.clone()).await;
    let preview = wallet.agent.openid_request_preview(&request, &Default::default()).unwrap();
    assert_eq!(preview["mdl"].agrees_to, [0, 1]);
    assert_ne!(preview["mdl"].credential_id, plain);
    // Not the other in place of the one that was chosen
    let chosen = BTreeMap::from([("mdl".to_string(), plain)]);
    assert!(wallet.agent.openid_request_preview(&request, &chosen).is_err());
    assert!(wallet.agent.accept_openid_request(&request, &chosen).await.is_err());
    let shown = preview.into_iter().map(|(query, shared)| (query, shared.credential_id)).collect();
    wallet.agent.accept_openid_request(&request, &shown).await.unwrap();
    let answered = verifier.session(&session).await.unwrap();
    let credentials = answered.credentials().unwrap_or_else(|| panic!("{answered:?}"));
    assert_eq!(credentials[0].agreed_to.len(), 2);
    assert!(all.iter().all(|asked| credentials[0].agreed_to.contains(asked)));

    // It has one place for a payment
    let (_, request) = ask(vec![payment("1.00"), payment("2.00")]).await;
    assert!(wallet.agent.openid_request_preview(&request, &Default::default()).is_err());
}

/// Credentials bound to keys that the wallet never has: from the issuer, to a verifier, and out of the wallet.
#[tokio::test]
async fn our_wallet_keeps_keys_in_a_chip() {
    use owt_verifier::{OpenIdConfig, OpenIdOptions as Asking};
    // The later credential is asked for again after a second
    let world = World::with(|config| config.openid.as_mut().unwrap().poll_every = Duration::from_secs(1)).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let key = P256KeyPair::generate();
    let openid = OpenIdConfig::with_did(&url, &did_key_url(&key.public()), key.into()).unwrap();
    let trusted_issuers = vec![TrustedIssuer::certificate(ca()), TrustedIssuer::did(&world.p256)];
    let verifier = Verifier::new(&world.agent, VerifierConfig { openid: Some(openid), trusted_issuers, ..Default::default() }).unwrap();
    let app = verifier.openid_router();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let folder = std::env::temp_dir().join(format!("owt-chip-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&folder).unwrap();
    let (path, unlock, chip) = (folder.join("wallet.owt.json"), Unlock::passphrase("correct horse battery"), StandInChip::new());
    let config = |chip: Option<StandInChip>| owt_holder::AgentConfig {
        data_file: Some(path.clone()),
        unlock: Some(unlock.clone()),
        hosts: world.hosts.clone(),
        chip: chip.map(|chip| Arc::new(chip) as Arc<dyn KeyChip>),
        ..Default::default()
    };
    let wallet = Wallet::with(&world, config(Some(chip.clone()))).await;
    let agent = &wallet.agent;

    // Not approved: no credential, and no keys left behind
    let offered = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let offer = agent.receive_openid_offer(&offered.link).await.unwrap();
    chip.refuse(true);
    let error = agent.accept_openid_offer(&offer.id, None).await.unwrap_err().to_string();
    assert!(error.contains("not approved"), "{error}");
    assert_eq!((chip.keys(), agent.credentials().len()), (0, 0));
    chip.refuse(false);

    // Three copies of each, and three keys for the one that waits, until it doesn't
    let offered = world.issuer.offer_by_openid(vec![identity(), mdl(), Order::later("certified")], OpenIdOptions::default()).await.unwrap();
    let offer = agent.receive_openid_offer(&offered.link).await.unwrap();
    let waiting = agent.accept_openid_offer(&offer.id, None).await.unwrap();
    assert_eq!((waiting.state, agent.credentials().len(), chip.keys()), (OpenIdOfferState::Waiting, 2, 9), "{:?}", waiting.error);
    agent.decline_openid_offer(&offer.id).unwrap();
    assert_eq!((chip.keys(), chip.signatures()), (6, 9));

    // The wallet has no private key of theirs, and says which key it is
    let saved = owt_holder::vault::Vault::open(&std::fs::read(&path).unwrap(), &unlock).unwrap().1;
    let saved: Value = serde_json::from_slice(&saved).unwrap();
    let keys = saved["holder_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 6);
    for key in keys {
        assert_eq!(key["key"].as_object().unwrap().keys().collect::<Vec<_>>(), ["chip_key", "public"]);
        assert!(key["key"]["public"].get("d").is_none());
    }
    drop(wallet);

    // Opened again, it shows both: with one signature each
    let wallet = Wallet::with(&world, config(Some(chip.clone()))).await;
    let agent = &wallet.agent;
    let dcql = json!({ "credentials": [
        { "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] }, "claims": [{ "path": ["age_over_18"] }] },
        { "id": "mdl", "format": "mso_mdoc", "meta": { "doctype_value": MDL }, "claims": [{ "path": [NS, "given_name"] }] },
    ] });
    let ask = || async {
        let asked = verifier.request_by_openid(dcql.clone(), Asking::default()).await.unwrap();
        (asked.session.id, agent.receive_openid_request(&asked.link).await.unwrap().id)
    };
    let (session, request) = ask().await;
    chip.refuse(true);
    assert!(agent.accept_openid_request(&request, &Default::default()).await.unwrap_err().to_string().contains("not approved"));
    // Nothing was sent, and the person can still change their mind
    chip.refuse(false);
    agent.accept_openid_request(&request, &Default::default()).await.unwrap();
    let answered = verifier.session(&session).await.unwrap();
    let credentials = answered.credentials().unwrap_or_else(|| panic!("{answered:?}"));
    assert!(credentials.len() == 2 && credentials.iter().all(|c| c.is_acceptable()), "{credentials:?}");
    assert_eq!(chip.signatures(), 11);

    // Declined while the chip asks: nothing is sent
    let (session, request) = ask().await;
    let chosen = Default::default();
    let (accepted, declined) = tokio::join!(agent.accept_openid_request(&request, &chosen), agent.decline_openid_request(&request));
    assert!(accepted.unwrap_err().to_string().contains("answered meanwhile"));
    declined.unwrap();
    assert!(verifier.session(&session).await.unwrap().credentials().is_none());

    // The keys go with the credential
    let ids: Vec<String> = agent.credentials().into_iter().map(|c| c.id).collect();
    agent.delete_credential(&ids[1]).unwrap();
    assert_eq!(chip.keys(), 3);

    // The device lost the keys: it is found out when they are needed, and the credential isn't offered again
    let single = json!({ "credentials": [dcql["credentials"][0]] });
    let asked = verifier.request_by_openid(single.clone(), Asking::default()).await.unwrap();
    let request = agent.receive_openid_request(&asked.link).await.unwrap().id;
    chip.lose_keys();
    assert!(!agent.credentials()[0].key_lost);
    let error = agent.accept_openid_request(&request, &Default::default()).await.unwrap_err().to_string();
    assert!(error.contains("not on this device any more"), "{error}");
    assert!(agent.credentials()[0].key_lost);
    assert!(agent.openid_request_preview(&request, &Default::default()).is_err());
    drop(wallet);

    // Likewise on a device without a chip, or with another: a restored backup
    for chip in [None, Some(StandInChip::new())] {
        let agent = owt_holder::Agent::open(config(chip)).unwrap();
        assert!(agent.credentials()[0].key_lost);
    }
    std::fs::remove_dir_all(folder).unwrap();
}

/// From the issuer to the wallet to a verifier, which has it from the lists alone when a credential is revoked.
#[tokio::test]
async fn our_verifier_refuses_what_was_revoked() {
    let world = World::new().await;
    let mut wallet = Wallet::new(&world).await;
    let (to_issuer, connection) = wallet.connect(&world).await;
    let mut issuances = vec![];
    let session = world.issuer.offer_by_didcomm(&connection, identity(), None).await.unwrap();
    let offer = wallet.offered().await;
    wallet.agent.accept_credential_offer(&offer).await.unwrap();
    world.becomes(&session.id, SessionState::Accepted).await;
    issuances.extend(world.issuer.session(&session.id).await.unwrap().issuances);
    let mut sessions = world.issuer.subscribe();
    let proposal = json!({ "@context": vocabulary(), "type": ["VerifiableCredential", "Diploma"], "issuer": world.ed, "credentialSubject": { "degree": "MSc" } });
    wallet.agent.propose_ld_credential(&to_issuer, proposal, Some("Ed25519Signature2020"), None).await.unwrap();
    let proposed = tokio::time::timeout(TIMEOUT, sessions.recv()).await.unwrap().unwrap();
    let SessionState::Proposed { credential } = &proposed.state else { panic!("{proposed:?}") };
    let order = diploma(credential["credentialSubject"]["id"].as_str());
    world.issuer.offer_as_proposed(&proposed.id, order, None).await.unwrap();
    let offer = wallet.offered().await;
    wallet.agent.accept_credential_offer(&offer).await.unwrap();
    world.becomes(&proposed.id, SessionState::Accepted).await;
    issuances.extend(world.issuer.session(&proposed.id).await.unwrap().issuances);

    let agent = Agent::new(AgentConfig { hosts: world.hosts.clone(), ..Default::default() }).unwrap();
    agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let trusted_issuers = vec![TrustedIssuer::did(&world.p256), TrustedIssuer::did(&world.ed)];
    let verifier = Verifier::new(&agent, VerifierConfig { trusted_issuers, ..Default::default() }).unwrap();
    let invitation = agent.create_invitation(None, None, false).await.unwrap();
    wallet.agent.accept_invitation(&invitation.url).await.unwrap();
    let connection = agent.connections().await.unwrap().remove(0).id;
    let dcql = json!({ "credentials": [{ "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] }, "claims": [{ "path": ["age_over_18"] }] }] });
    let pex = json!({ "id": "d", "input_descriptors": [{ "id": "diploma", "constraints": { "fields": [
        { "path": ["$.type"], "filter": { "type": "array", "contains": { "const": "Diploma" } } }
    ] } }] });
    for (state, status) in [(None, Status::Valid), (Some(State::Suspended), Status::Suspended), (Some(State::Revoked), Status::Revoked)] {
        for (issuance, question) in issuances.iter().zip([Question::Dcql(dcql.clone()), Question::PresentationExchange(pex.clone())]) {
            if let Some(state) = state {
                world.issuer.set_status(issuance, state).await.unwrap();
            }
            verifier.forget_status_lists();
            let asked = verifier.request_by_didcomm(&connection, question, None).await.unwrap();
            let request = wallet.next(|e| match e {
                AgentEvent::ProofRequested { exchange, .. } => Some(exchange.id.clone()),
                _ => None,
            });
            let request = request.await;
            wallet.agent.accept_proof_request(&request, &Default::default()).await.unwrap();
            let answered = tokio::time::timeout(TIMEOUT, verifier.finished(&asked.id)).await.unwrap().unwrap();
            let shown = &answered.credentials().unwrap_or_else(|| panic!("{answered:?}"))[0];
            assert_eq!(shown.status, CredentialStatus::Checked { status: status.clone() });
            assert_eq!(shown.is_acceptable(), state.is_none());
        }
    }
}

// --- A wallet over HTTP that does as it is told --------------------------------------------------------------------

struct Http<'a> {
    world: &'a World,
    dpop: SigningKey,
    holder: SigningKey,
}

type Edit = fn(&mut Value, &mut Value);
const AS_IS: Edit = |_, _| {};

fn signed(typ: &str, mut header: Value, claims: Value, key: &SigningKey, edit: Edit) -> String {
    let mut claims = claims;
    header["typ"] = json!(typ);
    edit(&mut header, &mut claims);
    sign_jwt_with(header.as_object().unwrap(), &claims, key).unwrap()
}

impl<'a> Http<'a> {
    fn new(world: &'a World) -> Self {
        Self { world, dpop: P256KeyPair::generate().into(), holder: Ed25519KeyPair::generate().into() }
    }

    fn at(&self, endpoint: &str) -> String {
        format!("{}/issuer/{endpoint}", self.world.url)
    }

    async fn dpop_nonce(&self) -> String {
        self.world.http.post(self.at("nonce")).send().await.unwrap().headers()["dpop-nonce"].to_str().unwrap().to_string()
    }

    async fn c_nonce(&self) -> String {
        let response = self.world.http.post(self.at("nonce")).send().await.unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        response.json::<Value>().await.unwrap()["c_nonce"].as_str().unwrap().to_string()
    }

    async fn dpop(&self, endpoint: &str, token: Option<&str>, edit: Edit) -> String {
        let mut claims = json!({ "jti": P256KeyPair::generate().public().to_jwk()["x"], "htm": "POST", "htu": self.at(endpoint), "iat": now_seconds(), "nonce": self.dpop_nonce().await });
        if let Some(token) = token {
            claims["ath"] = json!(b64url_encode(Sha256::digest(token)));
        }
        signed("dpop+jwt", json!({ "jwk": self.dpop.public().to_jwk() }), claims, &self.dpop, edit)
    }

    async fn form(&self, endpoint: &str, dpop: Option<String>, form: &[(&str, &str)]) -> (u16, Value) {
        self.form_with(endpoint, dpop.into_iter().map(|dpop| ("DPoP", dpop)).collect(), form).await
    }

    async fn form_with(&self, endpoint: &str, headers: Vec<(&str, String)>, form: &[(&str, &str)]) -> (u16, Value) {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        body.extend_pairs(form);
        let mut request = self.world.http.post(self.at(endpoint)).header("content-type", "application/x-www-form-urlencoded").body(body.finish());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        answer(request).await
    }

    async fn token(&self, form: &[(&str, &str)]) -> (u16, Value) {
        self.form("token", Some(self.dpop("token", None, AS_IS).await), form).await
    }

    async fn redeem(&self, offer: &OpenIdOffer) -> String {
        let (status, body) = self.token(&[("grant_type", GRANT), ("pre-authorized_code", &code(offer))]).await;
        assert_eq!((status, body["token_type"].as_str()), (200, Some("DPoP")), "{body}");
        body["access_token"].as_str().unwrap().to_string()
    }

    async fn proof(&self, edit: Edit) -> String {
        let claims = json!({ "aud": format!("{}/issuer", self.world.url), "iat": now_seconds(), "nonce": self.c_nonce().await });
        signed("openid4vci-proof+jwt", json!({ "kid": did_key_url(&self.holder.public()) }), claims, &self.holder, edit)
    }

    async fn post(&self, endpoint: &str, token: &str, dpop: Edit, body: &Value) -> (u16, Value) {
        let request = self.world.http.post(self.at(endpoint)).header("Authorization", format!("DPoP {token}"));
        answer(request.header("DPoP", self.dpop(endpoint, Some(token), dpop).await).json(body)).await
    }

    async fn ask(&self, token: &str, kind: &str, proof: String) -> (u16, Value) {
        self.post("credential", token, AS_IS, &json!({ "credential_configuration_id": kind, "proofs": { "jwt": [proof] } })).await
    }
}

const GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

async fn answer(request: reqwest::RequestBuilder) -> (u16, Value) {
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, serde_json::from_slice(&response.bytes().await.unwrap()).unwrap_or_default())
}

fn code(offer: &OpenIdOffer) -> String {
    let link = url::Url::parse(&offer.link).unwrap();
    let offer: Value = serde_json::from_str(&link.query_pairs().find(|(name, _)| name == "credential_offer").unwrap().1).unwrap();
    offer["grants"][GRANT]["pre-authorized_code"].as_str().unwrap().to_string()
}

fn error(answer: &(u16, Value)) -> (u16, &str) {
    (answer.0, answer.1["error"].as_str().unwrap_or("none"))
}

#[tokio::test]
async fn tokens_are_for_who_has_the_code_and_the_key() {
    let world = World::new().await;
    let wallet = Http::new(&world);
    let offer = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let code = code(&offer);
    let form = [("grant_type", GRANT), ("pre-authorized_code", code.as_str())];
    let refused = |answer: (u16, Value), expected: &str| assert_eq!(error(&answer), (400, expected), "{answer:?}");

    refused(wallet.form("token", None, &form).await, "invalid_dpop_proof");
    let edits: [(Edit, &str); 9] = [
        (|_, claims| claims["nonce"] = json!("other"), "use_dpop_nonce"),
        (|_, claims| drop(claims.as_object_mut().unwrap().remove("nonce")), "use_dpop_nonce"),
        (|_, claims| claims["htu"] = json!("https://elsewhere.example/token"), "invalid_dpop_proof"),
        (|_, claims| claims["htm"] = json!("GET"), "invalid_dpop_proof"),
        (|_, claims| claims["iat"] = json!(now_seconds() - 3600), "invalid_dpop_proof"),
        (|_, claims| claims["jti"] = json!(""), "invalid_dpop_proof"),
        (|header, _| header["typ"] = json!("JWT"), "invalid_dpop_proof"),
        (|header, _| header["jwk"] = P256KeyPair::generate().public().to_jwk(), "invalid_dpop_proof"),
        (|header, _| header["jwk"]["d"] = json!("AQ"), "invalid_dpop_proof"),
    ];
    for (edit, expected) in edits {
        refused(wallet.form("token", Some(wallet.dpop("token", None, edit).await), &form).await, expected);
    }
    refused(wallet.token(&[("grant_type", "password"), form[1]]).await, "unsupported_grant_type");
    refused(wallet.token(&[form[0], ("pre-authorized_code", "guess")]).await, "invalid_grant");
    refused(wallet.token(&[form[0], form[1], form[1]]).await, "invalid_request");
    refused(wallet.token(&[form[0], form[1], ("tx_code", "123456")]).await, "invalid_request");
    refused(wallet.token(&[("grant_type", "authorization_code"), ("code", code.as_str())]).await, "invalid_grant");

    // A proof is good once: the same again, with another code or by another of our processes, is not
    let proof = wallet.dpop("token", None, AS_IS).await;
    refused(wallet.form("token", Some(proof.clone()), &[form[0], ("pre-authorized_code", "guess")]).await, "invalid_grant");
    refused(wallet.form("token", Some(proof), &form).await, "invalid_dpop_proof");
    let proof = wallet.dpop("token", None, AS_IS).await;
    let guess = [form[0], ("pre-authorized_code", "guess")];
    let tries = [(); 4].map(|()| wallet.form("token", Some(proof.clone()), &guess));
    let [a, b, c, d] = tries;
    let tries = <[_; 4]>::from(tokio::join!(a, b, c, d));
    assert_eq!(tries.iter().filter(|answer| error(answer) == (400, "invalid_grant")).count(), 1, "{tries:?}");

    // The code is good once, also for several at a time
    let tries = [wallet.token(&form), wallet.token(&form), wallet.token(&form)];
    let [a, b, c] = tries;
    let (a, b, c) = tokio::join!(a, b, c);
    let mut statuses = [a.0, b.0, c.0];
    statuses.sort();
    assert_eq!(statuses, [200, 400, 400]);

    // A transaction code can be guessed at five times, and no more by trying all at once
    let offer = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions { tx_code: true }).await.unwrap();
    let (code, right) = (self::code(&offer), offer.tx_code.unwrap());
    let form = |tx_code: &'static str| [("grant_type", GRANT), ("pre-authorized_code", code.as_str()), ("tx_code", tx_code)];
    refused(wallet.token(&form("abc")[..2]).await, "invalid_request");
    let (forms, wallet) = ((0..8).map(|_| form("wrong")).collect::<Vec<_>>(), &wallet);
    let mut wrong = vec![];
    for form in &forms {
        wrong.push(wallet.token(form));
    }
    for answer in wrong {
        refused(answer.await, "invalid_grant");
    }
    refused(wallet.token(&[form("")[0], form("")[1], ("tx_code", &right)]).await, "invalid_grant");
    assert!(matches!(world.state(&offer.session.id).await, SessionState::Failed { .. }));
}

/// The headers of a wallet with the key `instance` that `provider` vouches for.
async fn vouched(wallet: &Http<'_>, endpoint: &str, provider: &SigningKey, header: Value, instance: &SigningKey, edits: [Edit; 2]) -> Vec<(&'static str, String)> {
    let challenge: Value = wallet.world.http.post(wallet.at("challenge")).send().await.unwrap().json().await.unwrap();
    let claims = json!({ "iss": "attested-wallet", "aud": format!("{}/issuer", wallet.world.url), "jti": "1", "iat": now_seconds(), "challenge": challenge["attestation_challenge"] });
    vec![
        ("OAuth-Client-Attestation", attestation(provider, header, &instance.public(), 300, edits[0])),
        ("OAuth-Client-Attestation-PoP", signed("oauth-client-attestation-pop+jwt", json!({}), claims, instance, edits[1])),
        ("DPoP", wallet.dpop(endpoint, None, AS_IS).await),
    ]
}

#[tokio::test]
async fn only_attested_wallets_get_tokens() {
    let provider = SigningKey::from(Ed25519KeyPair::generate());
    let world = World::with(attesting(&provider)).await;
    let wallet = Http::new(&world);
    let metadata: Value = world.http.get(format!("{}/.well-known/oauth-authorization-server/issuer", world.url)).send().await.unwrap().json().await.unwrap();
    assert_eq!(metadata["token_endpoint_auth_methods_supported"], json!(["attest_jwt_client_auth"]));
    assert_eq!(metadata["pre-authorized_grant_anonymous_access_supported"], false);

    let offer = world.issuer.offer_by_openid(vec![Order::later("identity")], OpenIdOptions::default()).await.unwrap();
    let code = code(&offer);
    let form = [("grant_type", GRANT), ("pre-authorized_code", code.as_str())];
    let instance = SigningKey::from(P256KeyPair::generate());
    let refused = |answer: (u16, Value), expected: &str| assert_eq!(error(&answer), (401, expected), "{answer:?}");
    refused(wallet.token(&form).await, "invalid_client");
    const BAD: &str = "invalid_client_attestation";
    let attestations: [(Edit, &str); 10] = [
        (|_, claims| claims["iss"] = json!("https://other.example"), BAD),
        (|_, claims| claims["exp"] = json!(now_seconds() - 1), "use_fresh_attestation"),
        (|_, claims| claims["exp"] = json!(null), BAD),
        (|_, claims| claims["nbf"] = json!(now_seconds() + 3600), BAD),
        (|_, claims| claims["sub"] = json!(null), BAD),
        (|_, claims| claims["cnf"] = json!({}), BAD),
        (|_, claims| claims["cnf"]["jwk"]["d"] = json!("AQ"), BAD),
        (|_, claims| claims["cnf"]["jwk"] = P256KeyPair::generate().public().to_jwk(), BAD),
        (|header, _| header["typ"] = json!("JWT"), BAD),
        // The proof is by another client than the one attested
        (|_, claims| claims["sub"] = json!("other-wallet"), BAD),
    ];
    for (edit, expected) in attestations {
        refused(wallet.form_with("token", vouched(&wallet, "token", &provider, json!({}), &instance, [edit, AS_IS]).await, &form).await, expected);
    }
    let proofs: [(Edit, &str); 8] = [
        (|_, claims| claims["aud"] = json!("https://elsewhere.example"), BAD),
        (|_, claims| claims["aud"] = json!(null), BAD),
        (|_, claims| claims["iss"] = json!("other-wallet"), BAD),
        (|_, claims| claims["iat"] = json!(now_seconds() - 3600), BAD),
        (|_, claims| claims["jti"] = json!(""), BAD),
        (|header, _| header["typ"] = json!("JWT"), BAD),
        (|_, claims| claims["challenge"] = json!("guess"), "use_attestation_challenge"),
        (|_, claims| claims["challenge"] = json!(null), "use_attestation_challenge"),
    ];
    for (edit, expected) in proofs {
        refused(wallet.form_with("token", vouched(&wallet, "token", &provider, json!({}), &instance, [AS_IS, edit]).await, &form).await, expected);
    }
    // Signed by a stranger, twice there, not there, and for another client than the request's
    let stranger = SigningKey::from(Ed25519KeyPair::generate());
    refused(wallet.form_with("token", vouched(&wallet, "token", &stranger, json!({}), &instance, [AS_IS; 2]).await, &form).await, BAD);
    let good = || vouched(&wallet, "token", &provider, json!({}), &instance, [AS_IS; 2]);
    let mut twice = good().await;
    twice.push(twice[0].clone());
    assert_eq!(error(&wallet.form_with("token", twice, &form).await), (400, "invalid_request"));
    refused(wallet.form_with("token", good().await.split_off(1), &form).await, "invalid_client");
    refused(wallet.form_with("token", good().await, &[form[0], form[1], ("client_id", "other-wallet")]).await, "invalid_client");

    // A DPoP nonce or a challenge for one is not good for the other
    let nonce = wallet.dpop_nonce().await;
    let mut swapped = good().await;
    let claims = json!({ "iss": "attested-wallet", "aud": format!("{}/issuer", world.url), "jti": "1", "iat": now_seconds(), "challenge": nonce });
    swapped[1].1 = signed("oauth-client-attestation-pop+jwt", json!({}), claims, &instance, AS_IS);
    refused(wallet.form_with("token", swapped, &form).await, "use_attestation_challenge");

    // None of that used up the code. The refresh token is for the same installation
    let (status, token) = wallet.form_with("token", good().await, &form).await;
    assert_eq!(status, 200, "{token}");
    let refresh = [("grant_type", "refresh_token"), ("refresh_token", token["refresh_token"].as_str().unwrap())];
    refused(wallet.token(&refresh).await, "invalid_client");
    let other = SigningKey::from(P256KeyPair::generate());
    let answer = wallet.form_with("token", vouched(&wallet, "token", &provider, json!({}), &other, [AS_IS; 2]).await, &refresh).await;
    assert_eq!(error(&answer), (400, "invalid_grant"));
    assert_eq!(wallet.form_with("token", good().await, &refresh).await.0, 200);
}

#[tokio::test]
async fn sign_ins_are_for_the_installation_that_began_them() {
    let world = World::with(|config| {
        attesting(&P256KeyPair::generate().into())(config);
        // By certificate: that of the CA, or its own
        config.openid.as_mut().unwrap().attesters = vec![Attester::certificate(PROVIDER, ca())];
    })
    .await;
    let provider = SigningKey::from(P256KeyPair::from_pem(&file("signer.key")).unwrap());
    let header = json!({ "x5c": [Certificate::parse(&file("signer.pem")).unwrap().to_base64()] });
    let wallet = Http::new(&world);
    let (instance, other) = (SigningKey::from(P256KeyPair::generate()), SigningKey::from(P256KeyPair::generate()));
    let verifier = "v".repeat(43);
    let challenge = b64url_encode(Sha256::digest(&verifier));
    let back = "http://127.0.0.1:4000/sign-in";
    // Without a client_id: the attestation says it
    let push = [("response_type", "code"), ("redirect_uri", back), ("code_challenge", &challenge), ("code_challenge_method", "S256"), ("scope", "identity")];
    let (status, _) = wallet.form("par", None, &push).await;
    assert_eq!(status, 401);
    let unsigned = vouched(&wallet, "par", &provider, json!({}), &instance, [AS_IS; 2]).await;
    assert_eq!(error(&wallet.form_with("par", unsigned, &push).await), (401, "invalid_client_attestation"));
    let mut codes = vec![];
    for _ in 0..2 {
        let (status, pushed) = wallet.form_with("par", vouched(&wallet, "par", &provider, header.clone(), &instance, [AS_IS; 2]).await, &push).await;
        assert_eq!(status, 201, "{pushed}");
        let mut url = url::Url::parse(&wallet.at("authorize")).unwrap();
        url.query_pairs_mut().append_pair("client_id", "attested-wallet").append_pair("request_uri", pushed["request_uri"].as_str().unwrap());
        let id = sign_in(&world, url.as_str()).await;
        let back = url::Url::parse(&world.issuer.approve_sign_in(&id, vec![identity()]).await.unwrap().1).unwrap();
        codes.push(back.query_pairs().find(|(name, _)| name == "code").unwrap().1.into_owned());
    }
    let form = |code| [("grant_type", "authorization_code"), ("code", code), ("redirect_uri", back), ("code_verifier", verifier.as_str())];
    let answer = wallet.form_with("token", vouched(&wallet, "token", &provider, header.clone(), &other, [AS_IS; 2]).await, &form(&codes[0])).await;
    assert_eq!(error(&answer), (400, "invalid_grant"));
    let (status, token) = wallet.form_with("token", vouched(&wallet, "token", &provider, header, &instance, [AS_IS; 2]).await, &form(&codes[1])).await;
    assert_eq!(status, 200, "{token}");
}

#[tokio::test]
async fn credentials_are_for_the_token_and_a_fresh_proof_once() {
    let world = World::new().await;
    let mut wallet = Http::new(&world);
    let offer = world.issuer.offer_by_openid(vec![identity(), diploma(None)], OpenIdOptions::default()).await.unwrap();
    let token = wallet.redeem(&offer).await;
    let good = json!({ "credential_configuration_id": "identity", "proofs": { "jwt": [wallet.proof(AS_IS).await] } });

    // The token, and its key
    let bearer = wallet.world.http.post(wallet.at("credential")).header("Authorization", format!("Bearer {token}")).json(&good);
    let response = bearer.send().await.unwrap();
    assert!(response.status() == 401 && response.headers()["www-authenticate"].to_str().unwrap().starts_with("DPoP error=\"invalid_token\""));
    let unbound = wallet.world.http.post(wallet.at("credential")).header("Authorization", format!("DPoP {token}")).json(&good);
    assert_eq!(error(&answer(unbound).await), (401, "invalid_token"));
    let edits: [(Edit, &str); 3] = [
        (|_, claims| claims["ath"] = json!("other"), "invalid_dpop_proof"),
        (|_, claims| claims["htu"] = json!(claims["htu"].as_str().unwrap().replace("credential", "token")), "invalid_dpop_proof"),
        (|_, claims| claims["nonce"] = json!(""), "use_dpop_nonce"),
    ];
    for (edit, expected) in edits {
        assert_eq!(error(&wallet.post("credential", &token, edit, &good).await), (401, expected));
    }
    let thief = Http::new(&world);
    assert_eq!(error(&thief.post("credential", &token, AS_IS, &good).await), (401, "invalid_token"));

    // The proof
    let edits: [(Edit, &str); 9] = [
        (|_, claims| claims["nonce"] = json!("old"), "invalid_nonce"),
        (|_, claims| drop(claims.as_object_mut().unwrap().remove("nonce")), "invalid_nonce"),
        (|_, claims| claims["aud"] = json!("https://elsewhere.example"), "invalid_proof"),
        (|_, claims| claims["iat"] = json!(1), "invalid_proof"),
        (|header, _| header["typ"] = json!("JWT"), "invalid_proof"),
        (|header, _| header["kid"] = json!(did_key_url(&Ed25519KeyPair::generate().public())), "invalid_proof"),
        (|header, _| header["kid"] = json!("did:web:elsewhere.example#key"), "invalid_proof"),
        (|header, _| header["jwk"] = json!({}), "invalid_proof"),
        (|header, _| drop(header.as_object_mut().unwrap().remove("kid")), "invalid_proof"),
    ];
    for (edit, expected) in edits {
        let answer = wallet.ask(&token, "identity", wallet.proof(edit).await).await;
        assert_eq!(error(&answer), (400, expected), "{answer:?}");
    }
    // A nonce for DPoP is none for this
    let claims = json!({ "aud": format!("{}/issuer", world.url), "iat": now_seconds(), "nonce": wallet.dpop_nonce().await });
    let proof = signed("openid4vci-proof+jwt", json!({ "jwk": wallet.holder.public().to_jwk() }), claims, &wallet.holder, AS_IS);
    assert_eq!(error(&wallet.ask(&token, "identity", proof).await), (400, "invalid_nonce"));

    // The request
    let proof = wallet.proof(AS_IS).await;
    for (body, expected) in [
        (json!({ "credential_configuration_id": "mdl", "proofs": { "jwt": [proof] } }), "unknown_credential_configuration"),
        (json!({ "credential_configuration_id": "identity" }), "invalid_proof"),
        (json!({ "credential_configuration_id": "identity", "proofs": { "jwt": [proof, proof] } }), "invalid_proof"),
        (json!({ "credential_configuration_id": "identity", "proofs": { "jwt": [] } }), "invalid_proof"),
        (json!({ "credential_configuration_id": "identity", "proofs": { "jwt": [proof, 1] } }), "invalid_proof"),
        (json!({ "credential_identifier": "identity", "proofs": { "jwt": [proof] } }), "unknown_credential_identifier"),
        (json!({ "proofs": { "jwt": [proof] } }), "invalid_credential_request"),
        (json!([]), "invalid_credential_request"),
    ] {
        assert_eq!(error(&wallet.post("credential", &token, AS_IS, &body).await), (400, expected), "{body}");
    }

    // The key manager fails: nothing is lost, and nothing told
    world.keys.down.store(true, Ordering::SeqCst);
    let failed = wallet.post("credential", &token, AS_IS, &good).await;
    assert_eq!(error(&failed), (500, "server_error"));
    assert!(!failed.1.to_string().contains("secret details"));
    world.keys.down.store(false, Ordering::SeqCst);
    assert_eq!(world.state(&offer.session.id).await, SessionState::Offered);

    // Good: once, also for several at a time
    let ask = || wallet.post("credential", &token, AS_IS, &good);
    let (a, b, c) = tokio::join!(ask(), ask(), ask());
    let (got, denied): (Vec<_>, Vec<_>) = [a, b, c].into_iter().partition(|answer| answer.0 == 200);
    assert_eq!((got.len(), denied.len()), (1, 2));
    assert!(denied.iter().all(|answer| error(answer) == (400, "credential_request_denied")));
    let vc = SdJwt::parse(got[0].1["credentials"][0]["credential"].as_str().unwrap()).unwrap().verify_with(&LocalResolver, &[], now_seconds()).unwrap();
    assert_eq!(vc.claims["cnf"], json!({ "kid": did_key_url(&wallet.holder.public()) }));
    assert_eq!((vc.claims["given_name"].as_str(), vc.iss.as_str()), (Some("Ann"), world.p256.as_str()));
    assert_eq!(world.state(&offer.session.id).await, SessionState::Offered, "there is another");

    // A JSON-LD credential is about the holder's DID
    wallet.holder = Ed25519KeyPair::generate().into();
    let (status, body) = wallet.ask(&token, "diploma", wallet.proof(AS_IS).await).await;
    assert_eq!(status, 200, "{body}");
    let credential = &body["credentials"][0]["credential"];
    let verified = w3c::verify_credential(credential, &LocalResolver, &owt_vc::jsonld::StaticLoader::bundled(), now_seconds()).unwrap();
    assert_eq!(verified.subject_ids, [did_key(&wallet.holder.public())]);
    assert_eq!(world.state(&offer.session.id).await, SessionState::Issued);

    // What the wallet makes of it
    let note = |id: &str, event: &str| json!({ "notification_id": id, "event": event });
    assert_eq!(error(&wallet.post("notification", &token, AS_IS, &note("other", "credential_accepted")).await), (400, "invalid_notification_id"));
    let id = body["notification_id"].as_str().unwrap();
    assert_eq!(error(&wallet.post("notification", &token, AS_IS, &note(id, "stolen")).await), (400, "invalid_notification_request"));
    assert_eq!(wallet.post("notification", &token, AS_IS, &note(id, "credential_failure")).await.0, 204);
    assert!(matches!(world.state(&offer.session.id).await, SessionState::Declined { .. }));
}

#[tokio::test]
async fn sign_ins_are_for_registered_wallets_with_pkce() {
    let world = World::new().await;
    let wallet = Http::new(&world);
    let verifier = "a-verifier-of-at-least-forty-three-characters-in-all";
    let challenge = b64url_encode(Sha256::digest(verifier));
    let redirect = "http://127.0.0.1:5000/sign-in";
    let good = [
        ("client_id", "open-wallet"),
        ("redirect_uri", redirect),
        ("response_type", "code"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("scope", "identity"),
        ("state", "s"),
    ];
    let push = |edit: (&'static str, &'static str)| {
        let form: Vec<(&str, &str)> = good.iter().map(|(name, value)| if *name == edit.0 { edit } else { (*name, *value) }).collect();
        let wallet = &wallet;
        async move { wallet.form("par", Some(wallet.dpop("par", None, AS_IS).await), &form).await }
    };
    for (edit, expected) in [
        (("client_id", "stranger"), "invalid_client"),
        (("redirect_uri", "https://evil.example/sign-in"), "invalid_request"),
        (("response_type", "token"), "unsupported_response_type"),
        (("code_challenge", ""), "invalid_request"),
        (("code_challenge_method", "plain"), "invalid_request"),
        (("scope", "passport"), "invalid_scope"),
        // Not to be had over OpenID4VCI
        (("scope", "badge"), "invalid_scope"),
    ] {
        assert_eq!(error(&push(edit).await), (400, expected), "{edit:?}");
    }
    let sign_in = || async {
        let (status, body) = push(("", "")).await;
        assert_eq!(status, 201, "{body}");
        let request_uri = body["request_uri"].as_str().unwrap().to_string();
        let at = |client: &str| {
            let mut url = url::Url::parse(&wallet.at("authorize")).unwrap();
            url.query_pairs_mut().append_pair("client_id", client).append_pair("request_uri", &request_uri);
            world.http.get(url).send()
        };
        assert_eq!(at("other").await.unwrap().status(), 400);
        let sent = at("open-wallet").await.unwrap();
        let login = url::Url::parse(sent.headers()["location"].to_str().unwrap()).unwrap();
        let id = login.query_pairs().find(|(name, _)| name == "sign_in").unwrap().1.into_owned();
        let (session, back) = world.issuer.approve_sign_in(&id, vec![identity()]).await.unwrap();
        let back = url::Url::parse(&back).unwrap();
        let query: HashMap<String, String> = back.query_pairs().into_owned().collect();
        assert_eq!((query["state"].as_str(), query["iss"].as_str()), ("s", format!("{}/issuer", world.url).as_str()));
        (session, query["code"].clone())
    };
    let (session, code) = sign_in().await;
    let good = [("grant_type", "authorization_code"), ("code", &code), ("code_verifier", verifier), ("client_id", "open-wallet"), ("redirect_uri", redirect)];
    for (i, wrong) in [(2, "another-verifier"), (3, "other"), (4, "http://127.0.0.1:5001/sign-in")] {
        let mut form = good;
        form[i].1 = wrong;
        assert_eq!(error(&wallet.token(&form).await), (400, "invalid_grant"), "{}", form[i].0);
    }
    let without: Vec<_> = good.iter().copied().filter(|(name, _)| *name != "code_verifier").collect();
    assert_eq!(error(&wallet.token(&without).await), (400, "invalid_grant"));
    assert_eq!(error(&wallet.token(&[("grant_type", GRANT), ("pre-authorized_code", &code)]).await), (400, "invalid_grant"));
    // The code is bound to the key that the wallet showed at first
    let thief = Http::new(&world);
    assert_eq!(error(&thief.token(&good).await), (400, "invalid_dpop_proof"));
    let (status, body) = wallet.token(&good).await;
    assert_eq!(status, 200, "{body}");
    // Used again by others, it is refused, and the wallet keeps its token
    assert_eq!(error(&thief.token(&good).await), (400, "invalid_grant"));
    assert_eq!(error(&wallet.token(&without).await), (400, "invalid_grant"));
    assert_eq!(error(&wallet.token(&[("grant_type", GRANT), ("pre-authorized_code", &code)]).await), (400, "invalid_grant"));
    let answer = wallet.ask(body["access_token"].as_str().unwrap(), "identity", wallet.proof(AS_IS).await).await;
    assert_eq!(answer.0, 200, "{answer:?}");
    assert_eq!(world.state(&session.id).await, SessionState::Issued);

    // By who has all that goes with it, one of the two is a thief: nobody has a token any more, before or after issuing
    for issued in [false, true] {
        let (session, code) = sign_in().await;
        let mut form = good;
        form[1].1 = &code;
        let (_, body) = wallet.token(&form).await;
        let token = body["access_token"].as_str().unwrap();
        if issued {
            assert_eq!(wallet.ask(token, "identity", wallet.proof(AS_IS).await).await.0, 200);
        }
        assert_eq!(error(&wallet.token(&form).await), (400, "invalid_grant"));
        assert_eq!(error(&wallet.ask(token, "identity", wallet.proof(AS_IS).await).await), (401, "invalid_token"));
        let state = world.state(&session.id).await;
        assert!(if issued { state == SessionState::Issued } else { matches!(state, SessionState::Failed { .. }) }, "{state:?}");
        // And once more is no different
        assert_eq!(error(&wallet.token(&form).await), (400, "invalid_grant"));
    }
    // At once: no token is left either
    let (session, code) = sign_in().await;
    let mut form = good;
    form[1].1 = &code;
    let (a, b) = tokio::join!(wallet.token(&form), wallet.token(&form));
    let token = [&a, &b].into_iter().find_map(|answer| answer.1["access_token"].as_str()).unwrap();
    assert_eq!([&a, &b].iter().filter(|answer| answer.0 == 200).count(), 1);
    assert_eq!(error(&wallet.ask(token, "identity", wallet.proof(AS_IS).await).await), (401, "invalid_token"));
    assert!(matches!(world.state(&session.id).await, SessionState::Failed { .. }));
}

/// A proof for an endpoint of the issuer, seen on its way, is of no use to who saw it.
#[tokio::test]
async fn a_proof_is_good_for_one_request() {
    let world = World::new().await;
    let wallet = Http::new(&world);
    let offer = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let token = wallet.redeem(&offer).await;
    let dpop = wallet.dpop("credential", Some(&token), AS_IS).await;
    let ask = |body: Value| answer(world.http.post(wallet.at("credential")).header("Authorization", format!("DPoP {token}")).header("DPoP", &dpop).json(&body));
    assert_eq!(ask(json!({ "credential_configuration_id": "other" })).await.0, 400);
    let good = json!({ "credential_configuration_id": "identity", "proofs": { "jwt": [wallet.proof(AS_IS).await] } });
    assert_eq!(error(&ask(good.clone()).await), (401, "invalid_dpop_proof"));
    // With one of its own the wallet still gets it
    assert_eq!(wallet.post("credential", &token, AS_IS, &good).await.0, 200);
}

#[tokio::test]
async fn offers_and_tokens_end() {
    let world = World::with(|config| {
        config.lifetime = Duration::from_secs(2);
        config.openid.as_mut().unwrap().allow_bearer = true;
    })
    .await;
    let wallet = Http::new(&world);
    let late = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let offer = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let (status, body) = wallet.form("token", None, &[("grant_type", GRANT), ("pre-authorized_code", &code(&offer))]).await;
    assert_eq!((status, body["token_type"].as_str()), (200, Some("Bearer")));
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let form = [("grant_type", GRANT), ("pre-authorized_code", &code(&late))];
    assert_eq!(error(&wallet.token(&form).await), (400, "invalid_grant"));
    let body = json!({ "credential_configuration_id": "identity", "proofs": { "jwt": [wallet.proof(AS_IS).await] } });
    let request = world.http.post(wallet.at("credential")).header("Authorization", format!("Bearer {}", "token")).json(&body);
    assert_eq!(error(&answer(request).await), (401, "invalid_token"));
    assert_eq!(world.state(&late.session.id).await, SessionState::Expired);
    assert_eq!(world.issuer.delete_expired(Duration::from_secs(3600)).await.unwrap(), 0);
    assert_eq!(world.issuer.delete_expired(Duration::ZERO).await.unwrap(), 2);
    assert!(world.issuer.session(&late.session.id).await.is_err());
}

/// The proofs of so many keys.
async fn proofs(wallet: &mut Http<'_>, count: usize) -> Vec<(Value, String)> {
    let mut all = vec![];
    for _ in 0..count {
        wallet.holder = Ed25519KeyPair::generate().into();
        all.push((json!({ "kid": did_key_url(&wallet.holder.public()) }), wallet.proof(AS_IS).await));
    }
    all
}

#[tokio::test]
async fn copies_are_for_a_key_each_and_revoked_apart() {
    let world = World::new().await;
    let mut wallet = Http::new(&world);
    let metadata: Value = world.http.get(format!("{}/.well-known/openid-credential-issuer/issuer", world.url)).send().await.unwrap().json().await.unwrap();
    assert_eq!(metadata["batch_credential_issuance"], json!({ "batch_size": 3 }));
    let offer = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let token = wallet.redeem(&offer).await;
    let all = proofs(&mut wallet, 4).await;
    let ask = |proofs: Vec<&str>| json!({ "credential_configuration_id": "identity", "proofs": { "jwt": proofs } });
    let jwts: Vec<&str> = all.iter().map(|(_, jwt)| jwt.as_str()).collect();
    assert_eq!(error(&wallet.post("credential", &token, AS_IS, &ask(jwts.clone())).await), (400, "invalid_proof"), "too many");
    // One bad proof spoils it all
    let stale = wallet.proof(|_, claims| claims["nonce"] = json!("old")).await;
    assert_eq!(error(&wallet.post("credential", &token, AS_IS, &ask(vec![jwts[0], &stale])).await), (400, "invalid_nonce"));

    // The list ends within the batch, and the key manager fails: then nothing was used up
    world.issuer.issue("identity", &json!({}), None).await.unwrap();
    let storage = world.agent.storage();
    let mut list = storage.find("status-list", &Tags::new()).await.unwrap().remove(0);
    let first = list.id.clone();
    list.value["taken"] = json!(MIN_LIST_SIZE - 2);
    storage.commit(vec![Write::Put(list)]).await.unwrap();
    world.keys.down.store(true, Ordering::SeqCst);
    assert_eq!(error(&wallet.post("credential", &token, AS_IS, &ask(jwts[..2].to_vec())).await), (500, "server_error"));
    world.keys.down.store(false, Ordering::SeqCst);
    assert_eq!(world.state(&offer.session.id).await, SessionState::Offered);
    assert_eq!(storage.get("status-list", &first).await.unwrap().unwrap().value["taken"], MIN_LIST_SIZE - 2);

    let (status, body) = wallet.post("credential", &token, AS_IS, &ask(jwts[..3].to_vec())).await;
    assert_eq!(status, 200, "{body}");
    let copies: Vec<Value> = body["credentials"].as_array().unwrap().iter().map(|c| c["credential"].clone()).collect();
    assert_eq!(copies.len(), 3);
    for (copy, (key, _)) in copies.iter().zip(&all) {
        let vc = SdJwt::parse(copy.as_str().unwrap()).unwrap().verify_with(&LocalResolver, &[], now_seconds()).unwrap();
        assert_eq!((&vc.claims["cnf"], vc.claims["given_name"].as_str()), (key, Some("Ann")));
    }
    let places: Vec<_> = copies.iter().map(place).collect();
    assert_eq!(places.iter().collect::<HashSet<_>>().len(), 3);
    assert_eq!(places.iter().filter(|(uri, _)| uri.ends_with(&first)).count(), 2, "{places:?}");

    let session = world.issuer.session(&offer.session.id).await.unwrap();
    assert_eq!((session.state, session.issuances.len()), (SessionState::Issued, 3));
    world.issuer.set_status(&session.issuances[1], State::Revoked).await.unwrap();
    for (copy, status) in copies.iter().zip([Status::Valid, Status::Revoked, Status::Valid]) {
        assert_eq!(world.published(copy).await, status);
    }
    assert_eq!(error(&wallet.post("credential", &token, AS_IS, &ask(jwts[3..].to_vec())).await), (400, "credential_request_denied"), "once");
    let note = json!({ "notification_id": body["notification_id"], "event": "credential_accepted" });
    assert_eq!(wallet.post("notification", &token, AS_IS, &note).await.0, 204);
    assert_eq!(world.state(&offer.session.id).await, SessionState::Accepted);
}

#[tokio::test]
async fn a_wallet_can_ask_again_if_the_service_wants_that() {
    let world = World::with(|config| {
        let openid = config.openid.as_mut().unwrap();
        openid.repeat = true;
        openid.batch_size = 3;
    })
    .await;
    let mut wallet = Http::new(&world);
    let offer = world.issuer.offer_by_openid(vec![identity()], OpenIdOptions::default()).await.unwrap();
    let token = wallet.redeem(&offer).await;
    let all = proofs(&mut wallet, 3).await;
    let ask = |proofs: Vec<&str>| json!({ "credential_configuration_id": "identity", "proofs": { "jwt": proofs } });
    let jwts: Vec<&str> = all.iter().map(|(_, jwt)| jwt.as_str()).collect();
    let first = wallet.post("credential", &token, AS_IS, &ask(jwts[..2].to_vec())).await;
    assert_eq!(first.0, 200, "{first:?}");
    let again = wallet.post("credential", &token, AS_IS, &ask(vec![jwts[1], jwts[0]])).await;
    assert_eq!(again.0, 200, "{again:?}");
    // The same, each for its key
    assert_eq!((&again.1["credentials"][0], &again.1["credentials"][1]), (&first.1["credentials"][1], &first.1["credentials"][0]));
    assert_eq!(again.1["notification_id"], first.1["notification_id"]);
    assert_eq!(world.issuer.session(&offer.session.id).await.unwrap().issuances.len(), 2);
    // Not for other keys, nor for some of them
    for others in [vec![jwts[0], jwts[2]], vec![jwts[0]], jwts.clone()] {
        assert_eq!(error(&wallet.post("credential", &token, AS_IS, &ask(others)).await), (400, "credential_request_denied"));
    }
    let thief = Http::new(&world);
    assert_eq!(error(&thief.post("credential", &token, AS_IS, &ask(jwts[..2].to_vec())).await), (401, "invalid_token"));
    // Nor once the wallet gave it back
    let note = json!({ "notification_id": first.1["notification_id"], "event": "credential_deleted" });
    assert_eq!(wallet.post("notification", &token, AS_IS, &note).await.0, 204);
    assert_eq!(error(&wallet.post("credential", &token, AS_IS, &ask(jwts[..2].to_vec())).await), (400, "credential_request_denied"));
}

#[tokio::test]
async fn deferred_credentials_wait_for_the_service() {
    let world = World::with(|config| config.lifetime = Duration::from_secs(4)).await;
    let mut wallet = Http::new(&world);
    let mut sessions = world.issuer.subscribe();
    let orders = vec![Order::later("identity"), mdl(), Order::later("diploma")];
    let offer = world.issuer.offer_by_openid(orders, OpenIdOptions::default()).await.unwrap();
    let id = offer.session.id.as_str();
    let (_, tokens) = wallet.token(&[("grant_type", GRANT), ("pre-authorized_code", &code(&offer))]).await;
    let (token, refresh) = (tokens["access_token"].as_str().unwrap().to_string(), tokens["refresh_token"].as_str().unwrap().to_string());

    let all = proofs(&mut wallet, 2).await;
    let ask = |kind: &str| json!({ "credential_configuration_id": kind, "proofs": { "jwt": [all[0].1, all[1].1] } });
    let (status, body) = wallet.post("credential", &token, AS_IS, &ask("identity")).await;
    assert_eq!((status, body["interval"].as_u64(), body.get("credentials")), (202, Some(60), None), "{body}");
    let transaction = json!({ "transaction_id": body["transaction_id"] });
    let heard = tokio::time::timeout(TIMEOUT, sessions.recv()).await.unwrap().unwrap();
    assert_eq!((heard.id.as_str(), &heard.state), (id, &SessionState::Deferred));
    assert_eq!(error(&wallet.post("credential", &token, AS_IS, &ask("identity")).await), (400, "credential_request_denied"), "it has a transaction");
    // What else was offered isn't held up
    assert_eq!(wallet.ask(&token, "mdl", all[0].1.clone()).await.0, 200);
    assert_eq!(world.state(id).await, SessionState::Deferred);

    let poll = |body: Value| {
        let (wallet, token) = (&wallet, &token);
        async move { wallet.post("deferred_credential", token, AS_IS, &body).await }
    };
    let (status, body) = poll(transaction.clone()).await;
    assert_eq!((status, &body["transaction_id"]), (202, &transaction["transaction_id"]));
    assert_eq!(error(&poll(json!({ "transaction_id": "other" })).await), (400, "invalid_transaction_id"));
    assert_eq!(error(&poll(json!({})).await), (400, "invalid_credential_request"));

    // Later, with a new token for the old one
    tokio::time::sleep(Duration::from_millis(4100)).await;
    assert_eq!(error(&poll(transaction.clone()).await), (401, "invalid_token"));
    let form = [("grant_type", "refresh_token"), ("refresh_token", refresh.as_str())];
    let thief = Http::new(&world);
    assert_eq!(error(&thief.token(&form).await), (400, "invalid_grant"));
    assert_eq!(error(&wallet.form("token", None, &form).await), (400, "invalid_dpop_proof"));
    assert_eq!(error(&wallet.token(&[form[0], ("refresh_token", &token)]).await), (400, "invalid_grant"));
    assert_eq!(error(&wallet.token(&[form[0], form[1], ("scope", "mdl")]).await), (400, "invalid_scope"));
    let (status, body) = wallet.token(&form).await;
    assert_eq!((status, body["refresh_token"].as_str(), body["expires_in"].as_u64()), (200, Some(refresh.as_str()), Some(4)), "{body}");
    let token = body["access_token"].as_str().unwrap().to_string();
    // And that one doesn't outlast the next
    let (_, body) = wallet.token(&form).await;
    assert_eq!(error(&wallet.post("deferred_credential", &token, AS_IS, &transaction).await), (401, "invalid_token"));
    let token = body["access_token"].as_str().unwrap().to_string();

    let provide = |kind: &'static str, claims: Value| world.issuer.provide(id, kind, claims);
    assert!(provide("identity", json!({ "iss": "did:example:other" })).await.is_err());
    assert!(provide("mdl", json!({})).await.is_err(), "that was issued");
    assert!(provide("certified", json!({})).await.is_err(), "that isn't offered");
    let session = provide("identity", json!({ "given_name": "Ann" })).await.unwrap();
    assert_eq!((session.state, session.issuances.len()), (SessionState::Deferred, 1));
    assert!(provide("identity", json!({ "given_name": "Bob" })).await.is_err(), "once");

    // It is handed over once, and if it can't be, it is still there
    let poll = || wallet.post("deferred_credential", &token, AS_IS, &transaction);
    world.keys.down.store(true, Ordering::SeqCst);
    assert_eq!(error(&poll().await), (500, "server_error"));
    world.keys.down.store(false, Ordering::SeqCst);
    assert_eq!(world.state(id).await, SessionState::Deferred);
    let (a, b, c) = tokio::join!(poll(), poll(), poll());
    let (got, denied): (Vec<_>, Vec<_>) = [a, b, c].into_iter().partition(|answer| answer.0 == 200);
    assert_eq!((got.len(), denied.len()), (1, 2), "{denied:?}");
    for (copy, (key, _)) in got[0].1["credentials"].as_array().unwrap().iter().zip(&all) {
        let vc = SdJwt::parse(copy["credential"].as_str().unwrap()).unwrap().verify_with(&LocalResolver, &[], now_seconds()).unwrap();
        assert_eq!((&vc.claims["cnf"], vc.claims["given_name"].as_str()), (key, Some("Ann")));
    }
    assert_eq!(error(&poll().await), (400, "invalid_transaction_id"));

    // Provided for before the wallet asks: then it needn't wait
    assert_eq!(world.state(id).await, SessionState::Offered);
    provide("diploma", diploma(None).claims.unwrap()).await.unwrap();
    assert_eq!(wallet.ask(&token, "diploma", all[1].1.clone()).await.0, 200);
    let session = world.issuer.session(id).await.unwrap();
    assert_eq!((session.state, session.issuances.len()), (SessionState::Issued, 4));
    assert_eq!(error(&wallet.token(&form).await), (400, "invalid_grant"), "there is nothing left to get");
}

#[tokio::test]
async fn deferred_credentials_can_be_refused_and_end() {
    let world = World::with(|config| {
        config.lifetime = Duration::from_secs(3);
        let openid = config.openid.as_mut().unwrap();
        (openid.allow_bearer, openid.collect_within) = (true, Duration::from_secs(7));
    })
    .await;
    let wallet = Http::new(&world);
    let defer = |bearer: bool| {
        let (world, wallet) = (&world, &wallet);
        async move {
            let offer = world.issuer.offer_by_openid(vec![Order::later("diploma")], OpenIdOptions::default()).await.unwrap();
            let dpop = if bearer { None } else { Some(wallet.dpop("token", None, AS_IS).await) };
            let (_, tokens) = wallet.form("token", dpop, &[("grant_type", GRANT), ("pre-authorized_code", &code(&offer))]).await;
            (offer.session.id, tokens)
        }
    };
    // A refresh token is no good without a key
    let (bearer, tokens) = defer(true).await;
    assert!(tokens["access_token"].is_string() && tokens.get("refresh_token").is_none());

    let (id, tokens) = defer(false).await;
    let token = tokens["access_token"].as_str().unwrap();
    let (status, body) = wallet.ask(token, "diploma", wallet.proof(AS_IS).await).await;
    assert_eq!(status, 202, "{body}");
    let transaction = json!({ "transaction_id": body["transaction_id"] });
    // About someone else than who waits
    let other = diploma(Some(&did_key(&Ed25519KeyPair::generate().public()))).claims.unwrap();
    assert!(world.issuer.provide(&id, "diploma", other).await.is_err());
    world.issuer.withdraw(&id, "no such student").await.unwrap();
    let form = [("grant_type", "refresh_token"), ("refresh_token", tokens["refresh_token"].as_str().unwrap())];
    let (status, body) = wallet.token(&form).await;
    assert_eq!(status, 200, "to be told: {body}");
    let answer = wallet.post("deferred_credential", body["access_token"].as_str().unwrap(), AS_IS, &transaction).await;
    assert_eq!(error(&answer), (400, "credential_request_denied"));
    assert!(answer.1["error_description"].as_str().unwrap().contains("no such student"));
    assert!(world.issuer.provide(&id, "diploma", diploma(None).claims.unwrap()).await.is_err());

    let (late, _) = defer(false).await;
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert_eq!((world.state(&bearer).await, world.state(&late).await), (SessionState::Expired, SessionState::Offered));
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(world.state(&late).await, SessionState::Expired);
    assert_eq!(error(&wallet.token(&form).await), (400, "invalid_grant"));
    assert!(world.issuer.provide(&late, "diploma", diploma(None).claims.unwrap()).await.is_err());
    // Not where a wallet can't come back
    let peer = Peer::new(&world).await;
    assert!(world.issuer.offer_by_didcomm(&peer.theirs, Order::later("identity"), None).await.is_err());
}

#[tokio::test]
async fn requests_and_responses_can_be_encrypted() {
    for required in [false, true] {
        let world = World::with(move |config| config.openid.as_mut().unwrap().require_encryption = required).await;
        let wallet = Http::new(&world);
        let metadata: Value = world.http.get(format!("{}/.well-known/openid-credential-issuer/issuer", world.url)).send().await.unwrap().json().await.unwrap();
        for which in ["credential_request_encryption", "credential_response_encryption"] {
            assert_eq!(metadata[which]["encryption_required"], required);
        }
        let ours = metadata["credential_request_encryption"]["jwks"]["keys"][0].clone();
        assert!(ours.get("d").is_none() && ours["kid"].is_string());
        let key = P256KeyPair::generate();
        let mut jwk = key.public().to_jwk();
        (jwk["alg"], jwk["kid"], jwk["use"]) = (json!("ECDH-ES"), json!("mine"), json!("enc"));
        let encryption = json!({ "jwk": jwk, "enc": "A256GCM" });

        let offer = world.issuer.offer_by_openid(vec![identity(), Order::later("diploma")], OpenIdOptions::default()).await.unwrap();
        let token = wallet.redeem(&offer).await;
        let request = |kind: &str, proof: String, encryption: Option<&Value>| {
            let mut request = json!({ "credential_configuration_id": kind, "proofs": { "jwt": [proof] } });
            if let Some(encryption) = encryption {
                request["credential_response_encryption"] = encryption.clone();
            }
            request
        };
        let send = |endpoint: &'static str, body: String| {
            let (world, wallet, token) = (&world, &wallet, &token);
            async move {
                let dpop = wallet.dpop(endpoint, Some(token), AS_IS).await;
                let request = world.http.post(wallet.at(endpoint)).header("Authorization", format!("DPoP {token}")).header("DPoP", dpop);
                request.header("content-type", "application/jwt").body(body).send().await.unwrap()
            }
        };
        let kid = |kid: &Value| json!({ "kid": kid }).as_object().unwrap().clone();
        let seal = |body: &Value| jwe::ecdh_es_compact(body.to_string().as_bytes(), &ours, "A128GCM", &kid(&ours["kid"])).unwrap();
        let refused = |response: reqwest::Response, expected: &'static str| async move {
            assert_eq!(response.status(), 400);
            assert_eq!(response.json::<Value>().await.unwrap()["error"], expected);
        };

        // What was asked for in the open could have been changed on the way
        let open = wallet.post("credential", &token, AS_IS, &request("identity", wallet.proof(AS_IS).await, Some(&encryption))).await;
        assert_eq!(error(&open), (400, "invalid_encryption_parameters"));
        let plain = request("identity", wallet.proof(AS_IS).await, None);
        if required {
            assert_eq!(error(&wallet.post("credential", &token, AS_IS, &plain).await), (400, "invalid_encryption_parameters"));
            refused(send("credential", seal(&plain)).await, "invalid_encryption_parameters").await;
        }
        let edits: [fn(&mut Value); 6] = [
            |e| e["enc"] = json!("A128CBC-HS256"),
            |e| e["jwk"]["alg"] = json!("RSA-OAEP"),
            |e| e["jwk"]["x"] = json!("AQ"),
            |e| e["jwk"]["d"] = json!("AQ"),
            |e| e["jwk"]["use"] = json!("sig"),
            |e| *e = json!("yes"),
        ];
        for edit in edits {
            let mut wrong = encryption.clone();
            edit(&mut wrong);
            let request = request("identity", wallet.proof(AS_IS).await, Some(&wrong));
            refused(send("credential", seal(&request)).await, "invalid_encryption_parameters").await;
        }
        // It would take compression, but gets none
        let mut compressible = encryption.clone();
        compressible["zip"] = json!("DEF");
        let good = request("identity", wallet.proof(AS_IS).await, Some(&compressible));
        let text = good.to_string();
        let elsewhere = P256KeyPair::generate().public().to_jwk();
        let mut zipped = kid(&ours["kid"]);
        zipped.insert("zip".into(), json!("DEF"));
        for wrong in [
            text.clone(),
            jwe::ecdh_es_compact(text.as_bytes(), &elsewhere, "A128GCM", &Default::default()).unwrap(),
            jwe::ecdh_es_compact(text.as_bytes(), &ours, "A128GCM", &kid(&json!("old"))).unwrap(),
            jwe::ecdh_es_compact(text.as_bytes(), &ours, "A128GCM", &zipped).unwrap(),
        ] {
            refused(send("credential", wrong).await, "invalid_encryption_parameters").await;
        }
        refused(send("credential", jwe::ecdh_es_compact(b"[]", &ours, "A128GCM", &Default::default()).unwrap()).await, "invalid_credential_request").await;
        assert_eq!(world.state(&offer.session.id).await, SessionState::Offered);

        let opened = |response: reqwest::Response, status: u16| {
            let key = &key;
            async move {
                assert_eq!((response.status().as_u16(), response.headers()["content-type"].to_str().unwrap()), (status, "application/jwt"));
                let body = response.text().await.unwrap();
                let header = owt_didcomm::encoding::b64url_decode(body.split('.').next().unwrap()).unwrap();
                let header: Value = serde_json::from_slice(&header).unwrap();
                assert_eq!((header["kid"].as_str(), header["enc"].as_str()), (Some("mine"), Some("A256GCM")));
                serde_json::from_slice::<Value>(&key.decrypt(&body).unwrap()).unwrap()
            }
        };
        let body = opened(send("credential", seal(&good)).await, 200).await;
        place(&body["credentials"][0]["credential"]);
        // Also when it is deferred, and when it comes
        let deferred = opened(send("credential", seal(&request("diploma", wallet.proof(AS_IS).await, Some(&encryption)))).await, 202).await;
        let poll = json!({ "transaction_id": deferred["transaction_id"], "credential_response_encryption": encryption });
        assert_eq!(opened(send("deferred_credential", seal(&poll)).await, 202).await["transaction_id"], deferred["transaction_id"]);
        world.issuer.provide(&offer.session.id, "diploma", diploma(None).claims.unwrap()).await.unwrap();
        let body = opened(send("deferred_credential", seal(&poll)).await, 200).await;
        assert!(body["credentials"][0]["credential"]["proof"].is_object());
        assert_eq!(world.state(&offer.session.id).await, SessionState::Issued);
    }
}

// --- A wallet over DIDComm that does as it is told -----------------------------------------------------------------

/// Hands the test the Issue Credential messages that come in.
struct Messages(mpsc::UnboundedSender<Message>);

#[async_trait]
impl Protocol for Messages {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/issue-credential/2.0"]
    }
    async fn handle(&self, _: &Agent, inbound: &Inbound) -> owt_agent::Result<Outcome> {
        self.0.send(inbound.message.clone()).unwrap();
        Ok(Outcome::Done)
    }
}

struct Peer {
    agent: Agent,
    connection: String,
    theirs: String,
    messages: mpsc::UnboundedReceiver<Message>,
}

impl Peer {
    async fn new(world: &World) -> Self {
        let agent = Agent::new(AgentConfig::default()).unwrap();
        agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (tx, messages) = mpsc::unbounded_channel();
        agent.register(Arc::new(Messages(tx)));
        let before: Vec<String> = world.agent.connections().await.unwrap().into_iter().map(|c| c.id).collect();
        let invitation = world.agent.create_invitation(None, None, false).await.unwrap();
        let connection = agent.accept_invitation(&invitation.url).await.unwrap().id;
        let theirs = world.agent.connections().await.unwrap().into_iter().find(|c| !before.contains(&c.id)).unwrap().id;
        Self { agent, connection, theirs, messages }
    }

    async fn next(&mut self) -> Message {
        tokio::time::timeout(TIMEOUT, self.messages.recv()).await.expect("no message").unwrap()
    }

    async fn answer(&mut self, request: Message) -> Message {
        self.agent.send(&self.connection, request).await.unwrap();
        self.next().await
    }
}

fn attachment(message: &Message) -> Value {
    message.attachments.as_ref().unwrap()[0].json_data().unwrap()
}

/// A request for an SD-JWT VC, bound to `key`.
fn bound_request(offer: &Message, key: &SigningKey, edit: Edit) -> Message {
    let nonce = attachment(offer)["binding_method"]["didcomm_signed_attachment"]["nonce"].clone();
    let (mut header, mut payload) = (json!({ "alg": key.alg(), "jwk": key.public().to_jwk() }), json!({ "nonce": nonce }));
    edit(&mut header, &mut payload);
    let (header, payload) = (b64url_encode(header.to_string()), b64url_encode(payload.to_string()));
    let signature = b64url_encode(key.sign(format!("{header}.{payload}").as_bytes()));
    let mut proof = Attachment::json("proof", Value::Null);
    proof.data = json!({ "base64": payload, "jws": { "protected": header, "signature": signature } });
    let mut request = Attachment::json("request", json!({ "binding_proof": { "didcomm_signed_attachment": { "attachment_id": "proof" } } }));
    request.format = Some(FORMAT_SD_JWT_REQUEST.into());
    Message::new(ISSUE_CREDENTIAL_REQUEST, json!({})).thid(offer.thread_id()).attach(request).attach(proof)
}

#[tokio::test]
async fn didcomm_requests_must_answer_the_offer() {
    let world = World::new().await;
    let mut peer = Peer::new(&world).await;
    let key = SigningKey::from(P256KeyPair::generate());
    let edits: [Edit; 4] = [
        |_, payload| payload["nonce"] = json!("other"),
        |header, _| header["jwk"] = P256KeyPair::generate().public().to_jwk(),
        |header, _| drop(header.as_object_mut().unwrap().remove("jwk")),
        |header, _| header["alg"] = json!("none"),
    ];
    for edit in edits {
        let session = world.issuer.offer_by_didcomm(&peer.theirs, identity(), None).await.unwrap();
        let offer = peer.next().await;
        assert_eq!(peer.answer(bound_request(&offer, &key, edit)).await.type_, ISSUE_CREDENTIAL_PROBLEM_REPORT);
        assert!(matches!(world.state(&session.id).await, SessionState::Failed { .. }));
        assert_eq!(peer.answer(bound_request(&offer, &key, AS_IS)).await.type_, ISSUE_CREDENTIAL_PROBLEM_REPORT, "one try");
    }

    // On the connection it was offered on, and once
    let session = world.issuer.offer_by_didcomm(&peer.theirs, identity(), None).await.unwrap();
    let offer = peer.next().await;
    let mut stranger = Peer::new(&world).await;
    assert_eq!(stranger.answer(bound_request(&offer, &key, AS_IS)).await.type_, ISSUE_CREDENTIAL_PROBLEM_REPORT);
    let issued = peer.answer(bound_request(&offer, &key, AS_IS)).await;
    let vc = SdJwt::parse(attachment(&issued)["credential"].as_str().unwrap()).unwrap().verify_with(&LocalResolver, &[], now_seconds()).unwrap();
    assert_eq!(vc.claims["cnf"], json!({ "jwk": key.public().to_jwk() }));
    peer.agent.send(&peer.connection, bound_request(&offer, &SigningKey::from(P256KeyPair::generate()), AS_IS)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(peer.messages.try_recv().is_err(), "issued twice");
    assert_eq!(world.issuer.session(&session.id).await.unwrap().issuances.len(), 1);

    // JSON-LD: exactly what was offered
    let session = world.issuer.offer_by_didcomm(&peer.theirs, diploma(None), None).await.unwrap();
    let offer = peer.next().await;
    let mut detail = attachment(&offer);
    detail["credential"]["credentialSubject"]["degree"] = json!("PhD");
    let mut changed = Attachment::json("detail", detail);
    changed.format = Some(FORMAT_LD_DETAIL.into());
    let request = Message::new(ISSUE_CREDENTIAL_REQUEST, json!({})).thid(offer.thread_id()).attach(changed);
    assert_eq!(peer.answer(request).await.type_, ISSUE_CREDENTIAL_PROBLEM_REPORT);
    assert!(matches!(world.state(&session.id).await, SessionState::Failed { .. }));

    // Faults of ours are not told
    world.issuer.offer_by_didcomm(&peer.theirs, identity(), None).await.unwrap();
    let offer = peer.next().await;
    world.keys.down.store(true, Ordering::SeqCst);
    let refused = peer.answer(bound_request(&offer, &key, AS_IS)).await;
    assert!(refused.type_ == ISSUE_CREDENTIAL_PROBLEM_REPORT && !refused.body.to_string().contains("secret details"));
}

// --- Directly ------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn vc_jwts_are_issued_verified_and_revoked() {
    let world = World::new().await;
    let subject = Holder::did(&did_key_url(&Ed25519KeyPair::generate().public())).unwrap();
    let claims = json!({ "credentialSubject": { "level": 3 } });
    let issued = world.issuer.issue("badge", &claims, Some(&subject)).await.unwrap();
    let vc = w3c::verify_jwt_credential(issued.credential.as_str().unwrap(), &LocalResolver, now_seconds()).unwrap();
    assert_eq!((vc.issuer.as_str(), vc.subject_ids[0].as_str()), (world.p256.as_str(), subject.as_did().as_str()));
    assert!(vc.expires.is_some() && vc.credential["id"].as_str().unwrap().starts_with("urn:uuid:"));
    let status = || async {
        let mut all = vec![];
        for reference in owt_vc::status::ld_status(&vc.credential).unwrap() {
            let StatusReference::Bitstring { list, .. } = &reference else { panic!("{reference:?}") };
            let jwt = world.agent.http().get(world.hosts.locate(list).unwrap()).send().await.unwrap().text().await.unwrap();
            let verified = w3c::verify_jwt_credential(&jwt, &LocalResolver, now_seconds()).unwrap();
            all.push(owt_vc::status::read_bitstring_status(&verified, &reference, &vc.issuer).unwrap());
        }
        all
    };
    assert_eq!(status().await, [Status::Valid, Status::Valid]);
    world.issuer.set_status(&issued.issuance.id, State::Suspended).await.unwrap();
    assert_eq!(status().await, [Status::Valid, Status::Suspended]);
    world.issuer.set_status(&issued.issuance.id, State::Revoked).await.unwrap();
    assert_eq!(status().await, [Status::Revoked, Status::Valid]);

    // Another key, or a claim changed
    let [header, body, signature] = issued.credential.as_str().unwrap().split('.').collect::<Vec<_>>()[..] else { panic!() };
    let mut other = vc.credential.clone();
    other["credentialSubject"]["level"] = json!(4);
    assert!(w3c::verify_jwt_credential(&format!("{header}.{}.{signature}", b64url_encode(other.to_string())), &LocalResolver, now_seconds()).is_err());
    let forger = SigningKey::from(P256KeyPair::generate());
    let header = json!({ "typ": "vc+jwt", "kid": did_key_url(&forger.public()) });
    let forged = sign_jwt_with(header.as_object().unwrap(), &vc.credential, &forger).unwrap();
    assert!(w3c::verify_jwt_credential(&forged, &LocalResolver, now_seconds()).is_err());
    let _ = body;
}

#[tokio::test]
async fn claims_that_are_ours_to_set_are_refused() {
    let world = World::new().await;
    for (kind, claims) in [
        ("identity", json!({ "iss": "did:example:other" })),
        ("identity", json!({ "status": {} })),
        ("identity", json!({ "cnf": {} })),
        ("identity", json!({ "address": { "_sd": [] } })),
        ("identity", json!({ "list": [{ "...": "x" }] })),
        ("identity", json!({ "exp": "tomorrow" })),
        ("identity", json!("Ann")),
        ("diploma", json!({ "credentialSubject": {}, "proof": {} })),
        ("diploma", json!({ "credentialSubject": {}, "credentialStatus": {} })),
        ("diploma", json!({ "credentialSubject": {}, "issuer": "did:example:other" })),
        ("diploma", json!({ "credentialSubject": {}, "type": ["VerifiableCredential"] })),
        ("diploma", json!({ "credentialSubject": {}, "validFrom": "2030-01-01T00:00:00Z", "validUntil": "2029-01-01T00:00:00Z" })),
        ("diploma", json!({})),
        // No context says what `degree` is
        ("diploma", json!({ "@context": [w3c::CREDENTIALS_V2_CONTEXT], "credentialSubject": { "degree": "MSc" } })),
        ("mdl", json!({ (NS): { "birth_date": "Tuesday" } })),
        ("mdl", json!({})),
        ("passport", json!({})),
    ] {
        let order = Order::new(kind, claims.clone());
        assert!(world.issuer.offer_by_openid(vec![order], OpenIdOptions::default()).await.is_err(), "{kind} {claims}");
    }
    assert!(world.issuer.offer_by_openid(vec![identity(), identity()], OpenIdOptions::default()).await.is_err());
    assert!(world.issuer.offer_by_openid(vec![], OpenIdOptions::default()).await.is_err());
    assert!(world.issuer.issue("mdl", &mdl().claims.unwrap(), None).await.is_err(), "an mdoc needs a holder");
}

#[tokio::test]
async fn kinds_and_signers_must_fit() {
    let key = SigningKey::from(P256KeyPair::generate());
    let certified = || P256KeyPair::from_pem(&file("signer.key")).unwrap();
    let kid = did_key_url(&key.public());
    let chain = || vec![Certificate::parse(&file("signer.pem")).unwrap()];
    let sd_jwt = || Format::SdJwt { vct: VCT.into(), disclosable: Disclosable::All };
    let ld = |proof_type: &str| Format::JsonLd { contexts: vocabulary(), types: vec![], proof_type: proof_type.into() };
    let new = |kind: CredentialKind| {
        let keys = LocalKeys::new().with("key", key.clone()).with("certified", certified());
        async move { Issuer::new(&Agent::new(AgentConfig::default()).unwrap(), IssuerConfig::new(keys, vec![kind])).await.map(drop) }
    };
    new(CredentialKind::new("a", sd_jwt(), Signer::did(&kid, "key"))).await.unwrap();
    new(CredentialKind::new("a", ld("ecdsa-rdfc-2019"), Signer::did(&kid, "key"))).await.unwrap();
    for (what, kind) in [
        ("two words", CredentialKind::new("a b", sd_jwt(), Signer::did(&kid, "key"))),
        ("another key's DID", CredentialKind::new("a", sd_jwt(), Signer::did(&kid, "certified"))),
        ("a DID, not a DID URL", CredentialKind::new("a", sd_jwt(), Signer::did(did_key(&key.public()), "key"))),
        ("another key's certificate", CredentialKind::new("a", sd_jwt(), Signer::certificate(chain(), "key"))),
        ("a CA's certificate", CredentialKind::new("a", sd_jwt(), Signer::certificate(vec![ca()], "certified"))),
        ("a name not in the certificate", CredentialKind::new("a", sd_jwt(), Signer::certificate(chain(), "certified").known_as("https://other.example"))),
        ("no such key", CredentialKind::new("a", sd_jwt(), Signer::did(&kid, "lost"))),
        ("an mdoc by a DID", CredentialKind::new("a", Format::mdoc(MDL), Signer::did(&kid, "key"))),
        ("JSON-LD by a certificate", CredentialKind::new("a", ld("ecdsa-rdfc-2019"), Signer::certificate(chain(), "certified"))),
        ("an Ed25519 proof with P-256", CredentialKind::new("a", ld("Ed25519Signature2020"), Signer::did(&kid, "key"))),
        ("status without lists", CredentialKind::new("a", sd_jwt(), Signer::did(&kid, "key")).status(StatusPolicy::Revocable)),
    ] {
        assert!(new(kind).await.is_err(), "{what}");
    }
}

// --- Status lists --------------------------------------------------------------------------------------------------

type Published = HashMap<String, (Vec<u8>, u64)>;

/// Where a test publishes: it can be out of order, or put back what was there before.
#[derive(Clone, Default)]
struct Bucket {
    lists: Arc<Mutex<Published>>,
    down: Arc<AtomicBool>,
}

#[async_trait]
impl ListPublisher for Bucket {
    async fn published(&self, name: &str) -> owt_agent::Result<Option<(Vec<u8>, u64)>> {
        Ok(self.lists.lock().unwrap().get(name).cloned())
    }
    async fn publish(&self, name: &str, list: SignedList, over: Option<u64>) -> owt_agent::Result<()> {
        if self.down.load(Ordering::SeqCst) {
            return Err(AgentError::Io(std::io::Error::other("no such bucket")));
        }
        assert_eq!((list.content_type.as_str(), list.max_age), ("application/statuslist+jwt", 300));
        let mut lists = self.lists.lock().unwrap();
        if lists.get(name).map(|(_, version)| *version) != over {
            return Err(AgentError::Conflict);
        }
        lists.insert(name.into(), (list.body, over.unwrap_or(0) + 1));
        Ok(())
    }
}

fn place(credential: &Value) -> (String, u64) {
    let vc = SdJwt::parse(credential.as_str().unwrap()).unwrap().verify_with(&LocalResolver, &[ca()], now_seconds()).unwrap();
    let Some(StatusReference::Token { uri, index }) = sd_jwt_status(&vc.claims).unwrap() else { panic!("no status") };
    (uri, index)
}

#[tokio::test]
async fn entries_are_given_out_once_and_in_no_telling_order() {
    let world = World::new().await;
    let ann = json!({ "given_name": "Ann" });
    let issue = || world.issuer.issue("identity", &ann, None);
    let mut places = vec![];
    for _ in 0..20 {
        let (a, b) = tokio::join!(issue(), issue());
        places.extend([place(&a.unwrap().credential), place(&b.unwrap().credential)]);
        world.keys.down.store(true, Ordering::SeqCst);
        assert!(issue().await.is_err());
        world.keys.down.store(false, Ordering::SeqCst);
    }
    assert_eq!(places.iter().map(|(uri, _)| uri).collect::<HashSet<_>>().len(), 1);
    let indexes: Vec<u64> = places.iter().map(|(_, index)| *index).collect();
    assert_eq!(indexes.iter().collect::<HashSet<_>>().len(), 40);
    assert!(indexes.iter().all(|index| *index < MIN_LIST_SIZE.into()));
    assert!(!indexes.is_sorted() && indexes.iter().max().unwrap() - indexes.iter().min().unwrap() > 10_000, "{indexes:?}");

    // What failed to be signed used up nothing
    let list = world.agent.storage().find("status-list", &Tags::new()).await.unwrap().remove(0);
    assert_eq!(list.value["taken"], 40);

    // Two processes with the same storage
    let world = &world;
    let kinds = |world: &World| vec![CredentialKind::new("identity", Format::SdJwt { vct: VCT.into(), disclosable: Disclosable::All }, Signer::did(format!("{0}#{1}", world.p256, world.p256.trim_start_matches("did:key:")), "p256")).status(StatusPolicy::Suspendable)];
    let mut config = IssuerConfig::new(world.keys.clone(), kinds(world));
    config.lists = Some(ListConfig::new("https://status.example/lists"));
    let other = Issuer::new(&world.agent, config).await.unwrap();
    let claims = json!({});
    for _ in 0..10 {
        let (a, b, c) = tokio::join!(world.issuer.issue("identity", &claims, None), other.issue("identity", &claims, None), other.issue("identity", &claims, None));
        places.extend([place(&a.unwrap().credential), place(&b.unwrap().credential), place(&c.unwrap().credential)]);
    }
    assert_eq!(places.iter().collect::<HashSet<_>>().len(), 70);
}

/// ISO/IEC 18013-5 has the lists of mdocs as CWTs. What was published for them as a JWT, before that was so, stays one.
#[tokio::test]
async fn the_lists_of_mdocs_are_cwts() {
    let world = World::new().await;
    let holder = Holder::key(P256KeyPair::generate().public());
    let issue = || async { world.issuer.issue("mdl", &mdl().claims.unwrap(), Some(&holder)).await.unwrap().issuance };
    let issued = issue().await;
    let storage = world.agent.storage();
    let list = storage.find("status-list", &Tags::new()).await.unwrap().remove(0);
    let uri = format!("https://status.example/lists/{}", list.id);
    let get = || async { world.http.get(world.hosts.locate(&uri).unwrap()).send().await.unwrap() };
    let signer = [Certificate::parse(&file("signer.pem")).unwrap().to_base64()];
    let revoked = |body: &[u8]| {
        let list = verify_mdoc_list(body, &uri, &signer, &[ca()], now_seconds()).unwrap();
        (0..MIN_LIST_SIZE.into()).filter(|index| list.status(*index).unwrap() == Status::Revoked).count()
    };
    let published = get().await;
    assert_eq!(published.headers()["content-type"], "application/statuslist+cwt");
    let body = published.bytes().await.unwrap();
    assert!(!body.starts_with(b"ey") && revoked(&body) == 0);
    world.issuer.set_status(&issued.id, State::Revoked).await.unwrap();
    assert_eq!(revoked(&get().await.bytes().await.unwrap()), 1);

    // As if it was made before
    let mut old = storage.get("status-list", &list.id).await.unwrap().unwrap();
    (old.value["form"], old.value["kind"]) = (json!("jwt"), json!("token"));
    old.tags = old.tags.into_iter().map(|(name, value)| (name, value.replace("TokenRevocation Cwt", "Token Jwt"))).collect();
    let published = storage.get("published-status-list", &list.id).await.unwrap().unwrap();
    storage.commit(vec![Write::Put(old), Write::Delete { kind: published.kind, id: published.id, version: published.version }]).await.unwrap();
    let other = issue().await;
    assert_eq!(storage.find("status-list", &Tags::new()).await.unwrap().len(), 2, "new ones get a list of their own");
    world.issuer.set_status(&other.id, State::Revoked).await.unwrap();
    let mut publication = storage.get("status-list-publication", &list.id).await.unwrap().unwrap();
    publication.value["signed_at"] = json!(0);
    storage.commit(vec![Write::Put(publication)]).await.unwrap();
    assert_eq!(world.issuer.refresh_lists().await.unwrap(), 1);
    let published = get().await;
    assert_eq!(published.headers()["content-type"], "application/statuslist+jwt");
    assert_eq!(revoked(&published.bytes().await.unwrap()), 1);
}

#[tokio::test]
async fn a_new_list_is_ready_before_the_last_is_full() {
    let world = World::new().await;
    let issue = || async { place(&world.issuer.issue("identity", &json!({}), None).await.unwrap().credential) };
    let first = issue().await.0;
    let set_taken = |taken: u32| {
        let storage = world.agent.storage();
        async move {
            let mut list = storage.find("status-list", &Tags::new()).await.unwrap().remove(0);
            list.value["taken"] = json!(taken);
            storage.commit(vec![Write::Put(list)]).await.unwrap();
        }
    };
    assert_eq!(world.issuer.refresh_lists().await.unwrap(), 0);
    set_taken(MIN_LIST_SIZE / 5 * 4 + 2).await;
    assert_eq!(world.issuer.refresh_lists().await.unwrap(), 1);
    assert_eq!(world.issuer.refresh_lists().await.unwrap(), 0, "one is enough");
    set_taken(MIN_LIST_SIZE - 1).await;
    assert_eq!(issue().await.0, first, "the last entry");
    assert_ne!(issue().await.0, first);
}

#[tokio::test]
async fn a_change_that_could_not_be_published_is_made_up_for() {
    let bucket = Bucket::default();
    let publisher = Arc::new(bucket.clone());
    let world = World::with(move |config| config.lists.as_mut().unwrap().publisher = Some(publisher)).await;
    let issued = world.issuer.issue("identity", &json!({}), None).await.unwrap();
    let (uri, index) = place(&issued.credential);
    let name = uri.rsplit('/').next().unwrap().to_string();
    let read = || {
        let body = bucket.lists.lock().unwrap()[&name].0.clone();
        verify_list_for(&body, &uri, &world.p256, &[], &LocalResolver, &[], now_seconds()).unwrap().status(index).unwrap()
    };
    let old = bucket.lists.lock().unwrap()[&name].0.clone();

    bucket.down.store(true, Ordering::SeqCst);
    assert!(world.issuer.set_status(&issued.issuance.id, State::Revoked).await.is_err());
    assert_eq!(world.issuer.issuance(&issued.issuance.id).await.unwrap().state, Some(State::Revoked), "it is recorded");
    assert!(world.issuer.refresh_lists().await.is_err());
    bucket.down.store(false, Ordering::SeqCst);
    assert_eq!((world.issuer.refresh_lists().await.unwrap(), read()), (1, Status::Revoked));
    assert_eq!(world.issuer.refresh_lists().await.unwrap(), 0);
    assert_ne!(bucket.lists.lock().unwrap()[&name].0, old);

    // The record is put back, from an old backup say: the list isn't
    let storage = world.agent.storage();
    let mut record = storage.get("issuance", &issued.issuance.id).await.unwrap().unwrap();
    record.value["state"] = json!("valid");
    record.tags.clear();
    storage.commit(vec![Write::Put(record)]).await.unwrap();
    let other = world.issuer.set_status(&issued.issuance.id, State::Suspended).await;
    assert!(other.is_err(), "{other:?}");
    assert_eq!(read(), Status::Revoked);
}

#[tokio::test]
async fn lists_are_signed_anew_before_they_expire() {
    let world = World::with(|config| {
        let lists = config.lists.as_mut().unwrap();
        (lists.ttl, lists.validity) = (Duration::from_secs(1), Duration::from_secs(4));
    })
    .await;
    let issued = world.issuer.issue("identity", &json!({}), None).await.unwrap();
    assert_eq!(world.issuer.refresh_lists().await.unwrap(), 0);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert_eq!(world.issuer.refresh_lists().await.unwrap(), 1);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(world.published(&issued.credential).await, Status::Valid);
}

#[tokio::test]
async fn revocations_at_once_are_all_published() {
    let world = World::new().await;
    let mut issued = vec![];
    for _ in 0..41 {
        issued.push(world.issuer.issue("identity", &json!({}), None).await.unwrap());
    }
    let kept = issued.pop().unwrap();
    let revoking: Vec<_> = issued
        .iter()
        .map(|issued| {
            let (issuer, id) = (world.issuer.clone(), issued.issuance.id.clone());
            tokio::spawn(async move { issuer.set_status(&id, State::Revoked).await })
        })
        .collect();
    for revoked in revoking {
        revoked.await.unwrap().unwrap();
    }
    for issued in &issued {
        assert_eq!(world.published(&issued.credential).await, Status::Revoked);
    }
    assert_eq!(world.published(&kept.credential).await, Status::Valid);
    assert_eq!(world.issuer.refresh_lists().await.unwrap(), 0);
}

#[tokio::test]
async fn a_did_web_must_still_have_the_key() {
    let key = SigningKey::from(P256KeyPair::generate());
    let other = P256KeyPair::generate();
    let document = |name: &str, key: Value, purpose: &str| {
        let did = format!("did:web:status.example:{name}");
        let method = json!({ "id": format!("{did}#key"), "type": "JsonWebKey2020", "controller": did, "publicKeyJwk": key });
        json!({ "@context": "https://www.w3.org/ns/did/v1", "id": did, "verificationMethod": [method], purpose: [format!("{did}#key")] })
    };
    let documents = [
        document("good", key.public().to_jwk(), "assertionMethod"),
        document("rotated", other.public().to_jwk(), "assertionMethod"),
        document("login", key.public().to_jwk(), "authentication"),
    ];
    let mut app = axum::Router::new();
    for (name, document) in ["good", "rotated", "login"].into_iter().zip(documents) {
        app = app.route(&format!("/{name}/did.json"), axum::routing::get(move || async move { axum::Json(document) }));
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hosts = Hosts::parse(&format!("status.example=http://localhost:{}", listener.local_addr().unwrap().port())).unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for (name, good) in [("good", true), ("rotated", false), ("login", false), ("missing", false)] {
        let signer = Signer::did(format!("did:web:status.example:{name}#key"), "key");
        let kind = CredentialKind::new("a", Format::SdJwt { vct: VCT.into(), disclosable: Disclosable::All }, signer);
        let agent = Agent::new(AgentConfig { hosts: hosts.clone(), ..Default::default() }).unwrap();
        let issuer = Issuer::new(&agent, IssuerConfig::new(LocalKeys::new().with("key", key.clone()), vec![kind])).await.unwrap();
        assert_eq!(issuer.issue("a", &json!({}), None).await.is_ok(), good, "{name}");
    }
}
