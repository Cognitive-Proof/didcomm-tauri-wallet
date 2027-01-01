//! Enrollment under an offer, against a stand-in CA in this process that can misbehave: what the person approves is what
//! the wallet takes, and nothing else. `cawg_interop.rs` runs it with a real CA.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use owt_agent::{AgentConfig as ServiceConfig, AgentEvent as ServiceEvent};
use owt_didcomm::did::web::{did_web_of, WebDid};
use owt_didcomm::{Attachment, Ed25519KeyPair, Message, X25519KeyPair};
use owt_holder::oid4vp::TrustUse;
use owt_holder::{Agent, AgentConfig, Enrollment, EnrollmentState, Hosts};
use rcgen::{BasicConstraints, CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const PIURI: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0";
const OFFER: &str = "https://ca.example/offers/verified-person";
const TERMS: &str = "Terms of a test";
const NAMES: [(&str, &str, [u64; 4]); 3] = [("commonName", "Zoë Specimen", [2, 5, 4, 3]), ("givenName", "Zoë", [2, 5, 4, 42]), ("surname", "Specimen", [2, 5, 4, 4])];

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn digest(value: &Value) -> String {
    b64(Sha256::digest(serde_json_canonicalizer::to_vec(value).unwrap()))
}

fn manifest() -> Value {
    let mut manifest: Value = serde_json::from_str(include_str!("fixtures/offers/verified-person.json")).unwrap();
    manifest["agreement"]["sha256"] = json!(b64(Sha256::digest(TERMS)));
    manifest
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = if content.len() < 128 { vec![content.len() as u8] } else { vec![0x82, (content.len() >> 8) as u8, content.len() as u8] };
    [vec![tag], length, content.to_vec()].concat()
}

/// A dotted OID's contents, with parts of up to 128 bits.
fn oid(dotted: &str) -> Vec<u8> {
    let parts: Vec<u128> = dotted.split('.').map(|p| p.parse().unwrap()).collect();
    let mut out = vec![];
    for part in std::iter::once(parts[0] * 40 + parts[1]).chain(parts[2..].iter().copied()) {
        let mut bytes = vec![(part & 0x7f) as u8];
        let mut rest = part >> 7;
        while rest > 0 {
            bytes.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        out.extend(bytes.into_iter().rev());
    }
    out
}

struct Ca {
    service: owt_agent::Agent,
    web: WebDid,
    key: Ed25519KeyPair,
    root: rcgen::Certificate,
    issuer: Issuer<'static, KeyPair>,
}

/// What goes in the certificate, for a test to change.
struct Leaf {
    names: Vec<(String, Vec<u64>)>,
    alternative_name: Option<String>,
    policies: Vec<String>,
    not_before: i64,
    not_after: i64,
    more: Vec<CustomExtension>,
}

fn at(seconds: i64) -> String {
    owt_vc::time::format_datetime(seconds)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

impl Ca {
    /// The proof as the specification has it, written apart from the wallet's own code.
    fn prove(&self, message: &mut Message) {
        let attachments: Map<String, Value> = message.attachments.iter().flatten().map(|a| (a.id.clone().unwrap(), json!(digest(&a.data)))).collect();
        let statement = json!({
            "type": format!("{PIURI}/proof"), "revision": 3,
            "message": {
                "id": message.id, "type": message.type_, "thid": message.thid, "from": message.from, "to": message.to,
                "created_time": message.created_time, "expires_time": message.expires_time,
            },
            "body_sha256": digest(&message.body), "attachments_sha256": attachments,
        });
        let header = b64(json!({ "alg": "EdDSA", "kid": self.web.authentication_kid() }).to_string());
        let payload = b64(serde_json_canonicalizer::to_vec(&statement).unwrap());
        let signature = b64(self.key.sign(format!("{header}.{payload}").as_bytes()));
        let mut proof = Attachment::json("ca-proof", statement);
        proof.data["jws"] = json!(format!("{header}..{signature}"));
        message.attachments.get_or_insert_with(Vec::new).push(proof);
    }

    fn leaf(&self, csr: &[u8], leaf: &Leaf) -> String {
        let names: Vec<u8> = leaf
            .names
            .iter()
            .flat_map(|(value, kind)| {
                let kind = oid(&kind.iter().map(u64::to_string).collect::<Vec<_>>().join("."));
                der(0x31, &der(0x30, &[der(0x06, &kind), der(0x0c, value.as_bytes())].concat()))
            })
            .collect();
        let alternative = match &leaf.alternative_name {
            Some(email) => der(0x81, email.as_bytes()),
            None => der(0xa4, &der(0x30, &names)),
        };
        let policies: Vec<u8> = leaf.policies.iter().flat_map(|p| der(0x30, &der(0x06, &oid(p)))).collect();
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        for (value, kind) in &leaf.names {
            params.distinguished_name.push(DnType::from_oid(kind), value.as_str());
        }
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 36])];
        params.custom_extensions = vec![
            CustomExtension::from_oid_content(&[2, 5, 29, 17], der(0x30, &alternative)),
            CustomExtension::from_oid_content(&[2, 5, 29, 32], der(0x30, &policies)),
        ];
        params.custom_extensions.extend(leaf.more.iter().cloned());
        let time = |seconds: i64| rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(seconds as u64);
        (params.not_before, params.not_after) = (time(leaf.not_before), time(leaf.not_after));
        // The key is where its algorithm is in the wallet's request
        let spki = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
        let start = csr.windows(spki.len()).position(|w| w == spki).unwrap();
        let key = WalletKey(csr[start + 12..start + 44].to_vec());
        params.signed_by(&key, &self.issuer).unwrap().pem() + &self.root.pem()
    }
}

struct WalletKey(Vec<u8>);

impl PublicKeyData for WalletKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

/// How this CA goes about it. By default, as it should.
type Change<T> = Box<dyn Fn(&mut T) + Send + Sync>;
struct Behaviour {
    challenge: Change<Message>,
    preview: Change<Message>,
    leaf: Change<Leaf>,
    /// Send another preview once the first is on the person's screen.
    another_preview: bool,
    /// Issue without waiting for the approval.
    hasty: bool,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self { challenge: Box::new(|_| {}), preview: Box::new(|_| {}), leaf: Box::new(|_| {}), another_preview: false, hasty: false }
    }
}

/// Everything of ours that came to the CA, in order.
type Received = tokio::sync::mpsc::UnboundedReceiver<Message>;

/// A wallet, and a CA at `https://ca.example` that takes one enrollment. Returns the invitation too.
async fn setup(how: Behaviour) -> (Agent, String, Received) {
    let (key, listener) = (Ed25519KeyPair::generate(), tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
    let address = listener.local_addr().unwrap();
    let web = WebDid { did: did_web_of("https://ca.example"), authentication: key.public(), key_agreement: X25519KeyPair::generate().public(), endpoints: vec![] };
    let mut document = web.document();
    document["service"] = json!([{ "id": "#ca", "type": "CawgCertificateAuthority", "serviceEndpoint": { "offers": [OFFER, "https://ca.example/offers/other", "https://other.example/offers/x"] } }]);
    let service = owt_agent::Agent::new(ServiceConfig { reports_unsupported: false, ..ServiceConfig::service(&format!("http://{address}/didcomm")) }).unwrap();
    let app = axum::Router::new()
        .route("/.well-known/did.json", axum::routing::get(move || async move { axum::Json(document) }))
        .route("/offers/verified-person", axum::routing::get(|| async { axum::Json(manifest()) }))
        .nest("/didcomm", service.router());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let signing = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut root = CertificateParams::default();
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = Ca { service: service.clone(), web, key, root: root.self_signed(&signing).unwrap(), issuer: Issuer::new(root, signing) };
    let wallet = Agent::open(AgentConfig { hosts: Hosts::parse(&format!("ca.example=http://{address}")).unwrap(), ..Default::default() }).unwrap();
    wallet.trust_certificate_for(&ca.root.pem(), &[TrustUse::Signing]).unwrap();
    let invitation = service.create_invitation(Some("A certificate"), Some("cawg.cert-enroll"), false).await.unwrap().url;
    let (send, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(serve(ca, service.subscribe(), how, send));
    (wallet, invitation, received)
}

async fn serve(ca: Ca, mut events: tokio::sync::broadcast::Receiver<ServiceEvent>, how: Behaviour, seen: tokio::sync::mpsc::UnboundedSender<Message>) {
    let mut request: Option<Message> = None;
    let start = now() - 300;
    while let Ok(event) = events.recv().await {
        let (connection, message) = match event {
            ServiceEvent::Unhandled { connection_id: Some(connection), message } => (connection, serde_json::from_value::<Message>(message).unwrap()),
            ServiceEvent::ProblemReport { connection_id: Some(connection), body } => (connection, Message::new("https://didcomm.org/report-problem/2.0/problem-report", body)),
            _ => continue,
        };
        let _ = seen.send(message.clone());
        let kind = message.type_.rsplit('/').next().unwrap().to_string();
        if kind == "request" {
            request = Some(message.clone());
        }
        let Some(first) = request.clone() else { continue };
        let send = async |kind: &str, body: Value, attachments: Vec<Attachment>, change: Option<&Change<Message>>| {
            let mut out = Message::new(format!("{PIURI}/{kind}"), body).thid(first.id.clone()).expires_time(first.expires_time.unwrap() - 60);
            let ours = ca.service.connection(&connection).await.unwrap();
            (out.from, out.to) = (Some(ours.our_did), Some(vec![ours.their_did]));
            out.attachments = (!attachments.is_empty()).then_some(attachments);
            if let Some(change) = change {
                change(&mut out);
                ca.prove(&mut out);
            }
            ca.service.send(&connection, out).await.unwrap();
        };
        let offer = first.body["offer"].clone();
        let planned = json!({
            "type": "individual", "subject": NAMES.map(|(kind, value, _)| json!({ "type": kind, "value": value })), "san": [{ "type": "directoryName" }],
            "eku": manifest()["certificate"]["eku"], "policies": manifest()["certificate"]["policies"], "not_before": at(start), "not_after": at(start + 86_400 * 30),
        });
        let preview = async |nonce: &str| {
            let agreement = &manifest()["agreement"];
            let body = json!({ "nonce": nonce, "offer": offer, "certificate": planned, "agreement": { "version": agreement["version"], "sha256": agreement["sha256"] } });
            send("preview", body, vec![Attachment::base64("agreement", TERMS.as_bytes())], Some(&how.preview)).await;
        };
        let issue = async || {
            let mut leaf = Leaf {
                names: NAMES.iter().map(|(_, value, kind)| (value.to_string(), kind.to_vec())).collect(),
                alternative_name: None,
                policies: serde_json::from_value(manifest()["certificate"]["policies"].clone()).unwrap(),
                not_before: start,
                not_after: start + 86_400 * 30,
                more: vec![],
            };
            (how.leaf)(&mut leaf);
            let csr = first.attachment("csr").unwrap().data["base64"].as_str().unwrap();
            let chain = ca.leaf(&base64::engine::general_purpose::STANDARD.decode(csr).unwrap(), &leaf);
            let serial = owt_vc::x509::parse_pem_chain(&chain).unwrap()[0].serial_hex().trim_start_matches('0').to_string();
            let body = json!({ "serial": serial, "not_after": at(leaf.not_after) });
            send("issue", body, vec![Attachment::base64("chain", chain.as_bytes())], None).await;
        };
        match kind.as_str() {
            "request" => {
                let body = json!({ "ca_did": ca.web.did, "nonce": "first", "method": "enrollment", "alg": ["EdDSA"], "offer": offer, "page": ["photo-id"] });
                send("challenge", body, vec![], Some(&how.challenge)).await;
            }
            "response" => {
                preview("second").await;
                if how.another_preview {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    preview("third").await;
                }
                if how.hasty {
                    issue().await;
                }
            }
            "approval" => issue().await,
            _ => {}
        }
    }
}

async fn wait_for(agent: &Agent, id: &str, state: EnrollmentState) -> Enrollment {
    for _ in 0..200 {
        let e = agent.enrollment(id).unwrap();
        if e.state == state {
            return e;
        }
        assert!(e.state != EnrollmentState::Failed, "enrollment failed: {:?}", e.error);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never reached {state:?}: {:?}", agent.enrollment(id).unwrap());
}

/// The next message of ours whose type ends so.
async fn next(received: &mut Received, kind: &str) -> Message {
    let found = async {
        loop {
            let message = received.recv().await.expect("the CA is there");
            if message.type_.ends_with(&format!("/{kind}")) {
                return message;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), found).await.unwrap_or_else(|_| panic!("no {kind} came"))
}

/// As far as the person's decision to go on with the CA.
async fn start(wallet: &Agent, invitation: &str) -> Enrollment {
    let offer = wallet.ca_offer(OFFER).await.unwrap();
    let e = wallet.enroll_with_offer(invitation, OFFER, &offer.reference.sha256).await.unwrap();
    let e = wait_for(wallet, &e.id, EnrollmentState::ApproveCa).await;
    assert_eq!(e.ca_host().as_deref(), Some("ca.example"));
    wallet.approve_enrollment_ca(&e.id).await.unwrap()
}

/// Up to the preview.
async fn previewed(wallet: &Agent, invitation: &str) -> Enrollment {
    let e = start(wallet, invitation).await;
    wait_for(wallet, &e.id, EnrollmentState::ApproveCertificate).await
}

fn sha256(e: &Enrollment) -> String {
    e.preview.as_ref().unwrap().sha256.clone()
}

/// The refusal that the CA hears of.
async fn assert_refused(wallet: &Agent, received: &mut Received, id: &str, code: &str, why: &str) {
    let e = wait_for(wallet, id, EnrollmentState::Failed).await;
    assert!(e.error.as_deref().unwrap().contains(why), "{:?}", e.error);
    assert!(e.certificate.is_none(), "it was kept");
    assert_eq!(next(received, "problem-report").await.body["code"], format!("e.p.msg.cawg-cert-enroll.{code}"), "{why}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_person_approves_the_certificate_and_gets_just_that() {
    let (wallet, invitation, mut received) = setup(Behaviour::default()).await;
    let found = wallet.ca_offers("https://ca.example/oob?_oob=x").await.unwrap();
    assert_eq!((found.ca_host.as_str(), found.offers.len(), found.unsupported.len()), ("ca.example", 1, 2));
    assert!(wallet.enroll_with_offer(&invitation, OFFER, "another version").await.unwrap_err().to_string().contains("changed"));

    let e = previewed(&wallet, &invitation).await;
    let request = next(&mut received, "request").await;
    assert_eq!(request.body["identifier"], json!(e.key_did()));
    assert_eq!(request.body["offer"], json!(found.offers[0].reference));
    assert_eq!(request.body["proofing"], json!(["enrollment"]));
    let shown = &e.public()["preview"];
    assert_eq!(shown["fields"][0], json!({ "name": "Name", "value": "Zoë Specimen" }));
    assert_eq!(shown["agreement"]["text"], TERMS);

    // Nothing is approved until the person says yes to what they saw
    assert!(wallet.approve_certificate(&e.id, "something else").await.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(next(&mut received, "response").await.body, json!({ "nonce": "first" }));
    assert!(received.try_recv().is_err(), "an approval that nobody gave");

    wallet.approve_certificate(&e.id, &sha256(&e)).await.unwrap();
    let approval = next(&mut received, "approval").await;
    assert_eq!(approval.body, json!({ "nonce": "second", "preview_sha256": sha256(&e) }));
    assert!(approval.attachment("proof").is_some());
    let e = wait_for(&wallet, &e.id, EnrollmentState::Issued).await;
    let certificate = e.certificate.clone().unwrap();
    assert_eq!((certificate.email.as_str(), e.name().as_str()), ("", "Zoë Specimen"));
    assert_eq!(next(&mut received, "ack").await.body, json!({ "serial": certificate.serial }));
    assert_eq!(e.principal(), e.key_did(), "a certificate without an email is named by its key");
    assert!(wallet.approve_certificate(&e.id, &sha256(&e)).await.is_err(), "once");
    let error = wallet.enroll_certificate(&invitation, "a@example.com", Some(&e.id)).await.unwrap_err();
    assert!(error.to_string().contains("can't be renewed"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_certificate_other_than_the_approved_one_is_refused() {
    let cases: Vec<(&str, Change<Leaf>)> = vec![
        ("it is for", Box::new(|l| l.names[2].0 = "Other".into())),
        ("it is for", Box::new(|l| l.names.swap(1, 2))),
        ("it is for", Box::new(|l| l.names.push(("Editor".into(), vec![2, 5, 4, 12])))),
        ("it is for", Box::new(|l| drop(l.names.pop()))),
        ("alternative name", Box::new(|l| l.alternative_name = Some("zoe@example.com".into()))),
        ("policies", Box::new(|l| drop(l.policies.pop()))),
        ("policies", Box::new(|l| l.policies.push("1.2.3".into()))),
        ("dates", Box::new(|l| l.not_after += 86_400)),
        ("dates", Box::new(|l| l.not_before -= 1)),
        ("extension 1.2.3.4", Box::new(|l| l.more.push(CustomExtension::from_oid_content(&[1, 2, 3, 4], vec![5, 0])))),
    ];
    let checks = cases.into_iter().map(|(why, leaf)| {
        tokio::spawn(async move {
            let (wallet, invitation, mut received) = setup(Behaviour { leaf, ..Default::default() }).await;
            let e = previewed(&wallet, &invitation).await;
            wallet.approve_certificate(&e.id, &sha256(&e)).await.unwrap();
            assert_refused(&wallet, &mut received, &e.id, "chain-mismatch", why).await;
        })
    });
    for check in checks.collect::<Vec<_>>() {
        check.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_taken_without_an_approval() {
    // Issued while the preview waits for the person
    let (wallet, invitation, mut received) = setup(Behaviour { hasty: true, ..Default::default() }).await;
    let e = start(&wallet, &invitation).await;
    assert_refused(&wallet, &mut received, &e.id, "unexpected-message", "you did not approve it").await;

    // The person says no
    let (wallet, invitation, mut received) = setup(Behaviour::default()).await;
    let e = previewed(&wallet, &invitation).await;
    wallet.decline_enrollment(&e.id, None).await.unwrap();
    next(&mut received, "decline").await;
    assert!(wallet.approve_certificate(&e.id, &sha256(&e)).await.is_err());
    assert_eq!(wallet.enrollment(&e.id).unwrap().state, EnrollmentState::Failed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_preview_needs_its_own_approval() {
    let (wallet, invitation, mut received) = setup(Behaviour { another_preview: true, ..Default::default() }).await;
    let mut e = previewed(&wallet, &invitation).await;
    for _ in 0..200 {
        if e.preview.as_ref().unwrap().nonce == "third" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        e = wallet.enrollment(&e.id).unwrap();
    }
    // The digest of the first is another one: it has another nonce
    assert!(wallet.approve_certificate(&e.id, &digest(&json!({ "nonce": "second" }))).await.unwrap_err().to_string().contains("another certificate"));
    wallet.approve_certificate(&e.id, &sha256(&e)).await.unwrap();
    assert_eq!(next(&mut received, "approval").await.body["nonce"], "third");
    wait_for(&wallet, &e.id, EnrollmentState::Issued).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ca_that_strays_from_the_offer_is_refused() {
    let challenges: Vec<(&str, &str, Change<Message>)> = vec![
        ("offer-changed", "another offer", Box::new(|m| m.body["offer"]["version"] = json!("2"))),
        ("offer-changed", "another offer", Box::new(|m| drop(m.body.as_object_mut().unwrap().remove("offer")))),
        ("offer-changed", "didn't make the checks", Box::new(|m| m.body["page"] = json!([]))),
        ("offer-changed", "didn't make the checks", Box::new(|m| drop(m.body.as_object_mut().unwrap().remove("page")))),
        ("unexpected-message", "email-code", Box::new(|m| m.body["method"] = json!("email-code"))),
    ];
    let previews: Vec<(&str, &str, Change<Message>)> = vec![
        ("preview-mismatch", "something else", Box::new(|m| m.body["certificate"]["subject"][0]["value"] = json!("Zoë Other"))),
        ("preview-mismatch", "agreement", Box::new(|m| m.attachments = Some(vec![Attachment::base64("agreement", b"Other terms")]))),
        ("preview-mismatch", "no agreement", Box::new(|m| m.attachments = None)),
        ("unexpected-message", "unknown field", Box::new(|m| m.body["note"] = json!("x"))),
    ];
    let mut checks = vec![];
    for (code, why, challenge) in challenges {
        checks.push(tokio::spawn(async move {
            let (wallet, invitation, mut received) = setup(Behaviour { challenge, ..Default::default() }).await;
            let sha256 = wallet.ca_offer(OFFER).await.unwrap().reference.sha256;
            let e = wallet.enroll_with_offer(&invitation, OFFER, &sha256).await.unwrap();
            assert_refused(&wallet, &mut received, &e.id, code, why).await;
        }));
    }
    for (code, why, preview) in previews {
        checks.push(tokio::spawn(async move {
            let (wallet, invitation, mut received) = setup(Behaviour { preview, ..Default::default() }).await;
            let e = start(&wallet, &invitation).await;
            assert_refused(&wallet, &mut received, &e.id, code, why).await;
        }));
    }
    for check in checks {
        check.await.unwrap();
    }
}
