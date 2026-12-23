//! Interop with Utopia World's services: selective-disclosure credentials taken from, and shown to, a service made with
//! `utopia-didcomm-kit` (Credo and Digital Bazaar's JavaScript), over DIDComm v2.
//!
//! Each test starts `interop/utopia/src/service.mjs`. That needs Utopia World's repositories beside this one (or in
//! UTOPIA_DIR), with utopia-didcomm-kit built, and a MongoDB to write to:
//!
//!   docker run -d --rm --name owt-interop-mongo -p 127.0.0.1:27100:27017 mongo:8
//!
//! Without them the tests are skipped, unless OWT_REQUIRE_UTOPIA=1 makes that a failure. The mediated tests also use the
//! Credo mediator of `interop/credo`; OWT_UTOPIA_MEDIATOR (a mediator's invitation) runs one through that mediator too.

#[path = "common/saved.rs"]
mod saved;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use owt_holder::status::CredentialStatus;
use owt_holder::{
    Agent, AgentConfig, CredentialExchange, CredentialExchangeState, CredentialFormat, CredentialSummary, Hosts, ProofExchange,
    ProofExchangeState, ProofFormat,
};
use owt_vc::status::Status;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const CARD: &str = "https://citizens.utopia-world.dev/credentials/CitizenCard/v1";
const LAB: &str = "https://hospital.utopia-world.dev/credentials/LabResult/v1";
const REASON: &str = "Sign in to Test Office with Utopia ID. Only continue if your browser shows the code 4711.";

fn interop() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../interop")
}

/// A Node program that prints a line of JSON when it is ready.
struct Program {
    _child: Child,
    ready: Value,
    http: reqwest::Client,
}

impl Program {
    async fn start(mut command: Command) -> Result<Self, String> {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().map_err(|e| e.to_string())?;
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut errors = BufReader::new(child.stderr.take().unwrap()).lines();
        let ready = tokio::time::timeout(Duration::from_secs(60), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(v) = serde_json::from_str::<Value>(&line).ok().filter(|v| v["ready"] == json!(true)) {
                    return Some(v);
                }
            }
            None
        });
        let Ok(Some(ready)) = ready.await else {
            let mut said = String::new();
            while let Ok(Ok(Some(line))) = tokio::time::timeout(Duration::from_secs(1), errors.next_line()).await {
                said += &format!("{line}\n");
            }
            return Err(said);
        };
        tokio::spawn(async move { while let Ok(Some(_)) = errors.next_line().await {} });
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        Ok(Self { _child: child, ready, http: reqwest::Client::new() })
    }

    async fn call(&self, path: &str, body: Value) -> Value {
        let response = self.http.post(format!("{}{path}", self.ready["control"].as_str().unwrap())).json(&body).send().await.unwrap();
        let ok = response.status().is_success();
        let value: Value = response.json().await.unwrap_or_default();
        assert!(ok, "{path}: {value}");
        value
    }
}

struct Service(Program);

impl Service {
    async fn start() -> Option<Self> {
        let mut command = Command::new("node");
        command.arg("src/service.mjs").current_dir(interop().join("utopia"));
        match Program::start(command).await {
            Ok(program) => Some(Self(program)),
            Err(error) if std::env::var("OWT_REQUIRE_UTOPIA").as_deref() == Ok("1") => panic!("the utopia-didcomm-kit service did not start:\n{error}"),
            Err(_) => {
                eprintln!("SKIPPED: needs Utopia World's repositories and MongoDB (see the top of this file)");
                None
            }
        }
    }

    fn hosts(&self) -> Hosts {
        let url = self.0.ready["url"].as_str().unwrap();
        Hosts::parse(&format!("citizens.utopia-world.dev={url},hospital.utopia-world.dev={url}")).unwrap()
    }

    /// A wallet the service can reach directly.
    async fn wallet(&self) -> Agent {
        let agent = self.unreachable_wallet();
        agent.start_http_inbound(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
        agent
    }

    fn unreachable_wallet(&self) -> Agent {
        Agent::open(AgentConfig { hosts: self.hosts(), ..Default::default() }).unwrap()
    }

    /// Offer a credential and connect: the exchange as the wallet has it, and what the service said.
    async fn offered(&self, agent: &Agent, options: Value) -> (CredentialExchange, Value) {
        let before = agent.credential_exchanges().len();
        let offer = self.0.call("/offer", options).await;
        if let Some(url) = offer["invitationUrl"].as_str() {
            agent.accept_invitation(url).await.unwrap();
        }
        (eventually("an offer", agent, || agent.credential_exchanges().get(before).cloned()).await, offer)
    }

    /// Take a credential.
    async fn issued(&self, agent: &Agent, options: Value) -> (CredentialSummary, Value) {
        let (exchange, offer) = self.offered(agent, options).await;
        agent.accept_credential_offer(&exchange.id).await.unwrap();
        let exchange = finished(agent, &exchange.id).await;
        assert_eq!(exchange.state, CredentialExchangeState::Done, "{:?}", exchange.error);
        let credential = agent.credentials().into_iter().find(|c| Some(&c.id) == exchange.credential_id.as_ref()).unwrap();
        (credential, offer)
    }

    async fn requested(&self, agent: &Agent, query: Value, connection: Option<&Value>) -> (ProofExchange, Value) {
        let before = agent.proof_exchanges().len();
        let request = self.0.call("/request", json!({ "query": query, "connectionId": connection })).await;
        if let Some(url) = request["invitationUrl"].as_str() {
            agent.accept_invitation(url).await.unwrap();
        }
        (eventually("a request", agent, || agent.proof_exchanges().get(before).cloned()).await, request)
    }

    /// What the service made of an answer.
    async fn result(&self, request: &Value) -> Value {
        for _ in 0..200 {
            let result = self.0.call("/result", json!({ "id": request["id"] })).await;
            if result != json!({}) {
                return result;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the service had no answer");
    }

    async fn state(&self, offer: &Value, state: &str) -> Value {
        for _ in 0..200 {
            let states = self.0.call("/states", json!({ "id": offer["id"] })).await;
            if let Some(found) = states.as_array().unwrap().iter().find(|s| s["state"] == state) {
                return found.clone();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the exchange never got {state}");
    }
}

/// Wait for something, fetching from the wallet's mediator meanwhile if it has one that doesn't push.
async fn eventually<T>(what: &str, agent: &Agent, mut look: impl FnMut() -> Option<T>) -> T {
    for _ in 0..200 {
        if let Some(found) = look() {
            return found;
        }
        if agent.mediation().is_some() && !agent.live_delivery_connected() {
            agent.pickup().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out: {what}");
}

async fn finished(agent: &Agent, id: &str) -> CredentialExchange {
    eventually("the credential", agent, || {
        agent.credential_exchanges().into_iter().find(|e| e.id == id && !matches!(e.state, CredentialExchangeState::OfferReceived | CredentialExchangeState::RequestSent))
    })
    .await
}

async fn answered(agent: &Agent, id: &str) -> ProofExchange {
    eventually("the verifier's answer", agent, || {
        agent.proof_exchanges().into_iter().find(|e| e.id == id && !matches!(e.state, ProofExchangeState::RequestReceived | ProofExchangeState::PresentationSent))
    })
    .await
}

fn login(reveal: &[&str]) -> Value {
    let reveal: Vec<String> = reveal.iter().map(|n| format!("/credentialSubject/{n}")).collect();
    json!([{ "type": CARD, "reveal": reveal, "reason": REASON }])
}

/// A card taken, then shown: the preview says exactly what the service gets.
async fn card_and_login(service: &Service, agent: &Agent) {
    let (card, offer) = service.issued(agent, json!({})).await;
    assert_eq!((card.format, card.credential_type.as_str(), card.issuer.as_str()), (CredentialFormat::SdVc, "CitizenCardCredential", "did:web:citizens.utopia-world.dev"));
    assert_eq!(card.claims["family_name"], "Štarling");
    assert!(!card.claims.contains_key("id"));
    assert!(matches!(card.status, Some(CredentialStatus { status: Some(Status::Valid), error: None, .. })), "{:?}", card.status);
    let holder = agent.sd_holder_did().unwrap();
    assert_eq!(service.state(&offer, "issued").await["holder"], json!(holder));

    let (request, asked) = service.requested(agent, login(&["citizen_number", "given_name", "nickname"]), None).await;
    assert_eq!((request.format, &request.request["domain"]), (ProofFormat::SdVp, &json!("id.utopia-world.dev")));
    let preview = agent.proof_request_preview(&request.id, &BTreeMap::new()).unwrap();
    let shown = serde_json::to_value(&preview["00"]).unwrap();
    assert_eq!(shown["reason"], REASON);
    assert_eq!(shown["disclosed"], json!([[["credentialSubject", "citizen_number"], "UT-12345678"], [["credentialSubject", "given_name"], "Ada"]]));
    assert_eq!(shown["missing"], json!(["/credentialSubject/nickname"]));
    let always: Vec<&Value> = shown["always"].as_array().unwrap().iter().map(|entry| &entry[0]).collect();
    assert_eq!(json!(always), json!([["issuer"], ["validFrom"], ["validUntil"], ["credentialStatus"], ["credentialSubject", "id"]]));

    agent.accept_proof_request(&request.id, &BTreeMap::new()).await.unwrap();
    let result = service.result(&asked).await;
    assert_eq!(result["verified"]["verified"], json!(true), "{result}");
    assert_eq!((&result["holder"], &result["domain"]), (&json!(holder), &json!("id.utopia-world.dev")));
    let got = &result["presentation"]["verifiableCredential"];
    assert_eq!(got.as_array().unwrap().len(), 1);
    assert_eq!(got[0]["credentialSubject"], json!({ "id": holder, "citizen_number": "UT-12345678", "given_name": "Ada" }));
    let mut fields: Vec<&str> = got[0].as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort();
    assert_eq!(fields, ["@context", "credentialStatus", "credentialSubject", "issuer", "proof", "type", "validFrom", "validUntil"]);
    assert_eq!(answered(agent, &request.id).await.state, ProofExchangeState::Done);
}

#[tokio::test]
async fn takes_a_card_and_shows_what_is_asked() {
    let Some(service) = Service::start().await else { return };
    let agent = service.wallet().await;
    card_and_login(&service, &agent).await;
    saved::save("utopia", &agent);
}

/// As the hospital does it: the card is asked for, then a result is given to its holder on the same connection. Then
/// both are shown together.
#[tokio::test]
async fn a_result_for_the_holder_of_the_card() {
    let Some(service) = Service::start().await else { return };
    let agent = service.wallet().await;
    service.issued(&agent, json!({})).await;
    let (request, asked) = service.requested(&agent, login(&["citizen_number"]), None).await;
    agent.accept_proof_request(&request.id, &BTreeMap::new()).await.unwrap();
    let result = service.result(&asked).await;
    let (lab, _) = service.issued(&agent, json!({ "type": "lab", "connectionId": result["connectionId"], "holder": result["holder"] })).await;
    assert_eq!((lab.credential_type.as_str(), &lab.claims["low"]), ("LabResultCredential", &json!(11.8)));

    let query = json!([
        { "type": LAB, "reveal": ["/credentialSubject/low", "/credentialSubject/unit"], "reason": "To recommend food" },
        { "type": CARD, "reveal": [], "reason": "To see you are a citizen" },
    ]);
    let (request, asked) = service.requested(&agent, query, Some(&result["connectionId"])).await;
    agent.accept_proof_request(&request.id, &BTreeMap::new()).await.unwrap();
    let result = service.result(&asked).await;
    assert_eq!(result["verified"]["verified"], json!(true), "{result}");
    let holder = &result["holder"];
    assert_eq!(result["presentation"]["verifiableCredential"][0]["credentialSubject"], json!({ "id": holder, "low": 11.8, "unit": "°C" }));
    assert_eq!(result["presentation"]["verifiableCredential"][1]["credentialSubject"], json!({ "id": holder }));

    // Deleting one leaves the key the other is bound to
    agent.delete_credential(&lab.id).unwrap();
    let (request, asked) = service.requested(&agent, login(&["given_name"]), None).await;
    agent.accept_proof_request(&request.id, &BTreeMap::new()).await.unwrap();
    assert_eq!(service.result(&asked).await["verified"]["verified"], json!(true));
}

#[tokio::test]
async fn refuses_what_was_not_offered() {
    let Some(service) = Service::start().await else { return };
    let agent = service.wallet().await;
    for (tamper, why) in [
        ("altered", "not the one offered"),
        ("other", "not the one offered"),
        ("holder", "bound to another holder"),
        ("key", "proof"),
    ] {
        let (exchange, offer) = service.offered(&agent, json!({ "tamper": tamper })).await;
        agent.accept_credential_offer(&exchange.id).await.unwrap();
        let exchange = finished(&agent, &exchange.id).await;
        assert_eq!(exchange.state, CredentialExchangeState::Abandoned, "{tamper}");
        let error = exchange.error.unwrap();
        assert!(error.contains(why) || (tamper == "key" && error.contains("signature")), "{tamper}: {error}");
        assert!(agent.credentials().is_empty(), "{tamper}");
        service.state(&offer, "failed").await;
    }
}

#[tokio::test]
async fn declining_tells_nothing_about_the_wallet() {
    let Some(service) = Service::start().await else { return };
    let agent = service.wallet().await;
    let (exchange, offer) = service.offered(&agent, json!({})).await;
    agent.decline_credential_offer(&exchange.id, None).await.unwrap();
    service.state(&offer, "declined").await;
    assert!(agent.credentials().is_empty());

    // Without a card
    let (request, asked) = service.requested(&agent, login(&["given_name"]), None).await;
    let error = agent.accept_proof_request(&request.id, &BTreeMap::new()).await.unwrap_err().to_string();
    assert!(error.contains("no https://citizens.utopia-world.dev/credentials/CitizenCard/v1 in this wallet"), "{error}");
    agent.decline_proof_request(&request.id, None).await.unwrap();
    let without = service.result(&asked).await;
    // With one
    service.issued(&agent, json!({})).await;
    let (request, asked) = service.requested(&agent, login(&["given_name"]), None).await;
    agent.decline_proof_request(&request.id, None).await.unwrap();
    let with = service.result(&asked).await;
    let said = |r: &Value| (r["declined"].clone(), r["error"].clone());
    assert_eq!(said(&without), said(&with));
    assert_eq!(said(&with), (json!(true), Value::Null));
}

#[tokio::test]
async fn a_revoked_credential_is_not_offered_for_presentation() {
    let Some(service) = Service::start().await else { return };
    let agent = service.wallet().await;
    let (old, offer) = service.issued(&agent, json!({})).await;
    service.0.call("/revoke", json!({ "index": offer["index"] })).await;
    agent.forget_status_lists();
    let status = agent.check_credential_status(&old.id).await.unwrap().unwrap();
    assert_eq!((status.status, status.error), (Some(Status::Revoked), None));
    let (request, asked) = service.requested(&agent, login(&["given_name"]), None).await;
    assert!(agent.proof_request_preview(&request.id, &BTreeMap::new()).is_err());

    // A new card answers instead, and only it can be chosen
    let (new, _) = service.issued(&agent, json!({ "claims": { "given_name": "Grace" } })).await;
    assert!(agent.accept_proof_request(&request.id, &BTreeMap::from([("00".to_string(), old.id)])).await.is_err());
    agent.accept_proof_request(&request.id, &BTreeMap::from([("00".to_string(), new.id)])).await.unwrap();
    let result = service.result(&asked).await;
    assert_eq!(result["presentation"]["verifiableCredential"][0]["credentialSubject"]["given_name"], "Grace");
}

/// A wallet that can't be reached, behind the Credo mediator: fetching its messages, then having them pushed.
#[tokio::test]
async fn through_a_mediator() {
    let Some(service) = Service::start().await else { return };
    let mut command = Command::new(interop().join("credo/node_modules/.bin/tsx"));
    command.args(["src/peer.ts", "--mediator"]).current_dir(interop().join("credo"));
    let mediator = match Program::start(command).await {
        Ok(mediator) => mediator,
        Err(error) if std::env::var("OWT_REQUIRE_UTOPIA").as_deref() == Ok("1") => panic!("the Credo mediator did not start:\n{error}"),
        Err(_) => return eprintln!("SKIPPED: run `npm install` in interop/credo"),
    };
    let agent = service.unreachable_wallet();
    let invitation = mediator.call("/invitation", json!({ "reusable": true, "goalCode": "aries.vc.mediate" })).await;
    agent.connect_mediator(invitation["url"].as_str().unwrap()).await.unwrap();
    card_and_login(&service, &agent).await;
    agent.start_live_delivery().await.unwrap();
    assert!(agent.live_delivery_connected());
    card_and_login(&service, &agent).await;
}

/// Through a mediator that is already running: OWT_UTOPIA_MEDIATOR is its invitation for a wallet.
#[tokio::test]
async fn through_a_given_mediator() {
    let Ok(invitation) = std::env::var("OWT_UTOPIA_MEDIATOR") else {
        return eprintln!("SKIPPED: OWT_UTOPIA_MEDIATOR is not set");
    };
    let service = Service::start().await.expect("the service");
    let agent = service.unreachable_wallet();
    agent.connect_mediator(&invitation).await.unwrap();
    card_and_login(&service, &agent).await;
    agent.start_live_delivery().await.unwrap();
    card_and_login(&service, &agent).await;
}
