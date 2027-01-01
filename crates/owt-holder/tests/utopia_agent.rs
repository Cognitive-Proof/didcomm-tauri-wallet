//! An agent acts for the person on a website: the real Utopia Agent and the real video store of Utopia World, with the
//! office that issues Citizen Cards, its registry and the verifier. Only the model is missing: the test calls the agent's
//! tools as one would.
//!
//! Each test starts `tests/peer.ts` of the repository utopia-agent, beside this one (or in UTOPIA_DIR) as Utopia World's
//! other repositories are. It needs the MongoDBs that those repositories name. Without them the tests are skipped, unless
//! OWT_REQUIRE_UTOPIA=1 makes that a failure.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use owt_holder::{Agent, AgentConfig, AgentEvent, CredentialExchangeState, Hosts, ProofExchange, ProofExchangeState};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const SITE: &str = "films.utopia-world.dev";

struct World {
    _child: Child,
    ready: Value,
    http: reqwest::Client,
}

impl World {
    async fn start() -> Option<Arc<Self>> {
        let root = std::env::var("UTOPIA_DIR").map(PathBuf::from).unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."));
        let dir = root.join("utopia-agent");
        let skipped = |why: &str| {
            assert!(std::env::var("OWT_REQUIRE_UTOPIA").as_deref() != Ok("1"), "{why}");
            eprintln!("SKIPPED: {why}");
        };
        if !dir.join("node_modules/.bin/tsx").exists() {
            skipped("needs utopia-agent beside this repository, with its packages");
            return None;
        }
        let mut child = Command::new(dir.join("node_modules/.bin/tsx"))
            .arg("tests/peer.ts").current_dir(&dir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(false).spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(Duration::from_secs(60), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(v) = serde_json::from_str::<Value>(&line).ok().filter(|v| v["ready"] == true) {
                    return Some(v);
                }
            }
            None
        })
        .await;
        let Ok(Some(ready)) = ready else {
            skipped("utopia-agent's tests/peer.ts did not start");
            return None;
        };
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        Some(Arc::new(Self { _child: child, ready, http: reqwest::Client::new() }))
    }

    async fn call(&self, path: &str, body: Value) -> Value {
        let response = self.http.post(format!("{}{path}", self.ready["control"].as_str().unwrap())).json(&body).send().await.unwrap();
        let ok = response.status().is_success();
        let value: Value = response.json().await.unwrap_or_default();
        assert!(ok, "{path}: {value}");
        value
    }

    /// What the model gets from a tool.
    async fn tool(&self, name: &str, args: Value) -> String {
        self.call("/tool", json!({ "name": name, "args": args })).await["text"].as_str().unwrap().to_string()
    }

    /// The JSON that a site answered.
    async fn visit(&self, method: &str, path: &str, body: Option<Value>) -> Value {
        let mut args = json!({ "url": format!("https://{SITE}{path}"), "method": method });
        if let Some(body) = body {
            args["body"] = body;
        }
        let text = self.tool("visit_site", args).await;
        serde_json::from_str(text.split_once("---\n").unwrap_or_else(|| panic!("{text}")).1).unwrap_or_else(|_| panic!("{text}"))
    }

    async fn wallet(&self) -> (Agent, Arc<Mutex<Vec<String>>>) {
        let hosts: Vec<String> = self.ready["hosts"].as_object().unwrap().iter().map(|(host, url)| format!("{host}={}", url.as_str().unwrap())).collect();
        let agent = Agent::open(AgentConfig { hosts: Hosts::parse(&hosts.join(",")).unwrap(), ..Default::default() }).unwrap();
        agent.start_http_inbound(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
        let errors = Arc::new(Mutex::new(vec![]));
        let (mut events, kept) = (agent.subscribe(), errors.clone());
        tokio::spawn(async move {
            while let Ok(event) = events.recv().await {
                if std::env::var_os("SHOW_EVENTS").is_some() { eprintln!("EVENT {event:?}"); }
                if let AgentEvent::Error { error } = event {
                    kept.lock().unwrap().push(error);
                }
            }
        });
        (agent, errors)
    }
}

async fn eventually<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    for _ in 0..200 {
        if let Some(found) = look() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out: {what}");
}

/// Connect the agent, let it act, and chat once, so that the tools know whose conversation it is. Returns its connection.
async fn connected(world: &World, wallet: &Agent) -> String {
    let page = world.call("/connect", json!({})).await;
    wallet.accept_invitation(page["invitation"].as_str().unwrap()).await.unwrap();
    let asking = eventually("the agent", || wallet.agents().pop()).await;
    assert_eq!((asking.name.as_str(), asking.allowed), ("Utopia Agent", false));
    wallet.answer_agent(&asking.connection_id, true).await.unwrap();
    let heard = |text: &'static str| eventually(text, move || wallet.basic_messages(None).into_iter().find(|m| !m.sent && m.content.contains(text)));
    heard("Hello, I am Utopia Agent").await;
    wallet.send_basic_message(&asking.connection_id, "hi").await.unwrap();
    heard("You said: hi").await;
    asking.connection_id
}

async fn allow_site(world: &Arc<World>, wallet: &Agent) {
    let (w, visiting) = (world.clone(), SITE);
    let films = tokio::spawn(async move { w.visit("GET", "/agent/films", None).await });
    let question = eventually("the question about the site", || wallet.site_questions().pop()).await;
    assert_eq!(question.site, visiting);
    wallet.answer_site(&question.id, true).await.unwrap();
    assert_eq!(films.await.unwrap()["films"].as_array().unwrap().len(), 6);
}

/// Have the agent reserve a film, up to the store's question in the wallet.
async fn asked_to_agree(world: &World, wallet: &Agent, film: &str) -> (String, ProofExchange) {
    let before = wallet.proof_exchanges().len();
    let made = world.visit("POST", "/agent/reservations", Some(json!({ "film": film }))).await;
    let sent = world.tool("ask_my_person", json!({ "request": made["invitation"] })).await;
    assert!(sent.starts_with("Sent"), "{sent}");
    (made["id"].as_str().unwrap().to_string(), eventually("the store's question", || wallet.proof_exchanges().get(before).cloned()).await)
}

async fn until_state(world: &World, id: &str, state: &str) -> Value {
    let mut now = Value::Null;
    for _ in 0..100 {
        now = world.visit("GET", &format!("/agent/reservations/{id}"), None).await;
        if now["state"] == state {
            return now;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the reservation is not {state}: {now}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_film_is_reserved_and_given_back() {
    let Some(world) = World::start().await else { return };
    let (wallet, errors) = world.wallet().await;
    let agent = connected(&world, &wallet).await;
    allow_site(&world, &wallet).await;
    assert_eq!(wallet.agents()[0].sites, [SITE]);

    // The terms came by themselves. To agree to them is up to the person
    let (id, request) = asked_to_agree(&world, &wallet, "two-left-skis").await;
    assert_eq!((&request.request["query"][0]["accept"], &request.request["domain"]), (&json!(true), &json!(SITE)));
    let preview = eventually("the terms", || wallet.proof_request_preview(&request.id, &BTreeMap::new()).ok()).await;
    let shown: BTreeMap<String, Value> = preview["00"].disclosed.iter().map(|(path, value)| (json!(path.last()).as_str().unwrap().to_string(), value.clone())).collect();
    assert_eq!(shown["film"], "Two Left Skis", "{shown:?}");
    assert_eq!(shown["agent"], wallet.agents()[0].agent);
    assert_eq!(shown.len(), 8, "all of the terms are shown: {shown:?}");
    assert_ne!(world.visit("GET", &format!("/agent/reservations/{id}"), None).await["state"], "approved");
    wallet.accept_proof_request(&request.id, &BTreeMap::new()).await.unwrap();
    until_state(&world, &id, "approved").await;

    let reserved = world.visit("POST", &format!("/agent/reservations/{id}/reserve"), None).await;
    let receipt = eventually("the receipt", || wallet.credentials().into_iter().find(|c| c.claims.contains_key("pickup_code"))).await;
    assert_eq!(receipt.claims["pickup_code"], reserved["code"]);
    assert_eq!(wallet.credentials().len(), 2);

    // Taken back in the wallet
    let terms = wallet.credentials().into_iter().find(|c| c.claims.contains_key("withdraw_at")).unwrap();
    wallet.withdraw_agreement(&terms.id).await.unwrap();
    assert!(wallet.credentials().is_empty());
    until_state(&world, &id, "withdrawn").await;
    // The agent says so in the chat
    let said = format!("Your reservation of “Two Left Skis” at {SITE} has been revoked.");
    eventually("the agent's word that it is revoked", || wallet.basic_messages(Some(&agent)).into_iter().find(|m| m.content == said)).await;

    // A no is a no, and leaves nothing behind
    let (id, request) = asked_to_agree(&world, &wallet, "captain-biscuit").await;
    wallet.decline_proof_request(&request.id, None).await.unwrap();
    until_state(&world, &id, "declined").await;
    assert!(wallet.credentials().is_empty());

    // The agent is told when the person disconnects it, and can do nothing for them any more
    wallet.disconnect_agent(&agent).await.unwrap();
    assert!(wallet.agents().is_empty());
    for _ in 0..50 {
        if world.call("/me", json!({})).await["state"] == "ended" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(world.tool("visit_site", json!({ "url": format!("https://{SITE}/agent/films") })).await.starts_with("Not done"));
    assert_eq!(*errors.lock().unwrap(), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_film_for_adults_needs_the_card_too() {
    let Some(world) = World::start().await else { return };
    if world.ready["office"] != true {
        return eprintln!("SKIPPED: needs the repositories of the Citizenship Office");
    }
    let (wallet, _) = world.wallet().await;
    wallet.accept_invitation(world.call("/card", json!({ "birthDate": "1990-05-17" })).await["url"].as_str().unwrap()).await.unwrap();
    let offer = eventually("the card", || wallet.credential_exchanges().pop()).await;
    wallet.accept_credential_offer(&offer.id).await.unwrap();
    eventually("the card", || wallet.credentials().pop()).await;

    connected(&world, &wallet).await;
    allow_site(&world, &wallet).await;
    let (id, terms) = asked_to_agree(&world, &wallet, "doing-your-taxes").await;
    eventually("the terms", || wallet.proof_request_preview(&terms.id, &BTreeMap::new()).ok()).await;
    wallet.accept_proof_request(&terms.id, &BTreeMap::new()).await.unwrap();
    let card = eventually("the question for the card", || wallet.proof_exchanges().get(1).cloned()).await;
    let preview = wallet.proof_request_preview(&card.id, &BTreeMap::new()).unwrap();
    assert_eq!(serde_json::to_value(&preview["00"].disclosed).unwrap(), json!([[["credentialSubject", "birth_date"], "1990-05-17"]]));
    wallet.accept_proof_request(&card.id, &BTreeMap::new()).await.unwrap();
    until_state(&world, &id, "approved").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_an_agent_may_not_do() {
    let Some(world) = World::start().await else { return };
    let (wallet, errors) = world.wallet().await;
    let agent = connected(&world, &wallet).await;
    let connections = wallet.connections().len();
    let refused = |why: &'static str| {
        let errors = errors.clone();
        async move {
            eventually(why, || {
                let mut errors = errors.lock().unwrap();
                errors.iter().position(|e| e.contains(why)).map(|i| errors.remove(i))
            })
            .await;
        }
    };

    // A site the person didn't allow, even with an invitation that is good
    world.call("/pass-on", json!({ "how": "good", "film": "two-left-skis" })).await;
    refused("didn't let this agent deal with films.utopia-world.dev").await;
    allow_site(&world, &wallet).await;
    for (how, why) in [("other-agent", "to another agent"), ("altered", "didn't sign this invitation"), ("other-issuer", "didn't let this agent deal with citizens.utopia-world.dev")] {
        world.call("/pass-on", json!({ "how": how, "film": "two-left-skis" })).await;
        refused(why).await;
    }
    world.call("/say", json!({ "type": "request", "body": { "invitation": { "issuer": "did:web:films.utopia-world.dev" } } })).await;
    refused("not a site's invitation").await;
    // It can't say that it is somebody else, and keep what it was allowed
    assert_eq!(wallet.connections().len(), connections, "no site was contacted");
    assert!(wallet.approvals().is_empty() && wallet.credential_exchanges().is_empty());

    // Taken back: the agent is told, and has to ask again
    wallet.remove_agent_site(&agent, SITE).await.unwrap();
    for _ in 0..50 {
        if world.call("/me", json!({})).await["sites"] == json!([]) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    allow_site(&world, &wallet).await;

    world.call("/say", json!({ "type": "introduce", "body": { "name": "Your bank", "agent": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" } })).await;
    let now = eventually("the other agent", || wallet.agents().into_iter().find(|a| a.name == "Your bank")).await;
    assert_eq!((now.allowed, now.sites.len(), wallet.agents().len()), (false, 0, 1));
    assert!(wallet.credential_exchanges().iter().all(|e| e.state != CredentialExchangeState::Done));
    assert!(wallet.proof_exchanges().iter().all(|e| e.state == ProofExchangeState::RequestReceived));
}
