//! Letting an agent sign, against the real Utopia Delegation Service: the `zcap` form of `delegate`.
//!
//! Needs the service's repository (OWT_DELEGATE_DIR, installed), whose stand-ins for the sign-in and the credential
//! verifier it runs with, the card service of `interop/utopia`, and a MongoDB (MONGODB_URI). Skipped without
//! OWT_DELEGATE_DIR.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use owt_holder::{Agent, AgentConfig, Attribution, Evidence, Hosts, RequesterCheck, Signoff, SignoffState, Unlock};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

/// A program that prints a line of JSON when it is ready, and is told what to do over HTTP.
struct Program {
    _child: Child,
    ready: Value,
    http: reqwest::Client,
}

impl Program {
    async fn start(mut command: Command) -> Self {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(true).spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(Duration::from_secs(60), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(v) = serde_json::from_str::<Value>(&line).ok().filter(|v| v["ready"] == true) {
                    return v;
                }
            }
            panic!("a program did not start");
        });
        let ready = ready.await.unwrap();
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        Self { _child: child, ready, http: reqwest::Client::new() }
    }

    async fn tell(&self, what: &str, body: Value) -> Value {
        let response = self.http.post(format!("{}/{what}", self.ready["control"].as_str().unwrap())).json(&body).send().await.unwrap();
        let (status, text) = (response.status(), response.text().await.unwrap());
        assert!(status.is_success(), "{what}: {text}");
        serde_json::from_str(&text).unwrap()
    }
}

async fn wait<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    for _ in 0..400 {
        if let Some(found) = look() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out: {what}");
}

struct World {
    service: Program,
    cards: Program,
    hosts: Hosts,
}

impl World {
    async fn new(port: u16) -> Option<Self> {
        let Ok(folder) = std::env::var("OWT_DELEGATE_DIR") else {
            eprintln!("SKIPPED: set OWT_DELEGATE_DIR to a checkout of utopia-delegate");
            return None;
        };
        let mongo = std::env::var("MONGODB_URI").unwrap_or_else(|_| "mongodb://127.0.0.1:27110".into());
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut service = Command::new("node");
        service.args(["--import", "tsx", "test/interop-service.ts"]).current_dir(root.join(folder)).env("PORT", port.to_string()).env("TEST_MONGODB_URI", &mongo);
        let mut cards = Command::new("node");
        cards.arg("src/service.mjs").current_dir(root.join("interop/utopia")).env("MONGODB_URI", &mongo);
        let (service, cards) = tokio::join!(Program::start(service), Program::start(cards));
        let url = |p: &Program| p.ready["url"].as_str().unwrap().to_string();
        let hosts = Hosts::parse(&format!("delegate.utopia-world.dev={},citizens.utopia-world.dev={}", url(&service), url(&cards))).unwrap();
        Some(Self { service, cards, hosts })
    }

    /// A wallet with a Citizen Card: the card's id, and the did:key it belongs to.
    async fn wallet(&self) -> (Agent, String, String) {
        self.wallet_in(None).await
    }

    fn open(&self, file: Option<PathBuf>) -> Agent {
        let unlock = file.is_some().then(|| Unlock::passphrase("correct horse battery staple"));
        Agent::open(AgentConfig { hosts: self.hosts.clone(), data_file: file, unlock, ..Default::default() }).unwrap()
    }

    async fn wallet_in(&self, file: Option<PathBuf>) -> (Agent, String, String) {
        let agent = self.open(file);
        agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let offer = self.cards.tell("offer", json!({})).await;
        agent.accept_invitation(offer["invitationUrl"].as_str().unwrap()).await.unwrap();
        let exchange = wait("a card is offered", || agent.credential_exchanges().first().cloned()).await;
        agent.accept_credential_offer(&exchange.id).await.unwrap();
        let card = wait("the card", || agent.credentials().first().map(|c| c.id.clone())).await;
        let holder = agent.credential_document(&card).unwrap()["credentialSubject"]["id"].as_str().unwrap().to_string();
        (agent, card, holder)
    }

    async fn asked(&self, agent: &Agent, draft: Value) -> (Signoff, String) {
        let invited = self.service.tell("invite", draft).await;
        let signoff = agent.accept_signoff_invitation(invited["invitation"].as_str().unwrap()).await.unwrap();
        (reached(agent, &signoff.id, SignoffState::RequestReceived).await, invited["id"].as_str().unwrap().to_string())
    }
}

async fn reached(agent: &Agent, id: &str, state: SignoffState) -> Signoff {
    wait(&format!("{state:?}"), || {
        let s = agent.signoff(id).unwrap();
        assert!(s.state != SignoffState::Failed || state == SignoffState::Failed, "{:?}", s.error);
        (s.state == state).then_some(s)
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_lets_an_agent_sign() {
    let Some(world) = World::new(4170).await else { return };
    let (agent, card, holder) = world.wallet().await;

    // What the person sees
    let (asked, _) = world.asked(&agent, json!({ "name": "Helper" })).await;
    assert_eq!(asked.requester, Some(RequesterCheck::Verified { host: "delegate.utopia-world.dev".into() }));
    assert_eq!(asked.blocker, None);
    let d = &asked.request.as_ref().unwrap()["delegation"];
    assert_eq!((&d["agent"], &d["delegate_name"]), (&world.service.ready["agent"], &json!("Helper")));
    let fresh = asked.public()["fresh_key"].as_str().unwrap().to_string();
    let [identity] = agent.grant_identities(&asked.id).unwrap().try_into().unwrap_or_else(|i| panic!("{i:?}"));
    assert_eq!((identity.kind, &identity.id, identity.default), ("card", &card, None));
    assert_eq!(identity.public.last().unwrap(), &("Key", holder.clone()));

    // A card needs a choice, and only this way asks for one
    let evidence = Evidence::Card(card.clone());
    assert!(agent.approve_grant(&asked.id, &evidence, None).await.unwrap_err().to_string().contains("choose"));
    assert!(agent.approve_signoff_with_card(&asked.id, &card).await.is_err());
    assert!(agent.approve_signoff(&asked.id, None).await.is_err());

    // Without a name: a key of its own, gone from the wallet, and a page to say whose card it is
    agent.approve_grant(&asked.id, &evidence, Some(Attribution::Pseudonymous)).await.unwrap();
    let done = reached(&agent, &asked.id, SignoffState::Granted).await;
    assert_eq!((done.error.as_deref(), done.public()["fresh_key"].is_null()), (None, true));
    let grant = agent.grants().remove(0);
    assert_eq!(grant.credential["invocationTarget"], fresh.as_str());
    assert_eq!((grant.signer_key.as_deref(), grant.unconfirmed.as_deref()), (Some(holder.as_str()), None));
    assert_eq!(grant.link_url.as_deref(), Some("https://delegate.utopia-world.dev/link"));
    assert!(!grant.credential.to_string().contains(&holder));

    // It works once the person has signed in there with that card
    let sign = async |url: &str| world.service.tell("sign", json!({ "url": url })).await;
    let url = grant.delegation_url.clone().unwrap();
    assert_ne!(sign(&url).await["status"], 200);
    let listed = world.service.tell("link", json!({ "who": "alice", "key": holder })).await;
    assert_eq!(listed["permissions"][0]["id"], grant.id.as_str());
    assert_eq!(sign(&url).await["status"], 200);
    let notices = wait("a notice", || Some(agent.grants().remove(0).notices).filter(|n| !n.is_empty())).await;
    assert_eq!((&notices[0]["agent"], &notices[0]["role"]), (&world.service.ready["agent"], &json!("cawg.editor")));

    // The next one, with the name: nothing left to link. The wallet revokes the first, the page the second
    let (asked, _) = world.asked(&agent, json!({ "name": "Other" })).await;
    agent.approve_grant(&asked.id, &evidence, Some(Attribution::Public)).await.unwrap();
    reached(&agent, &asked.id, SignoffState::Granted).await;
    let second = agent.grants().remove(1);
    assert_eq!((second.link_url.as_deref(), &second.credential["invocationTarget"]), (None, &json!(holder)));
    let second_url = second.delegation_url.clone().unwrap();
    assert_eq!(sign(&second_url).await["status"], 200);

    assert_eq!(agent.revoke_grant(&grant.id, Some("done")).await.unwrap().revoked.as_deref(), Some("by you: done"));
    assert_eq!(sign(&url).await["error"], "cawg.delegation.revoked");
    world.service.tell("revoke", json!({ "who": "alice", "id": second.id })).await;
    let revoked = wait("the page's revocation", || agent.grants().remove(1).revoked).await;
    assert!(revoked.starts_with("by the requester"), "{revoked}");
    assert_eq!(sign(&second_url).await["error"], "cawg.delegation.revoked");
}

/// Stop or continue a program we started.
fn signal(program: &Program, signal: &str) {
    let pid = program._child.id().unwrap().to_string();
    assert!(std::process::Command::new("kill").args([signal, &pid]).status().unwrap().success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_goes_out_again_after_the_wallet_was_closed() {
    let Some(world) = World::new(4180).await else { return };
    let world = Arc::new(world);
    let folder = std::env::temp_dir().join(format!("owt-delegation-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("wallet.owt");

    // The service hears nothing while the person approves, and then the wallet closes: all it was doing ends
    let first = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let id = {
        let (world, file) = (world.clone(), file.clone());
        let approved = first.spawn(async move {
            let (agent, card, _) = world.wallet_in(Some(file)).await;
            let (asked, _) = world.asked(&agent, json!({ "name": "Helper" })).await;
            signal(&world.service, "-STOP");
            agent.approve_grant(&asked.id, &Evidence::Card(card), Some(Attribution::Public)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(agent.signoff(&asked.id).unwrap().state, SignoffState::Approved);
            asked.id
        });
        approved.await.unwrap()
    };
    first.shutdown_background();
    tokio::time::sleep(Duration::from_millis(500)).await;
    signal(&world.service, "-CONT");

    let agent = world.open(Some(file));
    reached(&agent, &id, SignoffState::Granted).await;
    let [grant] = agent.grants().try_into().unwrap_or_else(|g| panic!("{g:?}"));
    assert_eq!(grant.unconfirmed, None);
    assert!(agent.revoke_grant(&grant.id, None).await.unwrap().revoked.is_some());

    // Declined: nothing is given
    let (asked, _) = world.asked(&agent, json!({ "name": "Unwanted" })).await;
    let declined = agent.decline_signoff(&asked.id, None).await.unwrap();
    assert_eq!((declined.state, declined.public()["fresh_key"].is_null()), (SignoffState::Declined, true));
    assert_eq!(agent.grants().len(), 1);
    std::fs::remove_dir_all(&folder).unwrap();
}
