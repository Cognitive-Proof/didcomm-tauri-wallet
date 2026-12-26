//! Interop with Credo (@credo-ts/node 0.8, the DIDComm stack under Bifold) over DIDComm v2.
//!
//! Each test starts `interop/credo/src/peer.ts`, a Credo agent with a JSON control API, and runs this crate's
//! agent against it. Needs Node 22+ and `npm install` in `interop/credo`; without them the tests are skipped,
//! unless OWT_REQUIRE_INTEROP=1 makes that a failure.

mod common;
#[path = "../../owt-agent/tests/network/mod.rs"]
mod network;
#[path = "../../../interop/credo/peer.rs"]
mod peer;
#[path = "common/saved.rs"]
mod saved;

use std::net::SocketAddr;
use std::time::Duration;

use owt_holder::{Agent, AgentConfig, AgentEvent, ConnectionRole, ConnectionState};
use serde_json::{json, Value};
use tokio::sync::broadcast;

use peer::{poll, Credo, TIMEOUT};

async fn wallet() -> (Agent, broadcast::Receiver<AgentEvent>) {
    let agent = Agent::open(AgentConfig::default()).unwrap();
    agent.start_http_inbound(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    let events = agent.subscribe();
    (agent, events)
}

async fn next_event<T>(events: &mut broadcast::Receiver<AgentEvent>, mut pick: impl FnMut(&AgentEvent) -> Option<T>) -> T {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let event = events.recv().await.expect("event channel");
            if let AgentEvent::Error { error } = &event {
                panic!("the Rust agent failed: {error}");
            }
            if let Some(v) = pick(&event) {
                return v;
            }
        }
    })
    .await
    .expect("timed out waiting for an agent event")
}

fn same(a: &str, b: &str) -> bool {
    owt_didcomm::did::same_did(a, b)
}

/// Rust accepts Credo's invitation, then both sides exchange pings and basic messages.
#[tokio::test]
async fn rust_accepts_credo_invitation() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;

    let invitation = credo.call("POST", "/invitation", json!({ "goal": "Credo issuer" })).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    assert_eq!(connection.label.as_deref(), Some("Credo issuer"));

    // Our trust ping made the connection on Credo's side, and Credo answered it
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;
    let thid = next_event(&mut events, |e| match e {
        AgentEvent::TrustPingResponseReceived { connection_id, thid } if *connection_id == connection.id => Some(thid.clone()),
        _ => None,
    })
    .await;
    assert!(!thid.is_empty());
    assert_eq!(agent.connection(&connection.id).unwrap().state, ConnectionState::Active);
    credo.wait_for_received(|r| r["kind"] == "trust-ping").await;

    // Rust → Credo
    agent.send_basic_message(&connection.id, "hello from rust").await.unwrap();
    let received = credo.wait_for_received(|r| r["kind"] == "basic-message").await;
    assert_eq!(received["content"], "hello from rust");
    assert_eq!(received["version"], "v2");
    assert_eq!(received["connectionId"], credo_connection["id"]);

    // Credo → Rust
    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": "hello from credo" })).await;
    let message = next_event(&mut events, |e| match e {
        AgentEvent::BasicMessageReceived { message } => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!(message.content, "hello from credo");
    assert_eq!(message.connection_id, connection.id);

    // Credo pings Rust; Rust answers
    credo.call("POST", "/ping", json!({ "connectionId": credo_connection["id"] })).await;
    credo.wait_for_received(|r| r["kind"] == "trust-ping-response").await;
    credo.assert_no_failures().await;
}

/// Credo accepts the Rust agent's invitation; Credo's first message makes the connection on the Rust side.
#[tokio::test]
async fn credo_accepts_rust_invitation() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;

    let invitation = agent.create_invitation(Some("Rust wallet"), None, false).await.unwrap();
    let accepted = credo.call("POST", "/receive-invitation", json!({ "url": invitation.url })).await;
    let credo_connection = match accepted["connection"].as_object() {
        Some(_) => accepted["connection"].clone(),
        None => credo.wait_for_connection(|d| same(d, &invitation.did)).await,
    };
    assert!(same(credo_connection["theirDid"].as_str().unwrap(), &invitation.did));

    // Credo's ping is its first message
    credo.call("POST", "/ping", json!({ "connectionId": credo_connection["id"] })).await;
    let connection = next_event(&mut events, |e| match e {
        AgentEvent::ConnectionCreated { connection } => Some(connection.clone()),
        _ => None,
    })
    .await;
    assert!(same(&connection.their_did, credo_connection["did"].as_str().unwrap()));
    credo.wait_for_received(|r| r["kind"] == "trust-ping-response").await;

    agent.send_basic_message(&connection.id, "welcome, credo").await.unwrap();
    let received = credo.wait_for_received(|r| r["kind"] == "basic-message").await;
    assert_eq!(received["content"], "welcome, credo");

    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": "thanks, rust" })).await;
    let message = next_event(&mut events, |e| match e {
        AgentEvent::BasicMessageReceived { message } => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!(message.content, "thanks, rust");
    // The invitation was single use
    assert!(agent.invitations()[0].used);
    saved::save("inviter", &agent);
    credo.assert_no_failures().await;
}

/// A reusable Credo invitation: Credo gives each connection a fresh DID and announces it with from_prior.
#[tokio::test]
async fn rust_follows_credo_did_rotation() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;

    let invitation = credo.call("POST", "/invitation", json!({ "reusable": true })).await;
    let invitation_did = invitation["invitation"]["from"].as_str().unwrap().to_string();
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();

    let rotated = next_event(&mut events, |e| match e {
        AgentEvent::ConnectionUpdated { connection: c } if c.id == connection.id && !c.previous_their_dids.is_empty() => Some(c.clone()),
        _ => None,
    })
    .await;
    assert!(same(&rotated.previous_their_dids[0], &invitation_did));
    assert!(!same(&rotated.their_did, &invitation_did));

    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;
    assert!(same(credo_connection["did"].as_str().unwrap(), &rotated.their_did));

    // Messages go to the new DID
    agent.send_basic_message(&connection.id, "after rotation").await.unwrap();
    let received = credo.wait_for_received(|r| r["kind"] == "basic-message").await;
    assert_eq!(received["content"], "after rotation");
    credo.assert_no_failures().await;
}

/// Discover Features 2.0 both ways.
#[tokio::test]
async fn discover_features() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;
    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    next_event(&mut events, |e| matches!(e, AgentEvent::TrustPingResponseReceived { .. }).then_some(())).await;

    agent.query_features(&connection.id, "https://didcomm.org/*").await.unwrap();
    let disclosures = next_event(&mut events, |e| match e {
        AgentEvent::FeaturesDisclosed { disclosures, .. } => Some(disclosures.clone()),
        _ => None,
    })
    .await;
    let ids: Vec<&str> = disclosures.as_array().unwrap().iter().filter_map(|d| d["id"].as_str()).collect();
    assert!(ids.iter().any(|id| id.starts_with("https://didcomm.org/basicmessage/2")), "Credo disclosed {ids:?}");
    credo.assert_no_failures().await;
}

/// A wallet without an endpoint of its own: Credo answers on the same HTTP exchange (return routing).
#[tokio::test]
async fn return_route_without_endpoint() {
    let Some(credo) = Credo::start().await else { return };
    let agent = Agent::open(AgentConfig::default()).unwrap();
    let mut events = agent.subscribe();
    assert!(agent.endpoint().is_none());

    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    next_event(&mut events, |e| match e {
        AgentEvent::TrustPingResponseReceived { connection_id, .. } if *connection_id == connection.id => Some(()),
        _ => None,
    })
    .await;
    agent.send_basic_message(&connection.id, "no endpoint here").await.unwrap();
    let received = credo.wait_for_received(|r| r["kind"] == "basic-message").await;
    assert_eq!(received["content"], "no endpoint here");
    credo.assert_no_failures().await;
}

/// A wallet with no endpoint of its own, mediated by the Credo mediator.
async fn mediated_wallet(mediator: &Credo) -> (Agent, broadcast::Receiver<AgentEvent>) {
    let agent = Agent::open(AgentConfig::default()).unwrap();
    let events = agent.subscribe();
    let invitation = mediator.call("POST", "/invitation", json!({ "reusable": true, "goalCode": "aries.vc.mediate" })).await;
    let (mediation, _) = agent.connect_mediator(invitation["url"].as_str().unwrap()).await.unwrap();
    let records = mediator.call("GET", "/mediations", json!({})).await;
    let record = &records.as_array().unwrap()[0];
    assert_eq!(record["state"], "granted");
    assert_eq!(record["routingDid"], json!(mediation.routing_did));
    (agent, events)
}

/// Pick up from the mediator until `pick` matches an event.
async fn pickup_until<T>(agent: &Agent, events: &mut broadcast::Receiver<AgentEvent>, mut pick: impl FnMut(&AgentEvent) -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        agent.pickup().await.unwrap();
        while let Ok(event) = events.try_recv() {
            if let AgentEvent::Error { error } = &event {
                panic!("the Rust agent failed: {error}");
            }
            if let Some(v) = pick(&event) {
                return v;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out picking up from the mediator");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Mediated, polling: Credo's replies wait at the mediator until the wallet picks them up.
#[tokio::test]
async fn mediated_wallet_picks_up_messages() {
    let Some(mediator) = Credo::start_mediator().await else { return };
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = mediated_wallet(&mediator).await;

    let invitation = credo.call("POST", "/invitation", json!({ "goal": "Credo issuer" })).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    // Our DID routes through the mediator, which knows it
    let mediation = agent.mediation().unwrap();
    assert!(mediation.recipient_dids.iter().any(|d| same(d, &connection.our_did)));
    let records = mediator.call("GET", "/mediations", json!({})).await;
    let known: Vec<&str> = records[0]["recipientDids"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(known.iter().any(|d| same(d, &connection.our_did)), "mediator keylist: {known:?}");

    // Credo's answer to our ping went to the mediator
    pickup_until(&agent, &mut events, |e| match e {
        AgentEvent::TrustPingResponseReceived { connection_id, .. } if *connection_id == connection.id => Some(()),
        _ => None,
    })
    .await;
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;

    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": "via the mediator" })).await;
    let message = pickup_until(&agent, &mut events, |e| match e {
        AgentEvent::BasicMessageReceived { message } => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!(message.content, "via the mediator");
    assert_eq!(message.connection_id, connection.id);

    agent.send_basic_message(&connection.id, "straight to credo").await.unwrap();
    let received = credo.wait_for_received(|r| r["kind"] == "basic-message").await;
    assert_eq!(received["content"], "straight to credo");

    saved::save("mediated", &agent);
    // Nothing left at the mediator
    assert_eq!(agent.pickup().await.unwrap(), 0);
    credo.assert_no_failures().await;
    mediator.assert_no_failures().await;
}

/// Mediated, live: the mediator pushes messages over the wallet's WebSocket as they arrive.
#[tokio::test]
async fn mediated_wallet_live_delivery() {
    let Some(mediator) = Credo::start_mediator().await else { return };
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = mediated_wallet(&mediator).await;
    agent.start_live_delivery().await.unwrap();
    assert!(agent.mediation().unwrap().live_delivery);

    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    next_event(&mut events, |e| match e {
        AgentEvent::TrustPingResponseReceived { connection_id, .. } if *connection_id == connection.id => Some(()),
        _ => None,
    })
    .await;
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;

    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": "pushed" })).await;
    let message = next_event(&mut events, |e| match e {
        AgentEvent::BasicMessageReceived { message } => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!(message.content, "pushed");
    credo.assert_no_failures().await;
    mediator.assert_no_failures().await;
}

/// The WebSocket to the mediator dies and nobody is told, as when the computer slept: the wallet notices, reconnects, and
/// gets what the mediator pushed into the dead one.
#[tokio::test]
async fn live_delivery_outlives_a_dead_connection() {
    let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let proxy = network::Proxy::to(port).await;
    let Some(mediator) = Credo::start_mediator_behind(port.port(), proxy.addr.port()).await else { return };
    let (agent, mut events) = mediated_wallet(&mediator).await;
    agent.start_live_delivery().await.unwrap();
    assert!(agent.live_delivery_connected());
    let wallets = proxy.opened();

    let Some(credo) = Credo::start().await else { return };
    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;

    // Credo has connections of its own to the mediator, which go on
    proxy.kill_first(wallets);
    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": "are you there?" })).await;

    let message = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let AgentEvent::BasicMessageReceived { message } = events.recv().await.unwrap() {
                return message;
            }
        }
    })
    .await
    .expect("the message was lost with the connection");
    assert_eq!(message.content, "are you there?");
    assert!(agent.live_delivery_connected());
}

/// Mediated, as inviter: Credo accepts the wallet's invitation and its first message comes through the mediator.
#[tokio::test]
async fn credo_accepts_mediated_rust_invitation() {
    let Some(mediator) = Credo::start_mediator().await else { return };
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = mediated_wallet(&mediator).await;
    agent.start_live_delivery().await.unwrap();

    let invitation = agent.create_invitation(Some("Mediated Rust wallet"), None, false).await.unwrap();
    let accepted = credo.call("POST", "/receive-invitation", json!({ "url": invitation.url })).await;
    let credo_connection = match accepted["connection"].as_object() {
        Some(_) => accepted["connection"].clone(),
        None => credo.wait_for_connection(|d| same(d, &invitation.did)).await,
    };
    credo.call("POST", "/ping", json!({ "connectionId": credo_connection["id"] })).await;
    let connection = next_event(&mut events, |e| match e {
        AgentEvent::ConnectionCreated { connection } if same(&connection.our_did, &invitation.did) => Some(connection.clone()),
        _ => None,
    })
    .await;
    credo.wait_for_received(|r| r["kind"] == "trust-ping-response").await;

    agent.send_basic_message(&connection.id, "hello through no endpoint").await.unwrap();
    credo.wait_for_received(|r| r["kind"] == "basic-message").await;
    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": "and back" })).await;
    let message = next_event(&mut events, |e| match e {
        AgentEvent::BasicMessageReceived { message } => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!(message.content, "and back");
    assert_eq!(connection.role, ConnectionRole::Inviter);
    credo.assert_no_failures().await;
    mediator.assert_no_failures().await;
}

/// Our DIDs the mediator holds, as its own records say.
async fn mediator_recipient_dids(mediator: &Credo) -> Vec<String> {
    let records = mediator.call("GET", "/mediations", json!({})).await;
    records.as_array().unwrap().iter().flat_map(|r| r["recipientDids"].as_array().unwrap().clone()).filter_map(|d| d.as_str().map(str::to_string)).collect()
}

/// Send a basic message from Credo and pick it up from the mediator: it must come through the mediator.
async fn credo_message_via_mediator(agent: &Agent, events: &mut broadcast::Receiver<AgentEvent>, credo: &Credo, credo_connection: &Value, content: &str) {
    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": content })).await;
    let mut delivered = false;
    let message = pickup_until(agent, events, |e| match e {
        AgentEvent::MessagesDelivered { .. } => {
            delivered = true;
            None
        }
        AgentEvent::BasicMessageReceived { message } => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!(message.content, content);
    assert!(delivered, "the message did not come through the mediator");
}

/// A wallet with its own endpoint takes a mediator: its connection rotates to a mediated DID (`from_prior`), which
/// Credo follows.
#[tokio::test]
async fn connection_moves_to_mediator() {
    let Some(mediator) = Credo::start_mediator().await else { return };
    let Some(credo) = Credo::start().await else { return };
    let agent = Agent::open(AgentConfig::default()).unwrap();
    let mut events = agent.subscribe();
    agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();

    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    next_event(&mut events, |e| matches!(e, AgentEvent::TrustPingResponseReceived { .. }).then_some(())).await;
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;

    let mediator_invitation = mediator.call("POST", "/invitation", json!({ "goalCode": "aries.vc.mediate" })).await;
    let (mediation, migration) = agent.connect_mediator(mediator_invitation["url"].as_str().unwrap()).await.unwrap();
    assert_eq!(migration.moved, vec![connection.id.clone()], "failed: {:?}", migration.failed);
    let moved = agent.connection(&connection.id).unwrap();
    assert!(!same(&moved.our_did, &connection.our_did));
    assert_eq!(moved.previous_our_dids, vec![connection.our_did.clone()]);
    assert!(moved.pending_from_prior.is_none(), "Credo has not written to the new DID");
    assert!(mediation.recipient_dids.iter().any(|d| same(d, &moved.our_did)));

    // Credo follows the rotation, and its messages now go to the mediator
    let credo_now = credo.wait_for_connection(|d| same(d, &moved.our_did)).await;
    assert_eq!(credo_now["id"], credo_connection["id"]);
    credo_message_via_mediator(&agent, &mut events, &credo, &credo_connection, "now mediated").await;
    agent.send_basic_message(&connection.id, "from the new DID").await.unwrap();
    credo.wait_for_received(|r| r["kind"] == "basic-message").await;
    credo.assert_no_failures().await;
    mediator.assert_no_failures().await;
}

/// Switching mediators: the connection rotates onto the new one, the old one forgets our DIDs, and deleting the
/// connection takes its DID off the new one's keylist.
#[tokio::test]
async fn switch_mediators() {
    let Some(first) = Credo::start_mediator().await else { return };
    let Some(second) = Credo::start_mediator().await else { return };
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = mediated_wallet(&first).await;

    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    pickup_until(&agent, &mut events, |e| matches!(e, AgentEvent::TrustPingResponseReceived { .. }).then_some(())).await;
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;
    assert!(mediator_recipient_dids(&first).await.iter().any(|d| same(d, &connection.our_did)));

    let invitation = second.call("POST", "/invitation", json!({ "goalCode": "aries.vc.mediate" })).await;
    let (mediation, migration) = agent.connect_mediator(invitation["url"].as_str().unwrap()).await.unwrap();
    assert_eq!(migration.moved, vec![connection.id.clone()], "failed: {:?}", migration.failed);
    let moved = agent.connection(&connection.id).unwrap();
    credo.wait_for_connection(|d| same(d, &moved.our_did)).await;

    // The old mediator holds nothing of ours; the new one holds the new DID, and says so
    assert_eq!(mediator_recipient_dids(&first).await, Vec::<String>::new());
    assert!(mediation.recipient_dids.iter().any(|d| same(d, &moved.our_did)));
    let keylist = agent.mediator_keylist().await.unwrap();
    assert!(keylist.iter().any(|d| same(d, &moved.our_did)), "keylist {keylist:?}");

    credo_message_via_mediator(&agent, &mut events, &credo, &credo_connection, "through the second mediator").await;

    agent.delete_connection(&connection.id).await.unwrap();
    assert!(agent.connection(&connection.id).is_err());
    assert_eq!(mediator_recipient_dids(&second).await, Vec::<String>::new());
    assert!(agent.mediator_keylist().await.unwrap().is_empty());
    credo.assert_no_failures().await;
    first.assert_no_failures().await;
    second.assert_no_failures().await;
}

const VCT: &str = "https://example.org/credentials/identity";

/// A Rust wallet (with an HTTP endpoint) connected to Credo, and Credo's side of the connection.
async fn connected(credo: &Credo) -> (Agent, broadcast::Receiver<AgentEvent>, String, Value) {
    let agent = Agent::open(AgentConfig::default()).unwrap();
    let mut events = agent.subscribe();
    agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let invitation = credo.call("POST", "/invitation", json!({})).await;
    let connection = agent.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
    next_event(&mut events, |e| matches!(e, AgentEvent::TrustPingResponseReceived { .. }).then_some(())).await;
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;
    (agent, events, connection.id, credo_connection)
}

/// Credo issues an SD-JWT VC bound to a key of the wallet's.
async fn issue_identity(agent: &Agent, events: &mut broadcast::Receiver<AgentEvent>, credo: &Credo, credo_connection: &Value) -> owt_holder::CredentialSummary {
    let issuer = credo.call("POST", "/issuer-did", json!({})).await["did"].as_str().unwrap().to_string();
    credo
        .call("POST", "/offer-credential", json!({
            "connectionId": credo_connection["id"],
            "comment": "Your identity card",
            "credential": {
                "iss": issuer, "vct": VCT,
                "given_name": "Ann", "family_name": "Lee", "age_over_18": true,
                "address": { "locality": "Wellington", "country": "NZ" }
            },
            "selectivelyDisclosableClaims": [["given_name"], ["family_name"], ["age_over_18"], ["address"], ["address", "locality"]],
            "bindingRequired": true
        }))
        .await;
    let offer = next_event(events, |e| match e {
        AgentEvent::CredentialOffered { exchange } => Some(exchange.clone()),
        _ => None,
    })
    .await;
    assert_eq!(offer.comment.as_deref(), Some("Your identity card"));
    assert_eq!(offer.offer["credential"]["given_name"], "Ann");
    agent.accept_credential_offer(&offer.id).await.unwrap();
    let credential = next_event(events, |e| match e {
        AgentEvent::CredentialReceived { credential } => Some(credential.clone()),
        _ => None,
    })
    .await;
    assert_eq!(credential.credential_type, VCT);
    assert_eq!(credential.issuer, issuer);
    // Credo hears our ack
    poll(|| async {
        let exchanges = credo.call("GET", "/credential-exchanges", json!({})).await;
        exchanges.as_array().unwrap().iter().any(|e| e["state"] == "done").then_some(())
    })
    .await
    .expect("Credo's credential exchange did not finish");
    credential
}

/// Issue Credential 2.0 with SD-JWT VC: Credo issues, the Rust wallet checks it against the offer and keeps it.
#[tokio::test]
async fn credo_issues_sd_jwt_vc() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events, connection_id, credo_connection) = connected(&credo).await;
    let credential = issue_identity(&agent, &mut events, &credo, &credo_connection).await;
    assert_eq!(credential.claims["given_name"], "Ann");
    assert_eq!(credential.claims["address"], json!({ "locality": "Wellington", "country": "NZ" }));
    assert!(credential.claims["cnf"]["kid"].as_str().unwrap().starts_with("did:key:"), "bound to a did:key");
    assert_eq!(credential.connection_id.as_deref(), Some(connection_id.as_str()));
    assert_eq!(agent.credentials().len(), 1);
    let exchange = &agent.credential_exchanges()[0];
    assert_eq!(exchange.state, owt_holder::CredentialExchangeState::Done);
    credo.assert_no_failures().await;
}

/// Present Proof 2.0 with DCQL: the wallet shares only the claims Credo asks for, with key binding, and Credo
/// verifies the presentation.
#[tokio::test]
async fn credo_verifies_dcql_presentation() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events, _, credo_connection) = connected(&credo).await;
    issue_identity(&agent, &mut events, &credo, &credo_connection).await;

    credo
        .call("POST", "/request-proof", json!({
            "connectionId": credo_connection["id"],
            "dcqlQuery": { "credentials": [{
                "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] },
                "claims": [{ "path": ["given_name"] }, { "path": ["age_over_18"], "values": [true] }]
            }] }
        }))
        .await;
    let (request, can_answer) = next_event(&mut events, |e| match e {
        AgentEvent::ProofRequested { exchange, can_answer } => Some((exchange.clone(), *can_answer)),
        _ => None,
    })
    .await;
    assert!(can_answer);
    let preview = agent.proof_request_preview(&request.id, &Default::default()).unwrap();
    let disclosed: Vec<Value> = preview["identity"].disclosed.iter().map(|(path, _)| json!(path)).collect();
    assert_eq!(disclosed, vec![json!(["given_name"]), json!(["age_over_18"])]);

    agent.accept_proof_request(&request.id, &Default::default()).await.unwrap();
    let verified = poll(|| async {
        let exchanges = credo.call("GET", "/proof-exchanges", json!({})).await;
        exchanges.as_array().unwrap().iter().find(|e| e["state"] == "done" || e["state"] == "abandoned").cloned()
    })
    .await
    .expect("Credo did not finish the proof exchange");
    assert_eq!(verified["state"], "done", "{verified}");
    assert_eq!(verified["isVerified"], true, "{verified}");

    // What Credo got: the SD-JWT with two disclosures and a KB-JWT
    let presentation = verified["presentation"]["dcql"]["vp_token"]["identity"][0].as_str().expect("the presentation");
    let parts: Vec<&str> = presentation.split('~').collect();
    assert_eq!(parts.len(), 4, "JWT, two disclosures, KB-JWT");
    assert!(!parts[3].is_empty(), "a KB-JWT");

    next_event(&mut events, |e| match e {
        AgentEvent::ProofExchangeUpdated { exchange } if exchange.state == owt_holder::ProofExchangeState::Done => Some(()),
        _ => None,
    })
    .await;
    credo.assert_no_failures().await;
}

/// A request the wallet cannot answer: it says so, and declining tells Credo.
#[tokio::test]
async fn proof_request_without_matching_credential() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events, _, credo_connection) = connected(&credo).await;
    credo
        .call("POST", "/request-proof", json!({
            "connectionId": credo_connection["id"],
            "dcqlQuery": { "credentials": [{ "id": "diploma", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/diploma"] } }] }
        }))
        .await;
    let (request, can_answer) = next_event(&mut events, |e| match e {
        AgentEvent::ProofRequested { exchange, can_answer } => Some((exchange.clone(), *can_answer)),
        _ => None,
    })
    .await;
    assert!(!can_answer);
    assert!(agent.accept_proof_request(&request.id, &Default::default()).await.is_err());
    agent.decline_proof_request(&request.id, Some("No diploma here")).await.unwrap();
    poll(|| async {
        let exchanges = credo.call("GET", "/proof-exchanges", json!({})).await;
        exchanges.as_array().unwrap().iter().any(|e| e["state"] == "abandoned").then_some(())
    })
    .await
    .expect("Credo did not hear the decline");
}

// --- W3C JSON-LD credentials and DIF Presentation Exchange ---------------------------------------------------------

/// A JSON-LD credential from `issuer`, its claims under an inline vocabulary.
fn ld_credential(issuer: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/2018/credentials/v1", { "@vocab": "https://example.org/vocab#" }],
        "type": ["VerifiableCredential", "IdentityCredential"],
        "issuer": issuer,
        "issuanceDate": "2026-01-01T00:00:00Z",
        "credentialSubject": { "givenName": "Ann", "age": 42, "member": true }
    })
}

async fn issuer_did(credo: &Credo) -> String {
    credo.call("POST", "/issuer-did", json!({})).await["did"].as_str().unwrap().to_string()
}

async fn credential_received(events: &mut broadcast::Receiver<AgentEvent>) -> owt_holder::CredentialSummary {
    next_event(events, |e| match e {
        AgentEvent::CredentialReceived { credential } => Some(credential.clone()),
        _ => None,
    })
    .await
}

/// Asks for a Presentation Exchange presentation of an IdentityCredential, answers it, and returns what Credo
/// made of it.
async fn present_identity(agent: &Agent, events: &mut broadcast::Receiver<AgentEvent>, credo: &Credo, credo_connection: &Value, holder_bound: bool) -> Value {
    let mut descriptor = json!({
        "id": "identity",
        "name": "Identity",
        "constraints": { "fields": [
            { "path": ["$.type"], "filter": { "type": "array", "contains": { "const": "IdentityCredential" } } },
            { "path": ["$.credentialSubject.age"], "filter": { "type": "number", "minimum": 18 } }
        ] }
    });
    if holder_bound {
        descriptor["constraints"]["is_holder"] = json!([{ "field_id": ["age"], "directive": "required" }]);
        descriptor["constraints"]["fields"][1]["id"] = json!("age");
    }
    credo
        .call("POST", "/request-pex-proof", json!({
            "connectionId": credo_connection["id"],
            "presentationDefinition": { "id": "identity-check", "input_descriptors": [descriptor] },
            "domain": "credo.example"
        }))
        .await;
    let (request, can_answer) = next_event(events, |e| match e {
        AgentEvent::ProofRequested { exchange, can_answer } => Some((exchange.clone(), *can_answer)),
        _ => None,
    })
    .await;
    assert_eq!(request.format, owt_holder::ProofFormat::PresentationExchange);
    assert!(can_answer);
    let preview = agent.proof_request_preview(&request.id, &Default::default()).unwrap();
    assert!(preview["identity"].disclosed.iter().any(|(path, value)| *path == vec![owt_vc::PathElement::Key("credentialSubject".into()), owt_vc::PathElement::Key("givenName".into())] && value == "Ann"));

    agent.accept_proof_request(&request.id, &Default::default()).await.unwrap();
    let verified = poll(|| async {
        let exchanges = credo.call("GET", "/proof-exchanges", json!({})).await;
        exchanges.as_array().unwrap().iter().find(|e| e["state"] == "done" || e["state"] == "abandoned").cloned()
    })
    .await
    .expect("Credo did not finish the proof exchange");
    assert_eq!(verified["state"], "done", "{verified}");
    assert_eq!(verified["isVerified"], true, "{verified}");
    next_event(events, |e| match e {
        AgentEvent::ProofExchangeUpdated { exchange } if exchange.state == owt_holder::ProofExchangeState::Done => Some(()),
        _ => None,
    })
    .await;
    verified["presentation"]["presentationExchange"].clone()
}

#[tokio::test]
async fn credo_issues_json_ld_credential_and_verifies_presentation() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events, _, credo_connection) = connected(&credo).await;
    let issuer = issuer_did(&credo).await;

    // A credential about no one in particular (no credentialSubject.id): a bearer credential
    credo
        .call("POST", "/offer-ld-credential", json!({
            "connectionId": credo_connection["id"], "credential": ld_credential(&issuer), "proofType": "Ed25519Signature2018"
        }))
        .await;
    let offer = next_event(&mut events, |e| match e {
        AgentEvent::CredentialOffered { exchange } => Some(exchange.clone()),
        _ => None,
    })
    .await;
    assert_eq!(offer.format, owt_holder::CredentialFormat::JsonLd);
    agent.accept_credential_offer(&offer.id).await.unwrap();
    let credential = credential_received(&mut events).await;
    assert_eq!(credential.format, owt_holder::CredentialFormat::JsonLd);
    assert_eq!(credential.credential_type, "IdentityCredential");
    assert_eq!(credential.issuer, issuer);
    assert_eq!(credential.claims["givenName"], "Ann");
    let document = agent.credential_document(&credential.id).unwrap();
    assert_eq!(document["proof"]["type"], "Ed25519Signature2018");

    let presentation = present_identity(&agent, &mut events, &credo, &credo_connection, false).await;
    assert_eq!(presentation["type"], json!(["VerifiablePresentation", "PresentationSubmission"]));
    assert_eq!(presentation["presentation_submission"]["descriptor_map"][0]["path"], "$.verifiableCredential[0]");
    assert_eq!(presentation["proof"]["domain"], "credo.example");
    credo.assert_no_failures().await;
}

/// Credo issues `ld_credential` with this issuance date; the wallet accepts it.
async fn offer_ld(agent: &Agent, events: &mut broadcast::Receiver<AgentEvent>, credo: &Credo, connection: &Value, issuer: &str, issued: &str) -> owt_holder::CredentialSummary {
    let mut credential = ld_credential(issuer);
    credential["issuanceDate"] = json!(issued);
    credo.call("POST", "/offer-ld-credential", json!({ "connectionId": connection["id"], "credential": credential, "proofType": "Ed25519Signature2018" })).await;
    let offer = next_event(events, |e| match e {
        AgentEvent::CredentialOffered { exchange } => Some(exchange.clone()),
        _ => None,
    })
    .await;
    agent.accept_credential_offer(&offer.id).await.unwrap();
    credential_received(events).await
}

/// Trust registries (TRQP) on the issuers of credentials Credo issues: asked when a credential arrives, as of the
/// time it was issued, so a revocation later doesn't undo it and a grant later doesn't cover what came before.
#[tokio::test]
async fn trust_registry_checks_issuers_of_held_credentials() {
    use owt_holder::IssuerTrustState;
    let Some(credo) = Credo::start().await else { return };
    let Some(registry) = common::registry::Registry::start().await else { return };
    let (agent, mut events, _, credo_connection) = connected(&credo).await;
    let issuer = issuer_did(&credo).await;
    agent.add_trust_framework(&registry.authority, None, None).await.unwrap();
    let grant = registry.grant(&issuer, "issue", "IdentityCredential").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let now = owt_vc::time::format_datetime(owt_didcomm::message::now_seconds() as i64);
    let current = offer_ld(&agent, &mut events, &credo, &credo_connection, &issuer, &now).await;
    let trust = current.issuer_trust.clone().unwrap();
    assert_eq!(trust.state, IssuerTrustState::Authorized, "{trust:?}");
    assert_eq!(trust.authority_id.as_deref(), Some(registry.authority.as_str()));
    assert_eq!((trust.resource.as_str(), trust.time.as_deref()), ("IdentityCredential", Some(now.as_str())));
    let earlier = offer_ld(&agent, &mut events, &credo, &credo_connection, &issuer, "2026-01-01T00:00:00Z").await;
    assert_eq!(earlier.issuer_trust.unwrap().state, IssuerTrustState::NotAuthorized, "issued before it was authorized");

    // Revoked from now: what it issued while authorized stays authorized; a type it never had is not
    registry.revoke(&grant).await;
    let sd_jwt = issue_identity(&agent, &mut events, &credo, &credo_connection).await;
    let sd_trust = sd_jwt.issuer_trust.unwrap();
    assert_eq!((sd_trust.state, sd_trust.resource.as_str()), (IssuerTrustState::NotAuthorized, VCT));
    assert_eq!(agent.check_credential_issuers().await.unwrap(), 1);
    let by_id = |id: &str| agent.credentials().into_iter().find(|c| c.id == id).unwrap().issuer_trust;
    assert_eq!(by_id(&current.id).unwrap().state, IssuerTrustState::Authorized);

    saved::save("credo-didcomm", &agent);

    // A registry that can't be reached
    agent.add_trust_framework("urn:example:gone", Some("http://127.0.0.1:1"), None).await.unwrap();
    agent.remove_trust_framework(&registry.authority).unwrap();
    agent.check_credential_issuers().await.unwrap();
    assert_eq!(by_id(&current.id).unwrap().state, IssuerTrustState::Unavailable);
    // No framework trusted: no verdict
    agent.remove_trust_framework("urn:example:gone").unwrap();
    agent.check_credential_issuers().await.unwrap();
    assert!(by_id(&current.id).is_none());
    credo.assert_no_failures().await;
}

#[tokio::test]
async fn proposed_json_ld_credential_is_bound_to_the_holder() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events, connection_id, credo_connection) = connected(&credo).await;
    let issuer = issuer_did(&credo).await;

    // We name ourselves (a new did:key) as the subject; Credo offers what we proposed, we take it, it signs.
    // (Ed25519Signature2018, the default: Credo signs Ed25519Signature2020 with a did:key only from credo-ts PR
    // 3456 on, see the next test.)
    let proposal = agent
        .propose_ld_credential(&connection_id, ld_credential(&issuer), None, Some("my identity, please"))
        .await
        .unwrap();
    let subject = proposal.offer["credential"]["credentialSubject"]["id"].as_str().unwrap().to_string();
    assert!(subject.starts_with("did:key:z6Mk"));
    let credential = credential_received(&mut events).await;
    assert_eq!(credential.claims["id"], subject.as_str());
    let document = agent.credential_document(&credential.id).unwrap();
    assert_eq!(document["proof"]["type"], "Ed25519Signature2018");
    let exchange = agent.credential_exchanges().into_iter().find(|e| e.id == proposal.id).unwrap();
    assert_eq!(exchange.state, owt_holder::CredentialExchangeState::Done);

    // Presented by its subject: the presentation is signed by the same did:key
    let presentation = present_identity(&agent, &mut events, &credo, &credo_connection, true).await;
    assert_eq!(presentation["holder"], subject.as_str());
    assert!(presentation["proof"]["verificationMethod"].as_str().unwrap().starts_with(&subject));
    credo.assert_no_failures().await;
}

#[tokio::test]
async fn proposed_json_ld_credential_signed_with_ed25519_signature_2020() {
    let Some(credo) = Credo::start().await else { return };
    // Credo signs Ed25519Signature2020 with a did:key only from credo-ts PR 3456 on
    if credo.call("GET", "/features", json!({})).await["didKeyEd25519Signature2020"] != true {
        eprintln!("skipped: this Credo can't sign Ed25519Signature2020 with a did:key");
        return;
    }
    let (agent, mut events, connection_id, credo_connection) = connected(&credo).await;
    let issuer = issuer_did(&credo).await;

    let proposal = agent
        .propose_ld_credential(&connection_id, ld_credential(&issuer), Some("Ed25519Signature2020"), None)
        .await
        .unwrap();
    let subject = proposal.offer["credential"]["credentialSubject"]["id"].as_str().unwrap().to_string();
    let credential = credential_received(&mut events).await;
    let document = agent.credential_document(&credential.id).unwrap();
    assert_eq!(document["proof"]["type"], "Ed25519Signature2020");
    assert!(document["proof"]["proofValue"].as_str().unwrap().starts_with('z'));
    assert!(document["proof"]["verificationMethod"].as_str().unwrap().starts_with(&issuer));
    assert!(document["@context"].as_array().unwrap().contains(&json!("https://w3id.org/security/suites/ed25519-2020/v1")));
    assert_eq!(credential.claims["id"], subject.as_str());

    // Credo verifies the Ed25519Signature2020 credential inside our presentation
    let presentation = present_identity(&agent, &mut events, &credo, &credo_connection, true).await;
    assert_eq!(presentation["verifiableCredential"][0]["proof"]["type"], "Ed25519Signature2020");
    credo.assert_no_failures().await;
}

#[tokio::test]
async fn presentation_definition_without_matching_credential() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events, _, credo_connection) = connected(&credo).await;
    credo
        .call("POST", "/request-pex-proof", json!({
            "connectionId": credo_connection["id"],
            "presentationDefinition": { "id": "pd", "input_descriptors": [{ "id": "degree", "constraints": { "fields": [
                { "path": ["$.credentialSubject.degree"] }
            ] } }] }
        }))
        .await;
    let (request, can_answer) = next_event(&mut events, |e| match e {
        AgentEvent::ProofRequested { exchange, can_answer } => Some((exchange.clone(), *can_answer)),
        _ => None,
    })
    .await;
    assert!(!can_answer);
    assert!(agent.accept_proof_request(&request.id, &Default::default()).await.is_err());
    agent.decline_proof_request(&request.id, None).await.unwrap();
    let abandoned = poll(|| async {
        let exchanges = credo.call("GET", "/proof-exchanges", json!({})).await;
        exchanges.as_array().unwrap().iter().find(|e| e["state"] == "abandoned").cloned()
    })
    .await;
    assert!(abandoned.is_some(), "Credo did not take the decline");
}

// --- Through the Cloudflare mediator (github.com/Cognitive-Proof/didcomm-mediator-durable-object) -----------------
//
// The wallet has no endpoint of its own: everything Credo sends reaches it through that mediator. Skipped unless
// OWT_TEST_CLOUDFLARE_MEDIATOR names the mediator's admin file, `.mediator/admin.json` (deployed) or
// `.mediator/dev.json` (`node scripts/mediator.mjs dev`), from which each test mints its own invitation.

async fn cloudflare_invitation() -> Option<String> {
    let Ok(path) = std::env::var("OWT_TEST_CLOUDFLARE_MEDIATOR") else {
        eprintln!("SKIPPED: set OWT_TEST_CLOUDFLARE_MEDIATOR to the Cloudflare mediator's admin file");
        return None;
    };
    let admin: Value = serde_json::from_slice(&std::fs::read(&path).expect("read the mediator's admin file")).unwrap();
    let url = reqwest::Url::parse(admin["url"].as_str().unwrap()).unwrap().join("/admin/invitations").unwrap();
    let response = reqwest::Client::new()
        .post(url)
        .bearer_auth(admin["token"].as_str().unwrap())
        .json(&json!({ "hours": 1, "label": "Credo interop" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201, "minting an invitation");
    Some(response.json::<Value>().await.unwrap()["url"].as_str().unwrap().to_string())
}

/// A wallet with no endpoint, mediated by the Cloudflare mediator: live over its WebSocket, or picking up every
/// 200 ms as the app does without live delivery.
async fn cloudflare_wallet(invitation: &str, live: bool) -> (Agent, broadcast::Receiver<AgentEvent>) {
    let agent = Agent::open(AgentConfig::default()).unwrap();
    let events = agent.subscribe();
    let (mediation, _) = agent.connect_mediator(invitation).await.unwrap();
    assert!(mediation.routing_did.starts_with("did:peer:2"));
    if live {
        agent.start_live_delivery().await.unwrap();
        assert!(agent.mediation().unwrap().live_delivery);
    } else {
        let polling = agent.clone();
        tokio::spawn(async move {
            loop {
                let _ = polling.pickup().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    }
    (agent, events)
}

/// Picking up: Credo connects, issues a JSON-LD credential and an SD-JWT VC, and verifies a Presentation
/// Exchange and a DCQL presentation, every message to the wallet queued at the Cloudflare mediator.
#[tokio::test]
async fn cloudflare_mediator_credentials_with_credo() {
    let Some(invitation) = cloudflare_invitation().await else { return };
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = cloudflare_wallet(&invitation, false).await;

    let credo_invitation = credo.call("POST", "/invitation", json!({ "goal": "Credo issuer" })).await;
    let connection = agent.accept_invitation(credo_invitation["url"].as_str().unwrap()).await.unwrap();
    assert!(agent.mediation().unwrap().recipient_dids.iter().any(|d| same(d, &connection.our_did)));
    next_event(&mut events, |e| match e {
        AgentEvent::TrustPingResponseReceived { connection_id, .. } if *connection_id == connection.id => Some(()),
        _ => None,
    })
    .await;
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;

    // JSON-LD credential, then a Presentation Exchange request
    let issuer = issuer_did(&credo).await;
    credo
        .call("POST", "/offer-ld-credential", json!({
            "connectionId": credo_connection["id"], "credential": ld_credential(&issuer), "proofType": "Ed25519Signature2018"
        }))
        .await;
    let offer = next_event(&mut events, |e| match e {
        AgentEvent::CredentialOffered { exchange } => Some(exchange.clone()),
        _ => None,
    })
    .await;
    agent.accept_credential_offer(&offer.id).await.unwrap();
    let credential = credential_received(&mut events).await;
    assert_eq!(credential.credential_type, "IdentityCredential");
    let presentation = present_identity(&agent, &mut events, &credo, &credo_connection, false).await;
    assert_eq!(presentation["proof"]["domain"], "credo.example");


    // SD-JWT VC, then a DCQL request for two of its claims
    issue_identity(&agent, &mut events, &credo, &credo_connection).await;
    credo
        .call("POST", "/request-proof", json!({
            "connectionId": credo_connection["id"],
            "dcqlQuery": { "credentials": [{
                "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] },
                "claims": [{ "path": ["given_name"] }, { "path": ["age_over_18"], "values": [true] }]
            }] }
        }))
        .await;
    let request = next_event(&mut events, |e| match e {
        AgentEvent::ProofRequested { exchange, can_answer: true } => Some(exchange.clone()),
        _ => None,
    })
    .await;
    agent.accept_proof_request(&request.id, &Default::default()).await.unwrap();
    let verified = poll(|| async {
        let exchanges = credo.call("GET", "/proof-exchanges", json!({})).await;
        exchanges.as_array().unwrap().iter().find(|e| (e["state"] == "done" && e["presentation"]["dcql"].is_object()) || e["state"] == "abandoned").cloned()
    })
    .await
    .expect("Credo did not finish the DCQL proof exchange");
    assert_eq!(verified["isVerified"], true, "{verified}");
    next_event(&mut events, |e| match e {
        AgentEvent::ProofExchangeUpdated { exchange } if exchange.state == owt_holder::ProofExchangeState::Done => Some(()),
        _ => None,
    })
    .await;

    assert_eq!(agent.credentials().len(), 2);
    credo.assert_no_failures().await;
}

/// Live: Credo accepts the wallet's invitation and talks to it over the Cloudflare mediator's WebSocket, including a
/// message of 64 KB.
#[tokio::test]
async fn cloudflare_mediator_live_with_credo() {
    let Some(invitation) = cloudflare_invitation().await else { return };
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = cloudflare_wallet(&invitation, true).await;

    let ours = agent.create_invitation(Some("Wallet behind Cloudflare"), None, false).await.unwrap();
    assert_eq!(agent.mediator_keylist().await.unwrap(), vec![ours.did.clone()]);
    let accepted = credo.call("POST", "/receive-invitation", json!({ "url": ours.url })).await;
    let credo_connection = match accepted["connection"].as_object() {
        Some(_) => accepted["connection"].clone(),
        None => credo.wait_for_connection(|d| same(d, &ours.did)).await,
    };
    credo.call("POST", "/ping", json!({ "connectionId": credo_connection["id"] })).await;
    let connection = next_event(&mut events, |e| match e {
        AgentEvent::ConnectionCreated { connection } if same(&connection.our_did, &ours.did) => Some(connection.clone()),
        _ => None,
    })
    .await;
    credo.wait_for_received(|r| r["kind"] == "trust-ping-response").await;

    let large = "x".repeat(64 * 1024);
    for content in ["pushed by the mediator", large.as_str()] {
        credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": content })).await;
        let message = next_event(&mut events, |e| match e {
            AgentEvent::BasicMessageReceived { message } if message.content == content => Some(message.clone()),
            _ => None,
        })
        .await;
        assert_eq!(message.connection_id, connection.id);
    }
    agent.send_basic_message(&connection.id, "and back to Credo").await.unwrap();
    credo.wait_for_received(|r| r["kind"] == "basic-message" && r["content"] == "and back to Credo").await;
    assert_eq!(agent.pickup().await.unwrap(), 0, "nothing left queued");
    credo.assert_no_failures().await;
}

/// The lost laptop: a wallet behind the Cloudflare mediator, backed up to a folder, holding a credential from Credo,
/// disappears; Credo writes to it meanwhile. Restored from the backup on another machine, it gets the message that
/// waited at the mediator and proves the credential with its restored holder key (a Key Binding JWT Credo verifies).
#[tokio::test]
async fn cloudflare_mediator_restore_from_backup() {
    let Some(invitation) = cloudflare_invitation().await else { return };
    let Some(credo) = Credo::start().await else { return };
    let dir = std::env::temp_dir().join(format!("owt-restore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let folder = dir.join("backups");
    std::fs::create_dir_all(&folder).unwrap();
    let open = |name: &str, unlock: &owt_holder::Unlock| {
        Agent::open(AgentConfig { data_file: Some(dir.join(name)), unlock: Some(unlock.clone()), ..Default::default() }).unwrap()
    };
    let pick_up_in_background = |agent: &Agent| {
        let agent = agent.clone();
        tokio::spawn(async move {
            loop {
                let _ = agent.pickup().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
    };

    let laptop_unlock = owt_holder::Unlock::KeyStore(std::sync::Arc::new(owt_holder::MemoryKeyStore::default()));
    let laptop = open("laptop.owt", &laptop_unlock);
    let mut events = laptop.subscribe();
    laptop.connect_mediator(&invitation).await.unwrap();
    let recovery_key = laptop.set_up_backup(Some(folder.clone())).unwrap().display();
    let polling = pick_up_in_background(&laptop);
    let credo_invitation = credo.call("POST", "/invitation", json!({ "goal": "Credo issuer" })).await;
    let connection = laptop.accept_invitation(credo_invitation["url"].as_str().unwrap()).await.unwrap();
    next_event(&mut events, |e| matches!(e, AgentEvent::TrustPingResponseReceived { .. }).then_some(())).await;
    let credo_connection = credo.wait_for_connection(|d| same(d, &connection.our_did)).await;
    issue_identity(&laptop, &mut events, &credo, &credo_connection).await;
    let backup_file = laptop.backup_status().unwrap().file.unwrap();

    // The laptop is gone; Credo writes anyway, and the message waits at the mediator
    polling.abort();
    let _ = polling.await;
    drop(events);
    drop(laptop);
    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": "while you were away" })).await;

    // Restored on another machine
    let unlock = owt_holder::Unlock::passphrase("restored machine passphrase");
    owt_holder::backup::restore(&std::fs::read(&backup_file).unwrap(), &recovery_key, &dir.join("restored.owt"), &unlock).unwrap();
    let restored = open("restored.owt", &unlock);
    let mut events = restored.subscribe();
    assert_eq!(restored.credentials().len(), 1);
    let message = pickup_until(&restored, &mut events, |e| match e {
        AgentEvent::BasicMessageReceived { message } => Some(message.clone()),
        _ => None,
    })
    .await;
    assert_eq!((message.content.as_str(), message.connection_id.as_str()), ("while you were away", connection.id.as_str()));
    let _polling = pick_up_in_background(&restored);

    credo
        .call("POST", "/request-proof", json!({
            "connectionId": credo_connection["id"],
            "dcqlQuery": { "credentials": [{
                "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] },
                "claims": [{ "path": ["given_name"] }]
            }] }
        }))
        .await;
    let request = next_event(&mut events, |e| match e {
        AgentEvent::ProofRequested { exchange, can_answer: true } => Some(exchange.clone()),
        _ => None,
    })
    .await;
    restored.accept_proof_request(&request.id, &Default::default()).await.unwrap();
    let verified = poll(|| async {
        let exchanges = credo.call("GET", "/proof-exchanges", json!({})).await;
        exchanges.as_array().unwrap().iter().find(|e| e["state"] == "done" || e["state"] == "abandoned").cloned()
    })
    .await
    .expect("Credo did not finish the proof exchange");
    assert_eq!(verified["isVerified"], true, "{verified}");
    credo.assert_no_failures().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// --- OpenID4VCI -------------------------------------------------------------------------------------------------

/// Credo as an OpenID4VCI issuer: a credential offer link for an SD-JWT VC with these claims.
async fn openid_offer(credo: &Credo, claims: Value, tx_code: bool) -> (String, Option<String>, String) {
    let offer = credo
        .call("POST", "/oid4vci/offer", json!({ "vct": VCT, "claims": claims, "txCode": if tx_code { json!("000000") } else { Value::Null } }))
        .await;
    (offer["offer"].as_str().unwrap().to_string(), offer["txCode"].as_str().map(str::to_string), offer["sessionId"].as_str().unwrap().to_string())
}

/// Pre-authorized code flow with a transaction code: a wrong code may be retried; the credential is bound to our
/// key, and Credo then verifies a DIDComm presentation of it.
#[tokio::test]
async fn openid4vci_pre_authorized_with_tx_code() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events, _, credo_connection) = connected(&credo).await;
    let claims = json!({ "given_name": "Ann", "age_over_18": true });
    let (link, tx_code, session) = openid_offer(&credo, claims.clone(), true).await;
    let tx_code = tx_code.expect("Credo made a transaction code");
    assert!(owt_holder::oid4vci::is_offer_link(&link));

    let offer = agent.receive_openid_offer(&link).await.unwrap();
    assert_eq!(offer.state, owt_holder::OpenIdOfferState::OfferReceived);
    assert_eq!(offer.issuer_name.as_deref(), Some("Credo test issuer"));
    assert_eq!(offer.credentials.len(), 1);
    assert_eq!(offer.credentials[0].vct.as_deref(), Some(VCT));
    assert!(offer.credentials[0].unsupported.is_none(), "{:?}", offer.credentials[0]);
    assert_eq!(offer.tx_code.as_ref().and_then(|t| t.length), Some(tx_code.len() as u64));
    // What the app sees carries no code
    assert!(offer.public().get("pre_authorized_code").is_none());

    let missing = agent.accept_openid_offer(&offer.id, None).await.unwrap_err();
    assert!(missing.to_string().contains("transaction code"), "{missing}");
    let wrong = agent.accept_openid_offer(&offer.id, Some("000000")).await.unwrap_err();
    assert!(wrong.to_string().contains("invalid_grant"), "{wrong}");
    assert_eq!(agent.openid_offer(&offer.id).unwrap().state, owt_holder::OpenIdOfferState::OfferReceived);

    let done = agent.accept_openid_offer(&offer.id, Some(&tx_code)).await.unwrap();
    assert_eq!(done.state, owt_holder::OpenIdOfferState::Done, "{:?}", done.error);
    assert_eq!(done.credential_ids.len(), 1);
    let received = credential_received(&mut events).await;
    assert_eq!(received.id, done.credential_ids[0]);
    assert_eq!(received.claims.get("given_name"), Some(&json!("Ann")));
    let state = credo.call("POST", "/oid4vci/session", json!({ "id": session })).await;
    assert_eq!(state["state"], "Completed", "{state}");

    // The credential works over DIDComm too: Credo checks the key binding
    credo
        .call("POST", "/request-proof", json!({
            "connectionId": credo_connection["id"],
            "dcqlQuery": { "credentials": [{
                "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] },
                "claims": [{ "path": ["given_name"] }]
            }] }
        }))
        .await;
    let request = next_event(&mut events, |e| match e {
        AgentEvent::ProofRequested { exchange, can_answer: true } => Some(exchange.clone()),
        _ => None,
    })
    .await;
    agent.accept_proof_request(&request.id, &Default::default()).await.unwrap();
    let verified = poll(|| async {
        let exchanges = credo.call("GET", "/proof-exchanges", json!({})).await;
        exchanges.as_array().unwrap().iter().find(|e| e["state"] == "done" || e["state"] == "abandoned").cloned()
    })
    .await
    .expect("Credo did not finish the proof exchange");
    assert_eq!(verified["isVerified"], true, "{verified}");
    credo.assert_no_failures().await;
}

/// No transaction code; declining sends nothing, and a redeemed or declined offer can't be accepted again.
#[tokio::test]
async fn openid4vci_without_tx_code_and_decline() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, _events) = wallet().await;
    let (link, tx_code, _) = openid_offer(&credo, json!({ "given_name": "Bo" }), false).await;
    assert!(tx_code.is_none());
    let offer = agent.receive_openid_offer(&link).await.unwrap();
    assert!(offer.tx_code.is_none());
    let done = agent.accept_openid_offer(&offer.id, None).await.unwrap();
    assert_eq!(done.state, owt_holder::OpenIdOfferState::Done, "{:?}", done.error);
    assert_eq!(agent.credentials().len(), 1);
    assert!(agent.accept_openid_offer(&offer.id, None).await.is_err());

    let (link, _, session) = openid_offer(&credo, json!({ "given_name": "Cy" }), false).await;
    let offer = agent.receive_openid_offer(&link).await.unwrap();
    assert_eq!(agent.decline_openid_offer(&offer.id).unwrap().state, owt_holder::OpenIdOfferState::Declined);
    assert!(agent.accept_openid_offer(&offer.id, None).await.is_err());
    let state = credo.call("POST", "/oid4vci/session", json!({ "id": session })).await;
    // Fetched (to show the user), never redeemed
    assert_eq!(state["state"], "OfferUriRetrieved", "{state}");
    assert_eq!(agent.credentials().len(), 1);

    // Not an https issuer: refused before anything is fetched
    let plain = "openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22http%3A%2F%2Fissuer.example%22%2C%22credential_configuration_ids%22%3A%5B%22x%22%5D%7D";
    let refused = agent.receive_openid_offer(plain).await.unwrap_err();
    assert!(refused.to_string().contains("https"), "{refused}");
}

/// Batches, deferred credentials with refreshed tokens, and encryption, of SD-JWT VCs and mdocs; and Credo as verifier
/// takes every copy.
#[tokio::test]
async fn openid4vci_batches_deferred_and_encrypted() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, _events) = wallet().await;
    let root = credo.call("GET", "/x509/issuer-root", json!({})).await;
    agent.trust_certificate_for(root["root"].as_str().unwrap(), &[owt_holder::oid4vp::TrustUse::Issuers]).unwrap();
    // Shorter than the wallet has patience with: it refreshes the token each time it asks
    credo.call("POST", "/oid4vci/token-lifetime", json!({ "seconds": 4 })).await;
    let mdl = json!({ "org.iso.18013.5.1": { "given_name": "Ann" } });
    let offers = [
        (json!({ "vct": VCT, "claims": { "given_name": "Ann" }, "batchSize": 3, "encryption": "required", "defer": true, "refresh": true }), 3),
        (json!({ "doctype": "org.iso.18013.5.1.mDL", "claims": mdl, "batchSize": 2, "encryption": "offered", "defer": true, "refresh": true }), 2),
        (json!({ "vct": VCT, "claims": { "given_name": "Bo" }, "encryption": "required" }), 1),
        // An access token is all there is, but it lasts
        (json!({ "vct": VCT, "claims": { "given_name": "Cy" }, "defer": true }), 1),
    ];
    for (at, (offer, copies)) in offers.into_iter().enumerate() {
        if offer["refresh"].is_null() {
            credo.call("POST", "/oid4vci/token-lifetime", json!({ "seconds": 60 })).await;
        }
        let made = credo.call("POST", "/oid4vci/offer", offer.clone()).await;
        let received = agent.receive_openid_offer(made["offer"].as_str().unwrap()).await.unwrap();
        let mut done = agent.accept_openid_offer(&received.id, None).await.unwrap();
        if offer["defer"] == true {
            for provided in [false, true] {
                assert_eq!((done.state, &done.error), (owt_holder::OpenIdOfferState::Waiting, &None), "{offer}");
                if provided {
                    credo.call("POST", "/oid4vci/provide", json!({ "id": made["sessionId"] })).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1600)).await;
                done = agent.collect_openid_offer(&received.id).await.unwrap();
            }
        }
        assert_eq!((done.state, &done.error), (owt_holder::OpenIdOfferState::Done, &None), "{offer}");
        assert_eq!(credo.call("POST", "/oid4vci/session", json!({ "id": made["sessionId"] })).await["state"], "Completed");
        let credentials = agent.credentials();
        assert_eq!((credentials.len(), credentials[at].copies, credentials[at].unused_copies), (at + 1, copies, copies));
    }
    // Each copy is good, bound to its own key
    for (query, credential, copies) in [
        (json!({ "id": "c", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] }, "claims": [{ "path": ["given_name"], "values": ["Ann"] }] }), 0, 3),
        (json!({ "id": "c", "format": "mso_mdoc", "meta": { "doctype_value": "org.iso.18013.5.1.mDL" }, "claims": [{ "path": ["org.iso.18013.5.1", "given_name"] }] }), 1, 2),
    ] {
        for shown in 1..=copies {
            let request = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": { "credentials": [query] } })).await;
            let received = agent.receive_openid_request(request["request"].as_str().unwrap()).await.unwrap();
            agent.accept_openid_request(&received.id, &Default::default()).await.unwrap();
            let session = openid_session(&credo, request["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
            assert_eq!(session["state"], "ResponseVerified", "{session}");
            assert_eq!(agent.credentials()[credential].unused_copies, copies - shown);
        }
    }
}

// --- OpenID4VP --------------------------------------------------------------------------------------------------

/// A wallet holding an SD-JWT VC from Credo's OpenID4VCI issuer.
async fn openid_holder(credo: &Credo) -> (Agent, broadcast::Receiver<AgentEvent>) {
    let (agent, events) = wallet().await;
    let (link, _, _) = openid_offer(credo, json!({ "given_name": "Ann", "family_name": "Smith", "age_over_18": true }), false).await;
    let offer = agent.receive_openid_offer(&link).await.unwrap();
    agent.accept_openid_offer(&offer.id, None).await.unwrap();
    (agent, events)
}

fn identity_query() -> Value {
    json!({ "credentials": [{
        "id": "identity", "format": "dc+sd-jwt", "meta": { "vct_values": [VCT] },
        "claims": [{ "path": ["given_name"] }, { "path": ["age_over_18"], "values": [true] }]
    }] })
}

async fn openid_session(credo: &Credo, session: &str, done: &[&str]) -> Value {
    poll(|| async {
        let s = credo.call("POST", "/oid4vp/session", json!({ "id": session })).await;
        done.contains(&s["state"].as_str().unwrap_or_default()).then_some(s)
    })
    .await
    .expect("the verification session did not finish")
}

/// Credo's default: a request object signed with its did:key, answered encrypted (direct_post.jwt) to its P-256
/// key. Credo decrypts it and verifies the SD-JWT, its disclosures and the key binding.
#[tokio::test]
async fn openid4vp_encrypted_response_to_credo() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = openid_holder(&credo).await;
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query() })).await;
    let link = created["request"].as_str().unwrap();
    assert!(owt_holder::oid4vp::is_request_link(link));

    let request = agent.receive_openid_request(link).await.unwrap();
    assert!(request.signed);
    assert!(request.verifier.starts_with("did:key:"), "{}", request.verifier);
    assert_eq!(request.verifier_name.as_deref(), Some("Credo test verifier"));
    assert!(request.public().get("nonce").is_none());
    let can_answer = next_event(&mut events, |e| match e {
        AgentEvent::OpenIdRequestUpdated { can_answer, .. } => Some(*can_answer),
        _ => None,
    })
    .await;
    assert!(can_answer);
    let preview = agent.openid_request_preview(&request.id, &Default::default()).unwrap();
    let disclosed: Vec<Value> = preview["identity"].disclosed.iter().map(|(path, _)| json!(path)).collect();
    assert_eq!(disclosed, vec![json!(["given_name"]), json!(["age_over_18"])]);

    let sent = agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    assert_eq!(sent.state, owt_holder::OpenIdRequestState::PresentationSent);
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");
    let claims = &session["dcql"]["presentations"]["identity"][0]["claims"];
    assert_eq!(claims["given_name"], "Ann", "{session}");
    assert!(claims.get("family_name").is_none(), "not asked for, not disclosed: {claims}");
    assert!(agent.accept_openid_request(&request.id, &Default::default()).await.is_err(), "answered once only");
}

/// Plain direct_post; and a declined request tells the verifier, and shares nothing.
#[tokio::test]
async fn openid4vp_direct_post_and_decline() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, _events) = openid_holder(&credo).await;
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query(), "responseMode": "direct_post" })).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    // Only what was chosen, for what it was chosen for: nothing more goes out with it
    let other = [("another".to_string(), agent.credentials()[0].id.clone())].into();
    assert!(agent.accept_openid_request(&request.id, &other).await.is_err());
    agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");

    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query() })).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    let declined = agent.decline_openid_request(&request.id).await.unwrap();
    assert_eq!(declined.state, owt_holder::OpenIdRequestState::Declined);
    let session = credo.call("POST", "/oid4vp/session", json!({ "id": created["sessionId"] })).await;
    assert_ne!(session["state"], "ResponseVerified", "{session}");

    // A query nothing answers: the preview says so, and accepting sends nothing
    let none = json!({ "credentials": [{ "id": "x", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/Other"] } }] });
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": none })).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    assert!(agent.openid_request_preview(&request.id, &Default::default()).is_err());
    assert!(agent.accept_openid_request(&request.id, &Default::default()).await.is_err());
}

/// A payment to agree to: Credo verifies what our wallet signed of it.
#[tokio::test]
async fn openid4vp_transaction_data_from_credo() {
    let Some(credo) = Credo::start().await else { return };
    let agent = Agent::open(AgentConfig { transaction_types: owt_holder::TransactionType::known(), ..Default::default() }).unwrap();
    let (link, _, _) = openid_offer(&credo, json!({ "given_name": "Ann", "family_name": "Smith", "age_over_18": true }), false).await;
    let offer = agent.receive_openid_offer(&link).await.unwrap();
    agent.accept_openid_offer(&offer.id, None).await.unwrap();
    for alg in [None, Some(json!(["sha-256"]))] {
        let mut payment = json!({
            "type": "org.waltid.transaction-data.payment-authorization", "credential_ids": ["identity"],
            "merchant_name": "Shop", "amount": "42.00", "currency": "EUR",
        });
        if let Some(alg) = alg {
            payment["transaction_data_hashes_alg"] = alg;
        }
        let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query(), "transactionData": [payment] })).await;
        let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
        assert_eq!(request.transactions[0].details[1], ("Amount".to_string(), "42.00".to_string()));
        agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
        let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
        assert_eq!(session["transactionData"], json!([{ "decoded": payment, "credentialId": "identity" }]), "{session}");
    }
}

/// An unsigned request (redirect_uri client) is taken only when the answer goes back to that URI; one claiming a
/// DID without a signature is refused.
#[tokio::test]
async fn openid4vp_unsigned_requests() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, _events) = openid_holder(&credo).await;
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query(), "unsigned": true })).await;
    let link = created["request"].as_str().unwrap();
    let request = agent.receive_openid_request(link).await.unwrap();
    assert!(!request.signed);
    assert!(request.client_id.starts_with("redirect_uri:"), "{}", request.client_id);
    agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");

    let forged = format!(
        "openid4vp://?client_id={}&response_type=vp_token&response_mode=direct_post&response_uri={}&nonce=n&dcql_query={}",
        urlencode("decentralized_identifier:did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"),
        urlencode("http://127.0.0.1:9/cb"),
        urlencode(&identity_query().to_string())
    );
    let refused = agent.receive_openid_request(&forged).await.unwrap_err();
    assert!(refused.to_string().contains("unsigned"), "{refused}");
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// An issuer that takes ES256 proofs only and signs with a P-256 did:key: the credential is bound to a P-256 key
/// of ours, and a verifier signing its request with ES256 gets an ES256 Key Binding JWT, which Credo verifies.
#[tokio::test]
async fn openid4vc_with_p256_keys() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, _events) = wallet().await;
    let offer = credo
        .call("POST", "/oid4vci/offer", json!({
            "vct": VCT, "claims": { "given_name": "Ann", "age_over_18": true }, "proofAlgs": ["ES256"], "issuerKey": "P-256"
        }))
        .await;
    let received = agent.receive_openid_offer(offer["offer"].as_str().unwrap()).await.unwrap();
    assert!(received.credentials[0].unsupported.is_none(), "{:?}", received.credentials[0]);
    let done = agent.accept_openid_offer(&received.id, None).await.unwrap();
    assert_eq!(done.state, owt_holder::OpenIdOfferState::Done, "{:?}", done.error);
    let credential = &agent.credentials()[0];
    assert!(credential.issuer.starts_with("did:key:zDn"), "a P-256 issuer: {}", credential.issuer);
    let cnf = credential.claims["cnf"].to_string();
    assert!(cnf.contains("did:key:zDn") || cnf.contains("P-256"), "bound to a P-256 key: {cnf}");

    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query(), "signerKey": "P-256" })).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    assert!(request.verifier.starts_with("did:key:zDn"), "{}", request.verifier);
    agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");
}

/// A verifier identified by its X.509 certificate (x509_san_dns, x509_hash), as EU verifiers are: refused until
/// the wallet trusts its CA, then checked (chain, signature, DNS name or hash) and answered.
#[tokio::test]
async fn openid4vp_x509_verifier() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, _events) = openid_holder(&credo).await;
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query(), "x509": "san_dns" })).await;
    let link = created["request"].as_str().unwrap();
    assert!(link.contains("client_id=x509_san_dns%3Alocalhost"), "{link}");
    let untrusted = agent.receive_openid_request(link).await.unwrap_err();
    assert!(untrusted.to_string().contains("Trusted verifiers"), "{untrusted}");
    assert!(agent.openid_requests().is_empty());

    let ca = credo.call("GET", "/x509/verifier-root", json!({})).await;
    let trusted = agent.trust_certificate(ca["root"].as_str().unwrap()).unwrap();
    assert!(trusted.is_ca);
    assert_eq!(agent.trust_certificate(ca["root"].as_str().unwrap()).unwrap().sha256, trusted.sha256, "trusting twice keeps one");
    assert_eq!(agent.trusted_certificates().len(), 1);

    // A request object can be fetched once: ask for a new one
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query(), "x509": "san_dns" })).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    assert_eq!(request.verifier, "localhost");
    let certificate = request.certificate.as_ref().expect("the certificate it was checked with");
    assert!(certificate.subject.contains("CN=Credo test verifier"), "{certificate:?}");
    assert!(certificate.trusted_via.contains("Credo test verifier CA"), "{certificate:?}");
    agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");

    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query(), "x509": "hash" })).await;
    let link = created["request"].as_str().unwrap();
    assert!(link.contains(&format!("x509_hash%3A{}", ca["leafSha256"].as_str().unwrap())), "{link}");
    let request = agent.receive_openid_request(link).await.unwrap();
    assert_eq!(request.verifier, "Credo test verifier");
    agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");

    agent.untrust_certificate(&trusted.sha256).unwrap();
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query(), "x509": "san_dns" })).await;
    assert!(agent.receive_openid_request(created["request"].as_str().unwrap()).await.is_err());
}

// --- OpenID4VCI sign-in (authorization code flow) ----------------------------------------------------------------

const REDIRECT_URI: &str = "org.openwallet.owt:/sign-in";

/// The user's browser: follows the issuer's redirects (its sign-in page signs everyone in at once) until they come
/// back to the wallet, and returns that URL.
async fn browse_until_redirected(start: &str, redirect_prefix: &str) -> String {
    let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let mut url = start.to_string();
    for _ in 0..10 {
        if url.starts_with(redirect_prefix) {
            return url;
        }
        let response = http.get(&url).send().await.unwrap();
        let location = response.headers().get("location").unwrap_or_else(|| panic!("no redirect from {url}: {}", response.status())).to_str().unwrap().to_string();
        url = reqwest::Url::parse(&url).unwrap().join(&location).unwrap().to_string();
    }
    panic!("too many redirects")
}

/// An offer that needs a sign-in: PAR, PKCE, DPoP, the issuer's state; a forged or replayed answer is refused.
#[tokio::test]
async fn openid4vci_sign_in() {
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;
    let offer = credo.call("POST", "/oid4vci/offer", json!({ "vct": VCT, "claims": { "given_name": "Ann" }, "signIn": true })).await;
    let received = agent.receive_openid_offer(offer["offer"].as_str().unwrap()).await.unwrap();
    assert!(received.sign_in);
    assert!(received.public().get("pending").is_none());
    let refused = agent.accept_openid_offer(&received.id, None).await.unwrap_err();
    assert!(refused.to_string().contains("sign in"), "{refused}");

    let sign_in = agent.begin_openid_sign_in(&received.id, REDIRECT_URI).await.unwrap();
    assert!(sign_in.contains("request_uri="), "pushed: {sign_in}");
    let back = browse_until_redirected(&sign_in, REDIRECT_URI).await;
    assert!(back.contains("code=") && back.contains("state="), "{back}");

    // Another state, or another server's iss: not ours
    let forged_state = back.replace("state=", "state=x");
    assert!(agent.complete_openid_sign_in(&forged_state).await.unwrap_err().to_string().contains("no sign-in waits"));
    let mixed_up = reqwest::Url::parse_with_params(REDIRECT_URI, reqwest::Url::parse(&back).unwrap().query_pairs().map(|(k, v)| (k.to_string(), if k == "iss" { "https://evil.example".to_string() } else { v.to_string() }))).unwrap();
    if back.contains("iss=") {
        assert!(agent.complete_openid_sign_in(mixed_up.as_str()).await.unwrap_err().to_string().contains("not the issuer's sign-in"));
    }

    let done = agent.complete_openid_sign_in(&back).await.unwrap();
    assert_eq!(done.state, owt_holder::OpenIdOfferState::Done, "{:?}", done.error);
    let credential = credential_received(&mut events).await;
    assert_eq!(credential.claims.get("given_name"), Some(&json!("Ann")));
    assert!(agent.complete_openid_sign_in(&back).await.is_err(), "an answer counts once");

    // The user cancels at the issuer: the offer waits for another try
    let offer = credo.call("POST", "/oid4vci/offer", json!({ "vct": VCT, "claims": { "given_name": "Bo" }, "signIn": true })).await;
    let received = agent.receive_openid_offer(offer["offer"].as_str().unwrap()).await.unwrap();
    let sign_in = agent.begin_openid_sign_in(&received.id, REDIRECT_URI).await.unwrap();
    let state = browse_until_redirected(&sign_in, REDIRECT_URI).await;
    let state = reqwest::Url::parse(&state).unwrap().query_pairs().find(|(k, _)| k == "state").unwrap().1.to_string();
    let cancelled = format!("{REDIRECT_URI}?error=access_denied&state={state}");
    assert!(agent.complete_openid_sign_in(&cancelled).await.unwrap_err().to_string().contains("access_denied"));
    let after = agent.openid_offer(&received.id).unwrap();
    assert_eq!(after.state, owt_holder::OpenIdOfferState::OfferReceived);
    assert!(after.error.is_some());
}

// --- Credential status (revocation) --------------------------------------------------------------------------------

async fn status_changed(events: &mut broadcast::Receiver<AgentEvent>) -> owt_holder::CredentialSummary {
    next_event(events, |e| match e {
        AgentEvent::CredentialStatusChanged { credential } => Some(credential.clone()),
        _ => None,
    })
    .await
}

/// An SD-JWT VC with a Token Status List entry (Credo's list, signed by the issuer): valid when issued, and Credo's
/// verifier accepts it; revoked, it isn't offered to verifiers any more; suspended, then valid again.
#[tokio::test]
async fn token_status_list_revocation() {
    use owt_vc::status::Status;
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;
    let list = credo.call("POST", "/status-list", json!({ "bits": 2 })).await;
    let status = json!({ "status_list": { "idx": 3, "uri": list["uri"] } });
    let offer = credo
        .call("POST", "/oid4vci/offer", json!({ "vct": VCT, "claims": { "given_name": "Ann", "age_over_18": true }, "status": status }))
        .await;
    let received = agent.receive_openid_offer(offer["offer"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_offer(&received.id, None).await.unwrap();
    let credential = credential_received(&mut events).await;
    assert!(credential.has_status);
    let checked = credential.status.clone().expect("checked on arrival");
    assert_eq!(checked.status, Some(Status::Valid), "{checked:?}");

    // Valid: Credo's verifier checks the list too
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query() })).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");

    // Revoked: seen on the next check (the cached list is forgotten here; it would expire on its own)
    credo.call("POST", "/status-list/set", json!({ "id": list["id"], "index": 3, "status": 1 })).await;
    assert_eq!(agent.check_credential_status(&credential.id).await.unwrap().unwrap().status, Some(Status::Valid), "cached");
    agent.forget_status_lists();
    let revoked = agent.check_credential_status(&credential.id).await.unwrap().unwrap();
    assert_eq!(revoked.status, Some(Status::Revoked));
    assert!(!revoked.is_usable());
    assert_eq!(status_changed(&mut events).await.status.unwrap().status, Some(Status::Revoked));
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query() })).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    assert!(agent.openid_request_preview(&request.id, &Default::default()).is_err(), "a revoked credential isn't offered");

    // Suspended, then valid again
    credo.call("POST", "/status-list/set", json!({ "id": list["id"], "index": 3, "status": 2 })).await;
    agent.forget_status_lists();
    assert_eq!(agent.check_credential_statuses().await.unwrap(), 1);
    assert_eq!(agent.credentials()[0].status.as_ref().unwrap().status, Some(Status::Suspended));
    credo.call("POST", "/status-list/set", json!({ "id": list["id"], "index": 3, "status": 0 })).await;
    agent.forget_status_lists();
    assert_eq!(agent.check_credential_statuses().await.unwrap(), 0);
    assert!(agent.openid_request_preview(&request.id, &Default::default()).is_ok());

    // A list that can't be fetched: the last known status stays, and the error is kept
    let other = credo.call("POST", "/oid4vci/offer", json!({ "vct": VCT, "claims": { "given_name": "Bo" }, "status": { "status_list": { "idx": 0, "uri": format!("{}-missing", list["uri"].as_str().unwrap()) } } })).await;
    let received = agent.receive_openid_offer(other["offer"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_offer(&received.id, None).await.unwrap();
    let unchecked = credential_received(&mut events).await;
    let status = unchecked.status.unwrap();
    assert_eq!(status.status, None);
    assert!(status.error.as_deref().unwrap().contains("404"), "{status:?}");
    assert!(status.is_usable(), "unknown is not revoked");
}

/// An SD-JWT VC from an X.509 issuer (Credo, its certificate under a CA the wallet trusts for issuers), with Token
/// Status Lists as CWTs (the form mdoc uses too) and JWTs signed with X.509 certificates: the issuer's own, or one
/// its CA delegated to sign status lists. A certificate without that delegation, or a list signed with a DID, is
/// refused.
#[tokio::test]
async fn x509_issuer_status_lists() {
    use owt_holder::oid4vp::TrustUse;
    use owt_vc::status::Status;
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;
    let root = credo.call("GET", "/x509/issuer-root", json!({})).await;
    let root = root["root"].as_str().unwrap();
    let list = |format: &'static str, signer: &'static str| {
        let credo = &credo;
        async move { credo.call("POST", "/status-list", json!({ "bits": 2, "format": format, "signer": signer })).await }
    };
    let offer = |list: &Value, idx: u64| {
        let (credo, uri) = (&credo, list["uri"].clone());
        async move {
            let status = json!({ "status_list": { "idx": idx, "uri": uri } });
            credo.call("POST", "/oid4vci/offer", json!({ "vct": VCT, "issuer": "x509", "claims": { "given_name": "Ann", "age_over_18": true }, "status": status })).await
        }
    };

    // Trusted for verifiers only: the issuer isn't trusted
    agent.trust_certificate(root).unwrap();
    let cwt = list("cwt", "issuer").await;
    let created = offer(&cwt, 5).await;
    let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
    let refused = agent.accept_openid_offer(&received.id, None).await.unwrap_err().to_string();
    assert!(refused.contains("Trusted issuers"), "{refused}");
    let trusted = agent.trust_certificate_for(root, &[TrustUse::Issuers]).unwrap();
    assert_eq!(trusted.uses, vec![TrustUse::Verifiers, TrustUse::Issuers]);

    // A CWT list signed with the issuer's certificate
    let created = offer(&cwt, 5).await;
    let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_offer(&received.id, None).await.unwrap();
    let credential = credential_received(&mut events).await;
    assert!(credential.issuer.starts_with("http://localhost:"), "{}", credential.issuer);
    assert_eq!(credential.status.clone().unwrap().status, Some(Status::Valid), "{:?}", credential.status);
    credo.call("POST", "/status-list/set", json!({ "id": cwt["id"], "index": 5, "status": 1 })).await;
    agent.forget_status_lists();
    assert_eq!(agent.check_credential_status(&credential.id).await.unwrap().unwrap().status, Some(Status::Revoked));

    // Signed by a certificate delegated to sign status lists: as a CWT, and as a JWT
    for format in ["cwt", "jwt"] {
        let delegated = list(format, "delegate").await;
        let created = offer(&delegated, 2).await;
        let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
        agent.accept_openid_offer(&received.id, None).await.unwrap();
        let credential = credential_received(&mut events).await;
        assert_eq!(credential.status.clone().unwrap().status, Some(Status::Valid), "{format}: {:?}", credential.status);
        credo.call("POST", "/status-list/set", json!({ "id": delegated["id"], "index": 2, "status": 2 })).await;
        agent.forget_status_lists();
        assert_eq!(agent.check_credential_status(&credential.id).await.unwrap().unwrap().status, Some(Status::Suspended), "{format}");
    }

    // A JWT list signed with the issuer's certificate: Credo's verifier checks it too
    let jwt = list("jwt", "issuer").await;
    let created = offer(&jwt, 7).await;
    let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_offer(&received.id, None).await.unwrap();
    let credential = credential_received(&mut events).await;
    assert_eq!(credential.status.clone().unwrap().status, Some(Status::Valid), "{:?}", credential.status);
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": identity_query() })).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");

    // Refused: a certificate not delegated to sign status lists, and a list signed with a DID
    for (format, signer, expected) in [("cwt", "undelegated", "delegated"), ("jwt", "did", "DID")] {
        let other = list(format, signer).await;
        let created = offer(&other, 1).await;
        let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
        agent.accept_openid_offer(&received.id, None).await.unwrap();
        let status = credential_received(&mut events).await.status.unwrap();
        assert_eq!(status.status, None, "{signer}");
        assert!(status.error.as_deref().unwrap().contains(expected), "{signer}: {status:?}");
    }
}

/// mdocs signed with P-384 (ES384) and Ed25519 (EdDSA) document signer certificates, and an mdoc bound to an
/// Ed25519 device key (an issuer that takes only EdDSA proofs): received, and presented to Credo.
#[tokio::test]
async fn mdoc_algorithms() {
    use owt_holder::oid4vp::TrustUse;
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;
    let root = credo.call("GET", "/x509/issuer-root", json!({})).await;
    agent.trust_certificate_for(root["root"].as_str().unwrap(), &[TrustUse::Issuers]).unwrap();
    let pid = "eu.europa.ec.eudi.pid.1";
    let cases = [
        ("P-384", json!(["ES256"])),
        ("Ed25519", json!(["ES256"])),
        ("Ed25519", json!(["EdDSA"])),
    ];
    for (signer, proof_algs) in cases {
        let doctype = format!("{pid}.{}.{}", signer.to_lowercase(), proof_algs[0].as_str().unwrap().to_lowercase());
        let created = credo
            .call("POST", "/oid4vci/offer", json!({ "doctype": doctype, "mdocSigner": signer, "proofAlgs": proof_algs, "claims": { (pid): { "age_over_18": true, "family_name": "Hidden" } } }))
            .await;
        let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
        agent.accept_openid_offer(&received.id, None).await.unwrap_or_else(|e| panic!("{signer} signer, {proof_algs} device: {e}"));
        let credential = credential_received(&mut events).await;
        assert_eq!(credential.claims[pid]["age_over_18"], true);
        let query = json!({ "credentials": [{ "id": "pid", "format": "mso_mdoc", "meta": { "doctype_value": doctype }, "claims": [{ "path": [pid, "age_over_18"], "intent_to_retain": false }] }] });
        let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": query })).await;
        let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
        agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
        let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified", "Error"]).await;
        assert_eq!(session["state"], "ResponseVerified", "{signer} signer, {proof_algs} device: {session}");
        assert_eq!(session["dcql"]["presentations"]["pid"][0]["claims"], json!({ (&doctype): { (pid): { "age_over_18": true } } }));
    }
}

/// A JSON-LD credential with a Bitstring Status List entry: the list is a credential the issuer signs (Credo
/// signs it). Revoked, it isn't offered for a Presentation Exchange request. (Credo 0.8 alpha refuses to verify any
/// JSON-LD credential with a credentialStatus, so the wallet declines rather than answers here.)
#[tokio::test]
async fn bitstring_status_list_revocation() {
    use owt_vc::status::Status;
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events, _, credo_connection) = connected(&credo).await;
    let issuer = issuer_did(&credo).await;
    let list = credo.call("POST", "/bitstring-list", json!({ "issuer": issuer })).await;
    let mut credential = ld_credential(&issuer);
    credential["@context"].as_array_mut().unwrap().push(list["context"].clone());
    credential["credentialStatus"] = json!({
        "id": format!("{}#94", list["uri"].as_str().unwrap()),
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "94",
        "statusListCredential": list["uri"],
    });
    credo
        .call("POST", "/offer-ld-credential", json!({ "connectionId": credo_connection["id"], "credential": credential, "proofType": "Ed25519Signature2018" }))
        .await;
    let offer = next_event(&mut events, |e| match e {
        AgentEvent::CredentialOffered { exchange } => Some(exchange.clone()),
        _ => None,
    })
    .await;
    agent.accept_credential_offer(&offer.id).await.unwrap();
    let received = credential_received(&mut events).await;
    assert!(received.has_status);
    let status = received.status.clone().unwrap();
    assert_eq!(status.status, Some(Status::Valid), "{status:?}");
    assert!(pex_request(&credo, &credo_connection, &mut events, &agent).await, "a valid credential answers");

    // Another entry revoked: still valid; this one revoked: refused for presentations
    credo.call("POST", "/bitstring-list/set", json!({ "id": list["id"], "index": 95 })).await;
    agent.forget_status_lists();
    assert_eq!(agent.check_credential_status(&received.id).await.unwrap().unwrap().status, Some(Status::Valid));
    credo.call("POST", "/bitstring-list/set", json!({ "id": list["id"], "index": 94 })).await;
    agent.forget_status_lists();
    assert_eq!(agent.check_credential_status(&received.id).await.unwrap().unwrap().status, Some(Status::Revoked));
    assert!(!pex_request(&credo, &credo_connection, &mut events, &agent).await, "a revoked credential isn't offered");
}

/// Ask for an IdentityCredential by Presentation Exchange: whether the wallet can answer (then decline).
async fn pex_request(credo: &Credo, credo_connection: &Value, events: &mut broadcast::Receiver<AgentEvent>, agent: &Agent) -> bool {
    credo
        .call("POST", "/request-pex-proof", json!({
            "connectionId": credo_connection["id"],
            "presentationDefinition": { "id": "identity-check", "input_descriptors": [{
                "id": "identity", "constraints": { "fields": [{ "path": ["$.type"], "filter": { "type": "array", "contains": { "const": "IdentityCredential" } } }] }
            }] },
            "domain": "credo.example"
        }))
        .await;
    let (request, can_answer) = next_event(events, |e| match e {
        AgentEvent::ProofRequested { exchange, can_answer } => Some((exchange.clone(), *can_answer)),
        _ => None,
    })
    .await;
    agent.decline_proof_request(&request.id, None).await.unwrap();
    can_answer
}

#[tokio::test]
async fn mdoc_openid() {
    use owt_holder::oid4vp::TrustUse;
    use owt_vc::status::Status;
    let Some(credo) = Credo::start().await else { return };
    let (agent, mut events) = wallet().await;
    let root = credo.call("GET", "/x509/issuer-root", json!({})).await;
    let list = credo.call("POST", "/status-list", json!({"bits":2,"expires":true,"format":"cwt","signer":"mdoc"})).await;
    let ns = "org.iso.18013.5.1";
    let doc = "org.iso.18013.5.1.mDL";
    let offer = json!({"doctype":doc,"claims":{(ns):{"given_name":"Ann","family_name":"Hidden"}},
        "status":{"status_list":{"idx":5,"uri":list["uri"]}}});
    let created = credo.call("POST", "/oid4vci/offer", offer.clone()).await;
    let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
    assert!(agent.accept_openid_offer(&received.id, None).await.is_err());
    agent.trust_certificate_for(root["root"].as_str().unwrap(), &[TrustUse::Issuers]).unwrap();
    let created = credo.call("POST", "/oid4vci/offer", offer).await;
    let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_offer(&received.id, None).await.unwrap();
    let credential = credential_received(&mut events).await;
    assert_eq!(credential.claims[ns]["family_name"], "Hidden");
    assert_eq!(credential.status.as_ref().unwrap().status, Some(Status::Valid));
    let query = json!({"credentials":[{"id":"mdl","format":"mso_mdoc","meta":{"doctype_value":doc},
        "claims":[{"path":[ns,"given_name"],"intent_to_retain":false}]}]});
    for mode in ["direct_post.jwt", "direct_post"] {
        let created = credo.call("POST", "/oid4vp/request", json!({"dcqlQuery":query,"responseMode":mode})).await;
        let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
        let preview = agent.openid_request_preview(&request.id, &Default::default()).unwrap();
        assert_eq!(preview["mdl"].disclosed.len(), 1);
        assert_eq!(preview["mdl"].disclosed[0].1, "Ann");
        agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
        let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified","Error"]).await;
        assert_eq!(session["state"], "ResponseVerified", "{session}");
        assert_eq!(session["dcql"]["presentations"]["mdl"][0]["claims"],json!({(doc):{(ns):{"given_name":"Ann"}}}));
    }
    assert!(agent.credential_sd_jwt(&credential.id).is_err());
    let created = credo.call("POST", "/oid4vp/request", json!({"dcqlQuery":query})).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    agent.openid_request_preview(&request.id, &Default::default()).unwrap();
    credo.call("POST", "/status-list/set", json!({"id":list["id"],"index":5,"status":1})).await;
    agent.forget_status_lists();
    assert!(agent.accept_openid_request(&request.id, &Default::default()).await.is_err());
    assert_eq!(agent.check_credential_status(&credential.id).await.unwrap().unwrap().status, Some(Status::Revoked));
    assert!(agent.openid_request_preview(&request.id, &Default::default()).is_err());

    // A synthetic PID with a separate namespace and no status reference.
    let pid = "eu.europa.ec.eudi.pid.1";
    let created = credo.call("POST", "/oid4vci/offer", json!({"doctype":pid,
        "claims":{(pid):{"age_over_18":true,"family_name":"Hidden"}}})).await;
    let received = agent.receive_openid_offer(created["offer"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_offer(&received.id, None).await.unwrap();
    let query = json!({"credentials":[{"id":"pid","format":"mso_mdoc","meta":{"doctype_value":pid},
        "claims":[{"path":[pid,"age_over_18"],"intent_to_retain":false}]}]});
    let created = credo.call("POST", "/oid4vp/request", json!({"dcqlQuery":query})).await;
    let request = agent.receive_openid_request(created["request"].as_str().unwrap()).await.unwrap();
    agent.accept_openid_request(&request.id, &Default::default()).await.unwrap();
    let session = openid_session(&credo, created["sessionId"].as_str().unwrap(), &["ResponseVerified","Error"]).await;
    assert_eq!(session["state"], "ResponseVerified", "{session}");
    assert_eq!(session["dcql"]["presentations"]["pid"][0]["claims"], json!({(pid):{(pid):{"age_over_18":true}}}));
    saved::save("credo-openid-mdoc", &agent);
}
