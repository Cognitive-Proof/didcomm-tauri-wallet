//! The framework without a wallet: agents over HTTP that keep their records in memory.

use std::time::Duration;

use owt_agent::protocols::trust_ping;
use owt_agent::{Agent, AgentConfig, AgentError, OutOfBandInvitation};

async fn agent() -> Agent {
    let agent = Agent::new(AgentConfig::default()).unwrap();
    agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    agent
}

async fn eventually(what: &str, mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_message_rotate_delete() {
    let (alice, bob) = (agent().await, agent().await);
    let invitation = alice.create_invitation(Some("hello"), None, false).await.unwrap();
    let c = bob.accept_invitation(&invitation.url).await.unwrap();
    bob.send_and_wait(&c.id, trust_ping(true)).await.unwrap();
    bob.send_basic_message(&c.id, "hi").await.unwrap();
    eventually("the message arrives", async || alice.basic_messages(None).await.unwrap().iter().any(|m| m.content == "hi")).await;

    let rotated = bob.rotate_did(&c.id).await.unwrap();
    assert_ne!(rotated.our_did, c.our_did);
    let theirs = alice.connections().await.unwrap();
    assert_eq!(theirs.len(), 1, "the rotated peer is still the same connection");
    assert_eq!((&theirs[0].their_did, &theirs[0].previous_their_dids), (&rotated.our_did, &vec![c.our_did]));
    alice.send_and_wait(&theirs[0].id, trust_ping(true)).await.unwrap();

    bob.delete_connection(&c.id).await.unwrap();
    assert!(bob.connections().await.unwrap().is_empty() && bob.basic_messages(Some(&c.id)).await.unwrap().is_empty());
    assert!(matches!(bob.send(&c.id, trust_ping(true)).await, Err(AgentError::NotFound(_))));
}

/// Messages handled at the same time read and write the same records.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn first_messages_at_once() {
    let alice = agent().await;
    // Many first messages from one peer: one connection
    let reusable = alice.create_invitation(None, None, true).await.unwrap();
    let bob = agent().await;
    let parsed = OutOfBandInvitation::parse(&reusable.url).unwrap();
    let own = bob.create_did().await.unwrap();
    let c = bob.add_connection(&parsed, &own).await.unwrap();
    let pings = (0..12).map(|_| {
        let (bob, id) = (bob.clone(), c.id.clone());
        tokio::spawn(async move { bob.send_and_wait(&id, trust_ping(true)).await.map(drop) })
    });
    for ping in pings.collect::<Vec<_>>() {
        ping.await.unwrap().unwrap();
    }
    assert_eq!(alice.connections().await.unwrap().len(), 1);

    // Many peers for a single-use invitation: one gets it
    let single = alice.create_invitation(None, None, false).await.unwrap();
    let mut peers = Vec::new();
    for _ in 0..8 {
        peers.push(agent().await);
    }
    let accepts = peers.iter().cloned().map(|peer| {
        let url = single.url.clone();
        tokio::spawn(async move { peer.accept_invitation(&url).await.map(drop) })
    });
    for accept in accepts.collect::<Vec<_>>() {
        accept.await.unwrap().unwrap();
    }
    eventually("the invitation is used", async || alice.connections().await.unwrap().len() > 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let from_it = alice.connections().await.unwrap().into_iter().filter(|c| c.invitation_id.as_deref() == Some(&single.id)).count();
    assert_eq!(from_it, 1);
}
