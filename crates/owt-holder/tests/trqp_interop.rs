//! TRQP 2.0 over HTTPS against a running registry (interop/trqp: the @cognitiveproof/cawg-trqp stack that
//! consent-a-tron's registry runs): discovery from a did:web authority, authorization (now and as of a time,
//! across a revocation), recognition, and the registry's refusals. Run `npm install` in interop/trqp first;
//! without it the tests skip (or fail with OWT_REQUIRE_INTEROP=1).

mod common;

use std::time::Duration;

use common::registry::Registry;
use owt_holder::trqp::{Query, QueryKind};
use owt_holder::{Agent, AgentConfig};

const PRODUCER: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

fn now() -> String {
    owt_vc::time::format_datetime(owt_didcomm::message::now_seconds() as i64)
}

#[tokio::test]
async fn frameworks_and_queries() {
    let Some(registry) = Registry::start().await else { return };
    let agent = Agent::open(AgentConfig::default()).unwrap();

    // Found from the authority's DID document
    let f = agent.add_trust_framework(&registry.authority, None, Some("Test guild")).await.unwrap();
    assert_eq!(f.endpoint, registry.url);
    assert_eq!(f.governance.as_deref(), Some(format!("{}/governance", registry.url).as_str()));
    assert_eq!(f.action, "issue");
    assert_eq!(agent.trust_frameworks().len(), 1);

    let ask = |time: Option<String>| {
        let query = Query::new(PRODUCER, &registry.authority, "issue", "EditorialRelease").at(time.as_deref());
        let agent = &agent;
        async move { agent.trqp_query(QueryKind::Authorization, &query, None).await.unwrap() }
    };
    let before = now();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(!ask(None).await.yes, "not granted yet");
    let grant = registry.grant(PRODUCER, "issue", "EditorialRelease").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let answer = ask(None).await;
    assert!(answer.yes);
    assert!(answer.extra["evidence"].to_string().contains(&grant), "{answer:?}");
    assert!(!ask(Some(before.clone())).await.yes, "not before it was granted");
    let while_granted = now();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    registry.revoke(&grant).await;
    assert!(!ask(None).await.yes, "revoked");
    let then = ask(Some(while_granted.clone())).await;
    assert!(then.yes, "revocation is not retroactive");
    assert_eq!(then.time_requested.as_deref().map(|t| &t[..19]), Some(&while_granted[..19]));
    // Another resource
    let other = Query::new(PRODUCER, &registry.authority, "issue", "CommercialCampaign");
    assert!(!agent.trqp_query(QueryKind::Authorization, &other, None).await.unwrap().yes);

    // Recognition
    let peer = Query::new("did:web:peer.example", &registry.authority, "govern", "consent");
    assert!(agent.trqp_query(QueryKind::Recognition, &peer, None).await.unwrap().yes);
    let stranger = Query::new("did:web:stranger.example", &registry.authority, "govern", "consent");
    assert!(!agent.trqp_query(QueryKind::Recognition, &stranger, None).await.unwrap().yes);

    // An authority the wallet doesn't know, asked at a given registry; a bad query is refused before it is sent
    let elsewhere = Query::new(PRODUCER, "did:web:other.example", "issue", "EditorialRelease");
    assert!(!agent.trqp_query(QueryKind::Authorization, &elsewhere, Some(&registry.url)).await.unwrap().yes);
    let bad = Query::new("not a uri", &registry.authority, "issue", "x");
    assert!(agent.trqp_query(QueryKind::Authorization, &bad, None).await.is_err());

    // Refusals when adding frameworks
    assert!(agent.add_trust_framework("urn:example:guild", None, None).await.is_err(), "not a did:web, no URL");
    assert!(agent.add_trust_framework("did:web:127.0.0.1%3A1", None, None).await.is_err(), "nothing there");
    assert!(agent.add_trust_framework("urn:example:guild", Some("http://registry.example"), None).await.is_err(), "http off loopback");
    let given = agent.add_trust_framework("urn:example:guild", Some(&format!("{}/", registry.url)), None).await.unwrap();
    assert_eq!(given.endpoint, registry.url);
    agent.remove_trust_framework("urn:example:guild").unwrap();
    assert!(agent.remove_trust_framework("urn:example:guild").is_err());
    assert_eq!(agent.trust_frameworks().len(), 1);
}
