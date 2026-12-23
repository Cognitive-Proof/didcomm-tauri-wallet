//! The app with the Cloudflare mediator (github.com/Cognitive-Proof/didcomm-mediator-durable-object), over Tauri's
//! IPC (mock runtime): connect from a mediator invitation as Settings → Mediator does, become reachable through
//! it, and receive a message without pressing Fetch (the background pickup).
//!
//! Needs a running mediator and a fresh invitation from it, so it skips unless `OWT_TEST_MEDIATOR_INVITATION` is
//! set. In the mediator repository: `node scripts/mediator.mjs dev`, then
//! `OWT_TEST_MEDIATOR_INVITATION=$(node scripts/mediator.mjs invite --dev) cargo test -p owt-wallet --test mediator`.

use std::time::{Duration, Instant};

use owt_holder::{Agent, AgentConfig};
use serde_json::{json, Value};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};

fn ok(window: &WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Value {
    get_ipc_response(
        window,
        InvokeRequest {
            cmd: cmd.into(),
            callback: CallbackFn(0),
            error: CallbackFn(1),
            url: "tauri://localhost".parse().unwrap(),
            body: InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        },
    )
    .map(|body| body.deserialize::<Value>().unwrap())
    .unwrap_or_else(|e| panic!("{cmd}: {e:?}"))
}

fn poll<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn app_through_the_cloudflare_mediator() {
    let Ok(invitation) = std::env::var("OWT_TEST_MEDIATOR_INVITATION") else {
        eprintln!("SKIPPED: set OWT_TEST_MEDIATOR_INVITATION to an invitation from the mediator");
        return;
    };
    std::env::remove_var("OWT_BIND"); // reachable only through the mediator
    std::env::set_var("OWT_PICKUP_SECONDS", "120");
    let dir = std::env::temp_dir().join(format!("owt-wallet-mediator-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let app = owt_wallet_lib::setup(mock_builder(), Some(dir.join("wallet.owt")))
        .build(mock_context(noop_assets()))
        .unwrap();
    let w = WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();

    ok(&w, "open_wallet", json!({ "passphrase": "mediator test passphrase" }));
    ok(&w, "connect_mediator", json!({ "invitation": invitation }));
    let status = ok(&w, "status", json!({}));
    let mediation = &status["mediation"];
    assert_eq!(mediation["live_delivery"], true, "{status}");
    ok(&w, "set_live_delivery", json!({ "on": false }));
    assert_eq!(ok(&w, "status", json!({}))["mediation"]["live_delivery"], false);
    ok(&w, "set_live_delivery", json!({ "on": true }));
    assert_eq!(ok(&w, "status", json!({}))["mediation"]["live_delivery"], true);
    let invite = ok(&w, "create_invitation", json!({ "goal": "mediator test", "reusable": false }));
    assert_eq!(ok(&w, "status", json!({}))["mediation"]["recipient_dids"], json!([invite["did"]]));
    eprintln!("connected to the mediator at {}", mediation["routing_did"].as_str().unwrap().get(..40).unwrap());

    // Another wallet, with its own endpoint, connects and writes; the app gets it through the mediator
    let peers = tokio::runtime::Runtime::new().unwrap();
    let peer = Agent::open(AgentConfig::default()).unwrap();
    let connection = peers.block_on(async {
        peer.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let connection = peer.accept_invitation(invite["url"].as_str().unwrap()).await.unwrap();
        peer.send_basic_message(&connection.id, "hello through Cloudflare").await.unwrap();
        connection
    });
    let connection_id = poll("the peer's connection", || {
        ok(&w, "connections", json!({}))
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["their_did"] == connection.our_did)
            .map(|c| c["id"].as_str().unwrap().to_string())
    });
    poll("the message, picked up in the background", || {
        let messages = ok(&w, "messages", json!({ "connectionId": connection_id }));
        messages.as_array().unwrap().iter().any(|m| m["content"] == "hello through Cloudflare").then_some(())
    });
    eprintln!("received through the mediator without pressing Fetch");

    ok(&w, "send_message", json!({ "connectionId": connection_id, "content": "and back" }));
    peers.block_on(async {
        for _ in 0..50 {
            if peer.basic_messages(None).iter().any(|m| m.content == "and back") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the peer did not get the reply");
    });
    eprintln!("replied");
    drop(w);
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}
