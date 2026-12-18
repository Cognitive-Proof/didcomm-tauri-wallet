//! The app's commands over Tauri's IPC (mock runtime), with the argument names the window sends, against a Credo peer:
//! open a wallet, connect, message, take a JSON-LD credential, answer a Presentation Exchange request, reopen.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};

const PASSPHRASE: &str = "ipc test passphrase";

struct Credo {
    child: std::process::Child,
    control: String,
}

impl Drop for Credo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Credo {
    fn start() -> Option<Self> {
        use std::io::BufRead;
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../interop/credo");
        let tsx = dir.join("node_modules/.bin/tsx");
        if !tsx.exists() {
            eprintln!("SKIPPED: run `npm install` in interop/credo to test against Credo");
            return None;
        }
        let mut child = std::process::Command::new(tsx)
            .arg("src/peer.ts")
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the Credo peer");
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        for line in stdout.lines() {
            let line = line.unwrap();
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if v["ready"] == json!(true) {
                    return Some(Self { child, control: v["control"].as_str().unwrap().to_string() });
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("the Credo peer exited before it was ready");
    }

    fn call(&self, method: &str, path: &str, body: Value) -> Value {
        let client = reqwest::blocking::Client::new();
        let url = format!("{}{path}", self.control);
        let response = match method {
            "GET" => client.get(url).send(),
            _ => client.post(url).json(&body).send(),
        }
        .unwrap();
        let status = response.status();
        let value: Value = response.json().unwrap_or(Value::Null);
        assert!(status.is_success(), "{method} {path}: {status} {value}");
        value
    }
}

fn app(wallet: &Path) -> (tauri::App<MockRuntime>, WebviewWindow<MockRuntime>) {
    let app = owt_wallet_lib::setup(mock_builder(), Some(wallet.to_path_buf()))
        .build(mock_context(noop_assets()))
        .unwrap();
    let window = WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
    (app, window)
}

/// Invokes a command as the window does (`invoke(cmd, args)`): Ok(value) or Err(message).
fn invoke(window: &WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Result<Value, String> {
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
    .map_err(|e| e.as_str().map(str::to_string).unwrap_or_else(|| e.to_string()))
}

fn ok(window: &WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Value {
    invoke(window, cmd, args).unwrap_or_else(|e| panic!("{cmd}: {e}"))
}

fn poll<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn app_commands_against_credo() {
    let Some(credo) = Credo::start() else { return };
    // An endpoint Credo can reach (the app normally goes through a mediator)
    std::env::set_var("OWT_BIND", "127.0.0.1:0");
    let dir = std::env::temp_dir().join(format!("owt-wallet-ipc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let wallet = dir.join("wallet.owt");

    let (_app, w) = app(&wallet);
    let status = ok(&w, "status", json!({}));
    assert_eq!((status["open"].clone(), status["exists"].clone()), (json!(false), json!(false)));
    assert_eq!(invoke(&w, "connections", json!({})).unwrap_err(), "the wallet is locked");

    // A new wallet behind a passphrase only (the keychain stays out of the test)
    let status = ok(&w, "open_wallet", json!({ "passphrase": PASSPHRASE }));
    assert_eq!(status["open"], true);
    assert_eq!(status["unlock_methods"], json!(["passphrase"]));
    assert!(status["endpoint"].as_str().unwrap().starts_with("http://127.0.0.1:"));
    assert_eq!(invoke(&w, "set_passphrase", json!({ "passphrase": "short" })).unwrap_err(), "use at least 8 characters");
    assert!(invoke(&w, "remove_passphrase", json!({})).unwrap_err().contains("only way to open"));

    // Connect to Credo, and message it
    let invitation = credo.call("POST", "/invitation", json!({ "goal": "Credo issuer" }));
    let connection = ok(&w, "accept_invitation", json!({ "invitation": invitation["url"] }));
    assert_eq!(connection["label"], "Credo issuer");
    let connection_id = connection["id"].as_str().unwrap().to_string();
    let credo_connection = poll("Credo's connection", || {
        credo.call("GET", "/connections", json!({})).as_array().unwrap().iter().find(|c| c["isReady"] == true).cloned()
    });
    ok(&w, "send_message", json!({ "connectionId": connection_id, "content": "hello from the app" }));
    poll("the message at Credo", || {
        credo.call("GET", "/received", json!({})).to_string().contains("hello from the app").then_some(())
    });
    credo.call("POST", "/basic-message", json!({ "connectionId": credo_connection["id"], "content": "hello back" }));
    let messages = poll("Credo's reply", || {
        let m = ok(&w, "messages", json!({ "connectionId": connection_id }));
        (m.as_array().unwrap().len() == 2).then_some(m)
    });
    assert_eq!(messages[1]["content"], "hello back");
    assert_eq!(messages[1]["sent"], false);
    ok(&w, "ping", json!({ "connectionId": connection_id }));

    // A JSON-LD credential offer: in the inbox, then accepted
    let issuer = credo.call("POST", "/issuer-did", json!({}))["did"].as_str().unwrap().to_string();
    credo.call("POST", "/offer-ld-credential", json!({
        "connectionId": credo_connection["id"],
        "proofType": "Ed25519Signature2018",
        "credential": {
            "@context": ["https://www.w3.org/2018/credentials/v1", { "@vocab": "https://example.org/vocab#" }],
            "type": ["VerifiableCredential", "IdentityCredential"],
            "issuer": issuer,
            "issuanceDate": "2026-01-01T00:00:00Z",
            "credentialSubject": { "givenName": "Ann", "age": 42 }
        }
    }));
    let offer = poll("the offer", || {
        ok(&w, "credential_exchanges", json!({})).as_array().unwrap().iter().find(|e| e["state"] == "offer-received").cloned()
    });
    assert_eq!(offer["format"], "json-ld");
    ok(&w, "accept_offer", json!({ "id": offer["id"] }));
    let credential = poll("the credential", || ok(&w, "credentials", json!({})).as_array().unwrap().first().cloned());
    assert_eq!(credential["credential_type"], "IdentityCredential");
    assert_eq!(credential["claims"]["givenName"], "Ann");
    let detail = ok(&w, "credential_detail", json!({ "id": credential["id"] }));
    assert_eq!(detail["proof"]["type"], "Ed25519Signature2018");

    // A Presentation Exchange request: previewed, then answered; Credo verifies it
    credo.call("POST", "/request-pex-proof", json!({
        "connectionId": credo_connection["id"],
        "presentationDefinition": { "id": "age-check", "input_descriptors": [{ "id": "identity", "constraints": { "fields": [
            { "path": ["$.credentialSubject.age"], "filter": { "type": "number", "minimum": 18 } }
        ] } }] }
    }));
    let request = poll("the proof request", || {
        ok(&w, "proof_exchanges", json!({})).as_array().unwrap().iter().find(|e| e["state"] == "request-received").cloned()
    });
    let preview = ok(&w, "proof_preview", json!({ "id": request["id"], "chosen": null }));
    assert_eq!(preview["identity"]["credential_id"], credential["id"]);
    assert!(preview["identity"]["disclosed"].to_string().contains("Ann"));
    ok(&w, "present_proof", json!({ "id": request["id"], "chosen": null }));
    poll("Credo to verify", || {
        credo.call("GET", "/proof-exchanges", json!({})).as_array().unwrap().iter().find(|e| e["state"] == "done").cloned()
    });

    // OpenID4VCI and OpenID4VP, from links pasted into the app
    let offer = credo.call("POST", "/oid4vci/offer", json!({ "vct": "https://example.org/Membership", "claims": { "level": "gold" }, "txCode": "000000" }));
    let received = ok(&w, "receive_openid_offer", json!({ "link": offer["offer"] }));
    assert!(received.get("pre_authorized_code").is_none(), "the window never sees the code");
    assert_eq!(received["tx_code"]["length"], 6);
    let wrong = invoke(&w, "accept_openid_offer", json!({ "id": received["id"], "txCode": "999999" })).unwrap_err();
    assert!(wrong.contains("invalid_grant"), "{wrong}");
    let done = ok(&w, "accept_openid_offer", json!({ "id": received["id"], "txCode": offer["txCode"] }));
    assert_eq!(done["state"], "done");
    assert_eq!(ok(&w, "openid_offers", json!({}))[0]["state"], "done");
    let query = json!({ "credentials": [{
        "id": "membership", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/Membership"] },
        "claims": [{ "path": ["level"] }]
    }] });
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": query }));
    let request = ok(&w, "receive_openid_request", json!({ "link": created["request"] }));
    assert!(request.get("nonce").is_none());
    assert_eq!(request["verifier_name"], "Credo test verifier");
    let preview = ok(&w, "openid_request_preview", json!({ "id": request["id"] }));
    assert!(preview["membership"]["disclosed"].to_string().contains("gold"));
    let sent = ok(&w, "present_openid_request", json!({ "id": request["id"] }));
    assert_eq!(sent["state"], "presentation-sent");
    poll("Credo to verify the OpenID4VP response", || {
        let session = credo.call("POST", "/oid4vp/session", json!({ "id": created["sessionId"] }));
        (session["state"] == "ResponseVerified").then_some(())
    });
    assert_eq!(ok(&w, "openid_requests", json!({}))[0]["state"], "presentation-sent");

    // A file on disk, encrypted; opens again only with the passphrase
    drop(w);
    drop(_app);
    let file = std::fs::read_to_string(&wallet).unwrap();
    // (strings long enough, and with characters, that base64 ciphertext can't hold them by chance)
    assert!(file.contains("\"owt_wallet\": 1"));
    for clear in ["givenName", "hello back", "IdentityCredential", "example.org/Membership", "Credo test verifier", &connection_id] {
        assert!(!file.contains(clear), "{clear} is in the wallet file");
    }
    let (_app, w) = app(&wallet);
    assert_eq!(ok(&w, "status", json!({}))["exists"], true);
    assert_eq!(invoke(&w, "open_wallet", json!({ "passphrase": "not the passphrase" })).unwrap_err(), "cannot unlock the wallet: wrong passphrase");
    ok(&w, "open_wallet", json!({ "passphrase": PASSPHRASE }));
    assert_eq!(ok(&w, "connections", json!({})).as_array().unwrap().len(), 1);
    assert_eq!(ok(&w, "credentials", json!({})).as_array().unwrap().len(), 2);
    assert_eq!(ok(&w, "openid_offers", json!({})).as_array().unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}
