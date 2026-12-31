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

/// The credentials of a preview, as the window sends them back.
fn shown(preview: &Value) -> Value {
    preview.as_object().unwrap().iter().map(|(query, shared)| (query.clone(), shared["credential_id"].clone())).collect::<serde_json::Map<_, _>>().into()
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
    assert!(invoke(&w, "present_proof", json!({ "id": request["id"], "chosen": null })).is_err(), "only what was shown");
    ok(&w, "present_proof", json!({ "id": request["id"], "chosen": shown(&preview) }));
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
    // One that the issuer gives later
    let offer = credo.call("POST", "/oid4vci/offer", json!({ "vct": "https://example.org/Later", "claims": { "level": "silver" }, "defer": true, "batchSize": 2 }));
    let received = ok(&w, "receive_openid_offer", json!({ "link": offer["offer"] }));
    let waiting = ok(&w, "accept_openid_offer", json!({ "id": received["id"], "txCode": null }));
    assert_eq!(waiting["state"], "waiting");
    assert!(waiting["check_at"].is_u64() && waiting.get("collection").is_none());
    credo.call("POST", "/oid4vci/provide", json!({ "id": offer["sessionId"] }));
    poll("the deferred credential", || (ok(&w, "collect_openid_offers", json!({})) == 1).then_some(()));
    assert_eq!(ok(&w, "collect_openid_offer", json!({ "id": received["id"] }))["state"], "done");
    let later = ok(&w, "credentials", json!({})).as_array().unwrap().iter().find(|c| c["credential_type"] == "https://example.org/Later").cloned().unwrap();
    assert_eq!((&later["copies"], &later["unused_copies"]), (&json!(2), &json!(2)));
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
    let sent = ok(&w, "present_openid_request", json!({ "id": request["id"], "chosen": shown(&preview) }));
    assert_eq!(sent["state"], "presentation-sent");
    poll("Credo to verify the OpenID4VP response", || {
        let session = credo.call("POST", "/oid4vp/session", json!({ "id": created["sessionId"] }));
        (session["state"] == "ResponseVerified").then_some(())
    });
    assert_eq!(ok(&w, "openid_requests", json!({}))[0]["state"], "presentation-sent");
    // One to agree to a payment with
    let payment = json!({
        "type": "org.waltid.transaction-data.payment-authorization", "credential_ids": ["membership"],
        "merchant_name": "Shop", "amount": "42.00", "currency": "EUR",
    });
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": query, "transactionData": [payment] }));
    let request = ok(&w, "receive_openid_request", json!({ "link": created["request"] }));
    assert_eq!(request["transactions"][0]["title"], "Payment");
    assert_eq!(request["transactions"][0]["details"], json!([["Pay to", "Shop"], ["Amount", "42.00"], ["Currency", "EUR"]]));
    let preview = ok(&w, "openid_request_preview", json!({ "id": request["id"] }));
    assert_eq!(preview["membership"]["agrees_to"], json!([0]));
    ok(&w, "present_openid_request", json!({ "id": request["id"], "chosen": shown(&preview) }));
    poll("Credo to verify the payment", || {
        let session = credo.call("POST", "/oid4vp/session", json!({ "id": created["sessionId"] }));
        (session["transactionData"][0]["decoded"] == payment).then_some(())
    });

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
    assert_eq!(ok(&w, "credentials", json!({})).as_array().unwrap().len(), 3);
    assert_eq!(ok(&w, "openid_offers", json!({})).as_array().unwrap().len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Invokes a command with a raw body (bytes), as the window does for images and camera frames.
fn invoke_raw(window: &WebviewWindow<MockRuntime>, cmd: &str, bytes: Vec<u8>, headers: &[(&'static str, String)]) -> Result<Value, String> {
    let mut map = tauri::http::HeaderMap::new();
    for (name, value) in headers {
        map.insert(*name, value.parse().unwrap());
    }
    get_ipc_response(
        window,
        InvokeRequest {
            cmd: cmd.into(),
            callback: CallbackFn(0),
            error: CallbackFn(1),
            url: "tauri://localhost".parse().unwrap(),
            body: InvokeBody::Raw(bytes),
            headers: map,
            invoke_key: INVOKE_KEY.to_string(),
        },
    )
    .map(|body| body.deserialize::<Value>().unwrap())
    .map_err(|e| e.as_str().map(str::to_string).unwrap_or_else(|| e.to_string()))
}

/// A QR code of `text`: its luma (8 pixels a module, with a quiet zone), and its width.
fn qr_luma(text: &str) -> (Vec<u8>, usize) {
    let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
    let modules = code.width();
    let colors = code.to_colors();
    let (scale, quiet) = (8, 4);
    let side = (modules + 2 * quiet) * scale;
    let mut luma = vec![255u8; side * side];
    for y in 0..side {
        for x in 0..side {
            let (mx, my) = ((x / scale).wrapping_sub(quiet), (y / scale).wrapping_sub(quiet));
            if mx < modules && my < modules && colors[my * modules + mx] == qrcode::Color::Dark {
                luma[y * side + x] = 0;
            }
        }
    }
    (luma, side)
}

/// The ways links reach the app (QR code image or camera frame, a pasted link), the sign-in some offers need (the
/// browser comes back to the app on a loopback address), and verifiers identified by X.509 certificates.
#[test]
fn links_sign_in_and_trusted_verifiers() {
    let Some(credo) = Credo::start() else { return };
    std::env::set_var("OWT_NO_BROWSER", "1");
    let dir = std::env::temp_dir().join(format!("owt-app-links-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (_app, w) = app(&dir.join("wallet.owt"));
    ok(&w, "open_wallet", json!({ "passphrase": PASSPHRASE }));
    assert_eq!(ok(&w, "take_links", json!({})), json!([]));

    // A QR code, from an image and from a camera frame
    let offer = credo.call("POST", "/oid4vci/offer", json!({ "vct": "https://example.org/Membership", "claims": { "level": "silver" } }));
    let link = offer["offer"].as_str().unwrap();
    let (luma, side) = qr_luma(link);
    let frame = invoke_raw(&w, "scan_frame", luma.clone(), &[("width", side.to_string()), ("height", side.to_string())]).unwrap();
    assert_eq!(frame, json!(link));
    let mut png = Vec::new();
    image::GrayImage::from_raw(side as u32, side as u32, luma).unwrap().write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
    // As Android's web view sends it
    let base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &png);
    assert_eq!(ok(&w, "scan_image", json!({ "base64": base64 })), json!(link));
    assert_eq!(invoke_raw(&w, "scan_image", png, &[]).unwrap(), json!(link));
    let blank = invoke_raw(&w, "scan_frame", vec![255; 100 * 100], &[("width", "100".into()), ("height", "100".into())]).unwrap();
    assert_eq!(blank, Value::Null);
    let opened = ok(&w, "open_link", json!({ "link": frame }));
    assert_eq!(opened["kind"], "offer");
    assert_eq!(ok(&w, "accept_openid_offer", json!({ "id": opened["offer"]["id"], "txCode": null }))["state"], "done");

    // An offer that needs a sign-in: the app opens the issuer's page (here: the test fetches it, as a browser
    // would) and takes the answer on a loopback address
    let offer = credo.call("POST", "/oid4vci/offer", json!({ "vct": "https://example.org/Membership", "claims": { "level": "gold" }, "signIn": true }));
    let opened = ok(&w, "open_link", json!({ "link": offer["offer"] }));
    assert_eq!(opened["offer"]["sign_in"], true);
    let id = opened["offer"]["id"].clone();
    let page = ok(&w, "sign_in_openid_offer", json!({ "id": id }));
    let back = reqwest::blocking::get(page.as_str().unwrap()).unwrap();
    assert!(back.url().as_str().starts_with("http://127.0.0.1:"), "{}", back.url());
    assert!(back.text().unwrap().contains("You can close this tab"));
    poll("the signed-in offer", || {
        let offers = ok(&w, "openid_offers", json!({}));
        offers.as_array().unwrap().iter().find(|o| o["id"] == id && o["state"] == "done").cloned()
    });
    assert_eq!(ok(&w, "credentials", json!({})).as_array().unwrap().len(), 2);

    // A verifier identified by its certificate: refused, then trusted through its CA
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": membership_query(), "x509": "san_dns" }));
    let untrusted = invoke(&w, "open_link", json!({ "link": created["request"] })).unwrap_err();
    assert!(untrusted.contains("Trusted verifiers"), "{untrusted}");
    let ca = credo.call("GET", "/x509/verifier-root", json!({}));
    let pem_file = dir.join("verifier-ca.pem");
    std::fs::write(&pem_file, ca["root"].as_str().unwrap()).unwrap();
    let trusted = ok(&w, "trust_certificate", json!({ "certificate": null, "path": pem_file }));
    assert_eq!(trusted["is_ca"], true);
    assert_eq!(ok(&w, "trusted_certificates", json!({})).as_array().unwrap().len(), 1);
    let created = credo.call("POST", "/oid4vp/request", json!({ "dcqlQuery": membership_query(), "x509": "san_dns" }));
    let opened = ok(&w, "open_link", json!({ "link": created["request"] }));
    assert_eq!(opened["kind"], "request");
    assert_eq!(opened["request"]["verifier"], "localhost");
    assert!(opened["request"]["certificate"]["trusted_via"].as_str().unwrap().contains("Credo test verifier CA"));
    let preview = ok(&w, "openid_request_preview", json!({ "id": opened["request"]["id"] }));
    ok(&w, "present_openid_request", json!({ "id": opened["request"]["id"], "chosen": shown(&preview) }));
    poll("Credo to verify", || {
        let session = credo.call("POST", "/oid4vp/session", json!({ "id": created["sessionId"] }));
        (session["state"] == "ResponseVerified").then_some(())
    });
    ok(&w, "untrust_certificate", json!({ "sha256": trusted["sha256"] }));
    assert_eq!(ok(&w, "trusted_certificates", json!({})), json!([]));

    // An X.509 issuer, trusted through its CA for issuers
    assert_eq!(trusted["uses"], json!(["verifiers"]));
    let ca = credo.call("GET", "/x509/issuer-root", json!({}));
    let issuers = ok(&w, "trust_certificate", json!({ "certificate": ca["root"], "path": null, "uses": ["issuers"] }));
    assert_eq!(issuers["uses"], json!(["issuers"]));
    let offer = credo.call("POST", "/oid4vci/offer", json!({ "vct": "https://example.org/Membership", "issuer": "x509", "claims": { "member": "yes" } }));
    let opened = ok(&w, "open_link", json!({ "link": offer["offer"] }));
    ok(&w, "accept_openid_offer", json!({ "id": opened["offer"]["id"], "txCode": null }));
    let credentials = ok(&w, "credentials", json!({}));
    assert!(credentials.as_array().unwrap().iter().any(|c| c["issuer"].as_str().unwrap().starts_with("http://localhost:")), "{credentials}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn membership_query() -> Value {
    json!({ "credentials": [{
        "id": "membership", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/Membership"] },
        "claims": [{ "path": ["level"] }]
    }] })
}

/// Revocation through the app: a credential's status shows in the list, and is checked again on request.
#[test]
fn credential_status() {
    let Some(credo) = Credo::start() else { return };
    let dir = std::env::temp_dir().join(format!("owt-app-status-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (_app, w) = app(&dir.join("wallet.owt"));
    ok(&w, "open_wallet", json!({ "passphrase": PASSPHRASE }));
    let list = credo.call("POST", "/status-list", json!({}));
    let offer = credo.call("POST", "/oid4vci/offer", json!({
        "vct": "https://example.org/Membership", "claims": { "level": "gold" },
        "status": { "status_list": { "idx": 7, "uri": list["uri"] } }
    }));
    let opened = ok(&w, "open_link", json!({ "link": offer["offer"] }));
    ok(&w, "accept_openid_offer", json!({ "id": opened["offer"]["id"], "txCode": null }));
    let credential = ok(&w, "credentials", json!({}))[0].clone();
    assert_eq!(credential["has_status"], true);
    assert_eq!(credential["status"]["status"], "valid");

    credo.call("POST", "/status-list/set", json!({ "id": list["id"], "index": 7, "status": 1 }));
    assert_eq!(ok(&w, "check_credential_status", json!({ "id": credential["id"] }))["status"], "revoked");
    assert_eq!(ok(&w, "credentials", json!({}))[0]["status"]["status"], "revoked");
    assert_eq!(ok(&w, "check_credential_statuses", json!({})), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A CAWG signing certificate from a running ca-example-cawg (OWT_CAWG_CA, e.g. http://localhost:4011), as the
/// window gets one: the CA's invitation opened as a link, the emailed code, and the certificate kept after reopening.
#[test]
fn signing_certificate_from_a_cawg_ca() {
    let Ok(ca) = std::env::var("OWT_CAWG_CA") else {
        eprintln!("SKIPPED: set OWT_CAWG_CA to a running ca-example-cawg");
        return;
    };
    let ca = ca.trim_end_matches('/').to_string();
    // The CA proves its did:web, which is on this machine
    let known = std::env::var("OWT_HOSTS").map(|hosts| hosts + ",").unwrap_or_default();
    std::env::set_var("OWT_HOSTS", format!("{known}{}={ca}", ca.split_once("://").unwrap().1));
    let http = reqwest::blocking::Client::new();
    // The subscriber agreement that the person accepts on the CA's site
    let info: Value = http.get(format!("{ca}/api/ca")).send().unwrap().json().unwrap();
    let agreement = json!({ "agreement": info["agreement"]["sha256"] });
    let invitation = || http.post(format!("{ca}/api/invitations")).json(&agreement).send().unwrap().json::<Value>().unwrap()["url"].as_str().unwrap().to_string();
    let dir = std::env::temp_dir().join(format!("owt-app-cawg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let email = format!("app-{}@example.com", std::process::id());
    let id = {
        let (_app, w) = app(&dir.join("wallet.owt"));
        ok(&w, "open_wallet", json!({ "passphrase": PASSPHRASE }));
        let link = invitation();
        let opened = ok(&w, "open_link", json!({ "link": link }));
        assert_eq!(opened["kind"], "enrollment");
        assert!(invoke(&w, "accept_invitation", json!({ "invitation": link })).unwrap_err().contains("enrollment"));
        let refused = invoke(&w, "enroll_certificate", json!({ "invitation": link, "email": email, "renews": null })).unwrap_err();
        assert!(refused.contains("Trusted certificates"), "{refused}");

        let root = http.get(format!("{ca}/ca.pem")).send().unwrap().text().unwrap();
        let trusted = ok(&w, "trust_certificate", json!({ "certificate": root, "path": null, "uses": ["signing"] }));
        assert_eq!(trusted["uses"], json!(["signing"]));
        let e = ok(&w, "enroll_certificate", json!({ "invitation": link, "email": email, "renews": null }));
        let id = e["id"].as_str().unwrap().to_string();
        poll("the code request", || (ok(&w, "enrollments", json!({}))[0]["state"] == "code-needed").then_some(()));
        let code = poll("the emailed code", || {
            let outbox: Vec<Value> = http.get(format!("{ca}/api/outbox")).send().unwrap().json().unwrap();
            outbox.iter().filter(|m| m["to"] == email.as_str()).find_map(|m| {
                m["body"].as_str()?.replace(&email, "").split(|c: char| !c.is_ascii_digit()).find(|run| run.len() == 6).map(str::to_string)
            })
        });
        assert!(invoke(&w, "submit_enrollment_code", json!({ "id": id, "code": code, "matches": false })).is_err(), "the person must compare the email");
        ok(&w, "submit_enrollment_code", json!({ "id": id, "code": code, "matches": true }));
        let issued = poll("the certificate", || {
            let e = ok(&w, "enrollments", json!({}))[0].clone();
            assert_ne!(e["state"], "failed", "{e}");
            (e["state"] == "issued").then_some(e)
        });
        assert_eq!(issued["certificate"]["email"], email.as_str());
        assert!(!issued.to_string().contains("secret"));
        id
    };
    let (_app, w) = app(&dir.join("wallet.owt"));
    ok(&w, "open_wallet", json!({ "passphrase": PASSPHRASE }));
    let kept = ok(&w, "enrollments", json!({}));
    assert_eq!(kept[0]["id"], id.as_str());
    assert_eq!(kept[0]["state"], "issued");

    // With did-com-o-tron running (and the CA issuing under its CAWG root), sign a content credential with it
    if let Ok(requester) = std::env::var("OWT_SIGNOFF_REQUESTER") {
        let requester = requester.trim_end_matches('/');
        let asset = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../did-com-o-tron/fixtures/sample.jpg")).unwrap();
        let boundary = "owt-app-boundary";
        let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n").into_bytes();
        body.extend(asset);
        body.extend(format!("\r\n--{boundary}--\r\n").into_bytes());
        let upload: Value = http
            .post(format!("{requester}/api/sessions"))
            .header("content-type", format!("multipart/form-data; boundary={boundary}"))
            .body(body)
            .send()
            .unwrap()
            .json()
            .unwrap();
        let session = upload["session_id"].as_str().unwrap();
        let asked: Value = http.post(format!("{requester}/api/sessions/{session}/signoff")).json(&json!({})).send().unwrap().json().unwrap();
        let link = asked["invitation_url"].as_str().unwrap();
        assert!(invoke(&w, "accept_invitation", json!({ "invitation": link })).unwrap_err().contains("sign-off"));
        let opened = ok(&w, "open_link", json!({ "link": link }));
        assert_eq!(opened["kind"], "signoff");
        let signoff = opened["signoff"]["id"].as_str().unwrap().to_string();
        poll("the sign-off request", || (ok(&w, "signoffs", json!({}))[0]["state"] == "request-received").then_some(()));
        ok(&w, "approve_signoff", json!({ "id": signoff, "enrollment": null }));
        poll("the signed manifest", || {
            let s = ok(&w, "signoffs", json!({}))[0].clone();
            assert!(s["state"] != "failed" && s["state"] != "unconfirmed", "{s}");
            (s["state"] == "signed").then_some(())
        });
        let view: Value = http.get(format!("{requester}/api/sessions/{session}")).send().unwrap().json().unwrap();
        assert_eq!(view["signoff"]["status"], "signed", "{view}");
    }

    let revoked = ok(&w, "revoke_certificate", json!({ "id": id, "invitation": invitation(), "reason": null }));
    assert_eq!(revoked["certificate"]["revoked"], "keyCompromise");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A certificate under an offer of a running ca-example-cawg (OWT_CAWG_CA, with SIMULATED_PERSON=1), as the window gets
/// one: what the CA offers, the preview, and nothing without a yes to what was shown.
#[test]
fn certificate_under_an_offer_of_a_cawg_ca() {
    let Ok(ca) = std::env::var("OWT_CAWG_CA") else {
        eprintln!("SKIPPED: set OWT_CAWG_CA to a running ca-example-cawg");
        return;
    };
    let ca = ca.trim_end_matches('/').to_string();
    let known = std::env::var("OWT_HOSTS").map(|hosts| hosts + ",").unwrap_or_default();
    std::env::set_var("OWT_HOSTS", format!("{known}{}={ca}", ca.split_once("://").unwrap().1));
    std::env::set_var("OWT_NO_BROWSER", "1");
    let http = reqwest::blocking::Client::new();
    let dir = std::env::temp_dir().join(format!("owt-app-offer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (_app, w) = app(&dir.join("wallet.owt"));
    ok(&w, "open_wallet", json!({ "passphrase": PASSPHRASE }));
    ok(&w, "trust_certificate", json!({ "certificate": http.get(format!("{ca}/ca.pem")).send().unwrap().text().unwrap(), "path": null, "uses": ["signing"] }));

    let found = ok(&w, "ca_offers", json!({ "url": ca }));
    let Some(offer) = found["offers"].as_array().unwrap().iter().find(|o| o["title"].as_str().unwrap().starts_with("Verified person")) else {
        eprintln!("SKIPPED: the CA has no offers (SIMULATED_PERSON=1)");
        return;
    };
    assert_eq!(offer["test"], true);
    ok(&w, "open_offer_page", json!({ "id": offer["id"], "page": "page" }));
    assert!(invoke(&w, "open_offer_page", json!({ "id": offer["id"], "page": "elsewhere" })).is_err());

    // The person on the CA's page
    let started = http.post(format!("{ca}/api/persons")).json(&json!({ "offer": offer["id"] })).send().unwrap();
    let cookie = started.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    let person = started.json::<Value>().unwrap()["id"].as_str().unwrap().to_string();
    let step = |action: &str, body: Value| {
        let response = http.post(format!("{ca}/api/enrollments/{person}/{action}")).header("cookie", &cookie).json(&body).send().unwrap();
        assert!(response.status().is_success(), "{action}: {}", response.text().unwrap());
        response.json::<Value>().unwrap()
    };
    step("document", json!({ "specimen": "passport" }));
    step("presence", json!({ "method": "agent", "values_confirmed": true, "matches": true }));
    let invitation = step("invitation", json!({}))["url"].clone();

    let enroll = |sha256: &Value| invoke(&w, "enroll_with_offer", json!({ "invitation": invitation, "offer": offer["id"], "sha256": sha256 }));
    assert!(enroll(&json!("another version")).is_err());
    let id = enroll(&offer["sha256"]).unwrap()["id"].clone();
    let reach = |state: &str| {
        poll(state, || {
            let e = ok(&w, "enrollments", json!({}))[0].clone();
            assert_ne!(e["state"], "failed", "{e}");
            (e["state"] == state).then_some(e)
        })
    };
    reach("approve-ca");
    ok(&w, "approve_enrollment_ca", json!({ "id": id }));
    step("confirm", json!({ "fingerprint": reach("confirm-on-site")["fingerprint"] }));
    let shown = reach("approve-certificate");
    assert_eq!(shown["preview"]["fields"][0], json!({ "name": "Name", "value": "Zoë Specimen" }));
    assert!(invoke(&w, "approve_certificate", json!({ "id": id, "preview": "something else" })).is_err());
    ok(&w, "approve_certificate", json!({ "id": id, "preview": shown["preview"]["sha256"] }));
    let issued = reach("issued");
    assert_eq!((&issued["name"], &issued["certificate"]["email"]), (&json!("Zoë Specimen"), &json!("")));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Trust registries (TRQP) from the window: a framework found from its did:web authority, a direct query, removal.
#[test]
fn trust_registries() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../interop/trqp");
    if !dir.join("node_modules/@cognitiveproof/cawg-trqp").exists() {
        assert_ne!(std::env::var("OWT_REQUIRE_INTEROP").as_deref(), Ok("1"), "interop/trqp is not installed: run npm install there");
        eprintln!("SKIPPED: run `npm install` in interop/trqp");
        return;
    }
    /// Stops the registry however the test ends.
    struct Stop(std::process::Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut registry = Stop(std::process::Command::new("node").arg("registry.mjs").current_dir(&dir).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(registry.0.stdout.take().unwrap()), &mut line).unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap();
    let (url, authority) = (ready["url"].as_str().unwrap(), ready["authority"].as_str().unwrap());

    let dir = std::env::temp_dir().join(format!("owt-app-trqp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (_app, w) = app(&dir.join("wallet.owt"));
    ok(&w, "open_wallet", json!({ "passphrase": PASSPHRASE }));
    let added = ok(&w, "add_trust_framework", json!({ "authorityId": authority, "endpoint": null, "label": "Guild" }));
    assert_eq!(added["endpoint"], url);
    assert_eq!(ok(&w, "trust_frameworks", json!({}))[0]["label"], "Guild");
    let query = json!({ "entity_id": "did:web:peer.example", "authority_id": authority, "action": "govern", "resource": "consent" });
    let answer = ok(&w, "trqp_query", json!({ "kind": "recognition", "query": query, "endpoint": null }));
    assert_eq!(answer["yes"], true);
    assert_eq!(ok(&w, "check_credential_issuers", json!({})), 0);
    ok(&w, "remove_trust_framework", json!({ "authorityId": authority }));
    assert_eq!(ok(&w, "trust_frameworks", json!({})), json!([]));
    drop(registry);
    let _ = std::fs::remove_dir_all(&dir);
}
