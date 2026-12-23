//! Backups through the app's commands (Tauri's mock runtime, the IPC the window uses): set up a backup into a folder,
//! export one, and restore it on a "new computer" (a fresh app with no wallet) from the lock screen.

use std::path::Path;

use serde_json::{json, Value};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};

fn app(wallet: &Path) -> (tauri::App<MockRuntime>, WebviewWindow<MockRuntime>) {
    let app = owt_wallet_lib::setup(mock_builder(), Some(wallet.to_path_buf())).build(mock_context(noop_assets())).unwrap();
    let window = WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
    (app, window)
}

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

fn poll<T>(mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..150 {
        if let Some(v) = f() {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("timed out");
}

#[test]
fn back_up_and_restore_through_the_app() {
    std::env::set_var("OWT_BIND", "127.0.0.1:0"); // so the peer below can reach the first wallet
    let dir = std::env::temp_dir().join(format!("owt-wallet-backup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let folder = dir.join("synced");
    std::fs::create_dir_all(&folder).unwrap();

    // The first computer: a wallet with an invitation, backed up to a folder
    let (first_app, w) = app(&dir.join("first.owt"));
    ok(&w, "open_wallet", json!({ "passphrase": "first computer passphrase" }));
    assert_eq!(ok(&w, "status", json!({}))["backup"], Value::Null);
    let recovery_key = ok(&w, "set_up_backup", json!({ "folder": folder.to_str().unwrap() }));
    let recovery_key = recovery_key.as_str().unwrap().to_string();
    assert_eq!(recovery_key.len(), 39);
    // A peer connects and writes, so there is something to restore
    let invitation = ok(&w, "create_invitation", json!({ "goal": "before the backup", "reusable": false }));
    let peers = tokio::runtime::Runtime::new().unwrap();
    let peer = owt_holder::Agent::open(Default::default()).unwrap();
    peers.block_on(async {
        peer.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let connection = peer.accept_invitation(invitation["url"].as_str().unwrap()).await.unwrap();
        peer.send_basic_message(&connection.id, "kept in the backup").await.unwrap();
    });
    let connection = poll(|| ok(&w, "connections", json!({})).as_array().unwrap().first().cloned());
    poll(|| {
        let messages = ok(&w, "messages", json!({ "connectionId": connection["id"] }));
        messages.as_array().unwrap().iter().any(|m| m["content"] == "kept in the backup").then_some(())
    });
    let backup = ok(&w, "status", json!({}))["backup"].clone();
    let file = backup["file"].as_str().unwrap().to_string();
    assert!(backup["last_backup_at"].is_u64() && backup["error"].is_null(), "{backup}");
    let export = dir.join("export.owtbackup");
    ok(&w, "export_backup", json!({ "path": export.to_str().unwrap() }));
    assert!(invoke(&w, "set_backup_folder", json!({ "folder": dir.join("nope").to_str().unwrap() })).is_err());
    drop(w);
    drop(first_app);

    // A new computer: no wallet yet, so the lock screen offers to restore
    let (_second_app, w) = app(&dir.join("second.owt"));
    assert_eq!(ok(&w, "status", json!({}))["exists"], false);
    let args = |key: &str, passphrase: &str| json!({ "file": file, "recoveryKey": key, "passphrase": passphrase });
    let wrong = invoke(&w, "restore_backup", args("0000-0000-0000-0000-0000-0000-0000-0000", "second computer passphrase")).unwrap_err();
    assert_eq!(wrong, "cannot unlock the wallet: the recovery key does not open this backup");
    assert_eq!(invoke(&w, "restore_backup", args(&recovery_key, "short")).unwrap_err(), "use at least 8 characters");
    assert_eq!(ok(&w, "status", json!({}))["exists"], false, "nothing written by failed restores");
    let status = ok(&w, "restore_backup", args(&recovery_key.to_lowercase(), "second computer passphrase"));
    assert_eq!(status["open"], true);
    assert_eq!(status["unlock_methods"], json!(["passphrase"]));
    assert_eq!(status["backup"]["file"], file.as_str(), "backups carry on");
    assert_eq!(ok(&w, "connections", json!({})), json!([connection]));
    let messages = ok(&w, "messages", json!({ "connectionId": connection["id"] }));
    assert_eq!(messages[0]["content"], "kept in the backup");
    assert!(invoke(&w, "restore_backup", args(&recovery_key, "second computer passphrase")).is_err(), "a wallet is open");

    // The exported file restores too (into a third wallet)
    let (_third_app, w3) = app(&dir.join("third.owt"));
    ok(&w3, "restore_backup", json!({ "file": export.to_str().unwrap(), "recoveryKey": recovery_key, "passphrase": "third computer passphrase" }));
    drop(w3);

    // Turning backups off keeps the files
    ok(&w, "turn_off_backup", json!({}));
    assert_eq!(ok(&w, "status", json!({}))["backup"], Value::Null);
    assert!(Path::new(&file).exists());
    let _ = std::fs::remove_dir_all(&dir);
}
