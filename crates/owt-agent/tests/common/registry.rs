//! The TRQP trust registry in interop/trqp (the @cognitiveproof/cawg-trqp stack consent-a-tron's registry runs),
//! started for a test. Skips (returns None) when it isn't installed, unless OWT_REQUIRE_INTEROP=1.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

pub struct Registry {
    _child: Child,
    pub url: String,
    pub authority: String,
    http: reqwest::Client,
}

impl Registry {
    pub async fn start() -> Option<Self> {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../interop/trqp");
        if !dir.join("node_modules/@cognitiveproof/cawg-trqp").exists() {
            if std::env::var("OWT_REQUIRE_INTEROP").as_deref() == Ok("1") {
                panic!("interop/trqp is not installed: run npm install there");
            }
            eprintln!("SKIPPED: run `npm install` in interop/trqp to test against a TRQP registry");
            return None;
        }
        let mut child = Command::new("node")
            .arg("registry.mjs")
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("start the TRQP registry");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(Duration::from_secs(30), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    if v["ready"] == json!(true) {
                        return v;
                    }
                }
            }
            panic!("the TRQP registry exited before it was ready");
        })
        .await
        .expect("the TRQP registry did not start in time");
        Some(Self {
            _child: child,
            url: ready["url"].as_str().unwrap().into(),
            authority: ready["authority"].as_str().unwrap().into(),
            http: reqwest::Client::new(),
        })
    }

    /// Grant `entity_id` permission to `action` on `resource` from now; returns the grant id.
    pub async fn grant(&self, entity_id: &str, action: &str, resource: &str) -> String {
        let grant: Value = self.http.post(format!("{}/test/grant", self.url)).json(&json!({ "entity_id": entity_id, "action": action, "resource": resource })).send().await.unwrap().json().await.unwrap();
        grant["id"].as_str().unwrap().to_string()
    }

    pub async fn revoke(&self, grant_id: &str) {
        let response = self.http.post(format!("{}/test/revoke", self.url)).json(&json!({ "grant_id": grant_id })).send().await.unwrap();
        assert!(response.status().is_success());
    }
}
