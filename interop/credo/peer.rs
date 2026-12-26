//! A Credo agent (`src/peer.ts`) for the interop tests of any crate here, which include this file as a module.
#![allow(dead_code)]

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

pub const TIMEOUT: Duration = Duration::from_secs(20);

pub struct Credo {
    _child: Child,
    control: String,
    /// Where its OpenID endpoints and status lists are.
    pub openid: String,
    http: reqwest::Client,
}

impl Credo {
    pub async fn start() -> Option<Self> {
        Self::start_with(&[]).await
    }

    /// A Credo mediator: WebSocket inbound, Coordinate Mediation 2.0, Message Pickup 4.0.
    pub async fn start_mediator() -> Option<Self> {
        Self::start_with(&["--mediator"]).await
    }

    /// A mediator listening on `port`, which peers reach on `told`.
    #[allow(dead_code)]
    pub async fn start_mediator_behind(port: u16, told: u16) -> Option<Self> {
        Self::start_with(&["--mediator", &format!("--didcomm={port},{told}")]).await
    }

    /// Credo as holder: it takes offers when told to.
    pub async fn start_holder() -> Option<Self> {
        Self::start_with(&["--holder"]).await
    }

    async fn start_with(args: &[&str]) -> Option<Self> {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../interop/credo");
        let tsx = dir.join("node_modules/.bin/tsx");
        if !tsx.exists() {
            if std::env::var("OWT_REQUIRE_INTEROP").as_deref() == Ok("1") {
                panic!("interop/credo is not installed: run npm install there");
            }
            eprintln!("SKIPPED: run `npm install` in interop/credo to test against Credo");
            return None;
        }
        let mut child = Command::new(tsx)
            .arg("src/peer.ts")
            .args(args)
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if std::env::var("CREDO_LOG").is_ok() { Stdio::inherit() } else { Stdio::null() })
            .kill_on_drop(true)
            .spawn()
            .expect("start the Credo peer");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(Duration::from_secs(60), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    if v["ready"] == json!(true) {
                        return v;
                    }
                }
            }
            panic!("the Credo peer exited before it was ready");
        })
        .await
        .expect("the Credo peer did not start in time");
        Some(Self { _child: child, control: ready["control"].as_str().unwrap().to_string(), openid: ready["openid"].as_str().unwrap().to_string(), http: reqwest::Client::new() })
    }

    pub async fn call(&self, method: &str, path: &str, body: Value) -> Value {
        let url = format!("{}{path}", self.control);
        let request = if method == "GET" { self.http.get(url) } else { self.http.post(url).json(&body) };
        let response = request.send().await.expect("call the Credo peer");
        let status = response.status();
        let value: Value = response.json().await.unwrap();
        assert!(status.is_success(), "Credo {method} {path} failed: {}", value["error"].as_str().unwrap_or_default());
        value
    }

    pub async fn connections(&self) -> Vec<Value> {
        self.call("GET", "/connections", json!({})).await.as_array().unwrap().clone()
    }

    /// Wait until Credo has a v2 connection whose theirDid satisfies `their_did`.
    pub async fn wait_for_connection(&self, their_did: impl Fn(&str) -> bool) -> Value {
        poll(|| async {
            self.connections()
                .await
                .into_iter()
                .find(|c| c["didcommVersion"] == "v2" && c["theirDid"].as_str().is_some_and(&their_did))
        })
        .await
        .expect("Credo made no connection")
    }

    /// Fail if Credo could not process anything we sent.
    pub async fn assert_no_failures(&self) {
        let received = self.call("GET", "/received", json!({})).await;
        let failures: Vec<&Value> = received.as_array().unwrap().iter().filter(|r| r["kind"] == "processing-failed").collect();
        assert!(failures.is_empty(), "Credo failed to process messages: {failures:?}");
    }

    pub async fn wait_for_received(&self, matches: impl Fn(&Value) -> bool) -> Value {
        match poll(|| async { self.call("GET", "/received", json!({})).await.as_array().unwrap().iter().find(|r| matches(r)).cloned() }).await {
            Some(found) => found,
            None => panic!("Credo did not receive it; it got: {}", self.call("GET", "/received", json!({})).await),
        }
    }
}

pub async fn poll<F, Fut, T>(mut f: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while tokio::time::Instant::now() < deadline {
        if let Some(v) = f().await {
            return Some(v);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}
