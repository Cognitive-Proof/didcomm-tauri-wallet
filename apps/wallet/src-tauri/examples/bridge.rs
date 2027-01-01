//! For tests only: the app's own window (`ui/`) in an ordinary browser, over the app's own commands (Tauri's mock
//! runtime), so that a browser driver can use it. `interop/utopia/src/wallet-window.mjs` does. The file is `OWT_WALLET`, which must
//! be a wallet made for the test: whoever reaches this server can use it.
//!
//! It listens on 127.0.0.1 and answers only pages it served itself. Prints `{"ready":true,"url":…}`; stops when its stdin
//! closes.

use std::convert::Infallible;
use std::future::IntoFuture;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{Listener, WebviewWindow, WebviewWindowBuilder};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

/// What the window uses of Tauri's global API.
const SHIM: &str = r#"
const listeners = {}
new EventSource('/events').onmessage = ({ data }) => {
  const { event, payload } = JSON.parse(data)
  for (const listener of listeners[event] ?? []) listener({ event, payload })
}
window.__TAURI__ = {
  core: {
    async invoke(command, args = {}, options = {}) {
      const raw = args instanceof Uint8Array
      const headers = { 'x-bridge': '1', 'content-type': raw ? 'application/octet-stream' : 'application/json' }
      for (const [name, value] of Object.entries(options.headers ?? {})) headers[`x-arg-${name}`] = value
      const response = await fetch(`/invoke/${command}`, { method: 'POST', headers, body: raw ? args : JSON.stringify(args) })
      const result = await response.json()
      if (!response.ok) throw result
      return result
    },
  },
  event: { async listen(event, listener) { (listeners[event] ??= []).push(listener) } },
  dialog: {},
}
"#;

const CSP: &str = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'";

struct Bridge {
    window: WebviewWindow<MockRuntime>,
    events: broadcast::Sender<String>,
    host: String,
}

impl Bridge {
    fn is_own_page(&self, headers: &HeaderMap) -> bool {
        headers.get(header::HOST).is_some_and(|h| h.as_bytes() == self.host.as_bytes())
    }
}

async fn invoke(State(bridge): State<Arc<Bridge>>, Path(command): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    // The header makes a browser ask first when another site's page tries this
    if !bridge.is_own_page(&headers) || !headers.contains_key("x-bridge") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let raw = headers.get(header::CONTENT_TYPE).is_some_and(|t| t == "application/octet-stream");
    let mut arguments = HeaderMap::new();
    for (name, value) in &headers {
        if let Some(name) = name.as_str().strip_prefix("x-arg-").and_then(|n| HeaderName::try_from(n).ok()) {
            arguments.insert(name, value.clone());
        }
    }
    let request = InvokeRequest {
        cmd: command,
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: "tauri://localhost".parse().unwrap(),
        body: if raw { InvokeBody::Raw(body.to_vec()) } else { InvokeBody::Json(serde_json::from_slice(&body).unwrap_or_default()) },
        headers: arguments,
        invoke_key: INVOKE_KEY.to_string(),
    };
    let window = bridge.window.clone();
    match tokio::task::spawn_blocking(move || get_ipc_response(&window, request)).await {
        Ok(Ok(answer)) => Json(answer.deserialize::<Value>().unwrap_or_default()).into_response(),
        Ok(Err(error)) => (StatusCode::BAD_REQUEST, Json(error)).into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!(error.to_string()))).into_response(),
    }
}

async fn events(State(bridge): State<Arc<Bridge>>, headers: HeaderMap) -> Response {
    if !bridge.is_own_page(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let stream = BroadcastStream::new(bridge.events.subscribe()).filter_map(|event| event.ok().map(|data| Ok::<_, Infallible>(Event::default().data(data))));
    Sse::new(stream).into_response()
}

async fn page(path: Option<Path<String>>) -> Response {
    let (file, kind) = match path.as_ref().map_or("", |p| p.0.as_str()) {
        "" => ("index.html", "text/html"),
        "app.js" => ("app.js", "text/javascript"),
        "marked.js" => ("marked.js", "text/javascript"),
        "markdown.js" => ("markdown.js", "text/javascript"),
        "style.css" => ("style.css", "text/css"),
        "tauri.js" => return ([(header::CONTENT_TYPE, "text/javascript")], SHIM).into_response(),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let ui = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ui");
    let text = std::fs::read_to_string(ui.join(file)).unwrap_or_default().replace("<script src=\"app.js\"", "<script src=\"tauri.js\" defer></script>\n  <script src=\"app.js\"");
    ([(header::CONTENT_TYPE, HeaderValue::from_static(kind)), (header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP))], text).into_response()
}

fn main() {
    let wallet = PathBuf::from(std::env::var_os("OWT_WALLET").expect("OWT_WALLET: a wallet file for the test"));
    let app = owt_wallet_lib::setup(mock_builder(), Some(wallet)).build(mock_context(noop_assets())).unwrap();
    let window = WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
    let (events_out, _) = broadcast::channel(256);
    for name in ["agent-event", "links-waiting", "sign-in-finished"] {
        let out = events_out.clone();
        app.listen_any(name, move |event| {
            let payload: Value = serde_json::from_str(event.payload()).unwrap_or_default();
            let _ = out.send(json!({ "event": name, "payload": payload }).to_string());
        });
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        println!("{}", json!({ "ready": true, "url": format!("http://{host}/") }));
        let bridge = Arc::new(Bridge { window, events: events_out, host });
        let router = Router::new()
            .route("/", get(page))
            .route("/{file}", get(page))
            .route("/events", get(events))
            .route("/invoke/{command}", post(invoke))
            .layer(axum::extract::DefaultBodyLimit::max(64 << 20))
            .with_state(bridge);
        let stdin_closed = tokio::task::spawn_blocking(|| std::io::copy(&mut std::io::stdin(), &mut std::io::sink()));
        tokio::select! {
            _ = axum::serve(listener, router).into_future() => {}
            _ = stdin_closed => {}
        }
    });
    std::process::exit(0);
}
