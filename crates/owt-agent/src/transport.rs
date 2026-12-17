//! Transports: HTTP inbound (peers POST to us), HTTP and WebSocket outbound.
//!
//! A WebSocket stays open after the first message: whatever the peer sends back on it (replies with return routing,
//! live delivery from a mediator) goes to the agent.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::agent::{Agent, AgentEvent};
use crate::error::{AgentError, Result};

const MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;

async fn inbound(State(agent): State<Agent>, body: Bytes) -> StatusCode {
    // Process after answering: the peer does not wait for our handling (no return routing on inbound HTTP yet)
    tokio::spawn(agent.receive_owned(body.to_vec()));
    StatusCode::ACCEPTED
}

pub async fn serve_http(agent: Agent, bind: SocketAddr) -> Result<(SocketAddr, JoinHandle<()>)> {
    let app = Router::new()
        .route("/", post(inbound))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_MESSAGE_BYTES))
        .with_state(agent);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!(%error, "HTTP inbound transport stopped");
        }
    });
    Ok((addr, task))
}

pub fn is_websocket(uri: &str) -> bool {
    uri.starts_with("ws://") || uri.starts_with("wss://")
}

pub fn is_http(uri: &str) -> bool {
    uri.starts_with("http://") || uri.starts_with("https://")
}

/// Open WebSockets, by URI.
#[derive(Default)]
pub struct WsPool {
    sockets: Mutex<HashMap<String, mpsc::UnboundedSender<String>>>,
}

impl WsPool {
    /// Send on the open socket to `uri`, opening one if there is none.
    pub async fn send(&self, agent: &Agent, uri: &str, payload: String) -> Result<()> {
        let open = self.sockets.lock().unwrap().get(uri).filter(|tx| !tx.is_closed()).cloned();
        let tx = match open {
            Some(tx) => tx,
            None => self.connect(agent, uri).await?,
        };
        tx.send(payload).map_err(|_| AgentError::Send(format!("the WebSocket to {uri} closed")))
    }

    async fn connect(&self, agent: &Agent, uri: &str) -> Result<mpsc::UnboundedSender<String>> {
        let (socket, _) = tokio_tungstenite::connect_async(uri)
            .await
            .map_err(|e| AgentError::Send(format!("WebSocket to {uri}: {e}")))?;
        tracing::debug!(%uri, "WebSocket open");
        let (mut write, mut read) = socket.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        self.sockets.lock().unwrap().insert(uri.to_string(), tx.clone());

        tokio::spawn(async move {
            while let Some(payload) = rx.recv().await {
                if write.send(WsMessage::Text(payload.into())).await.is_err() {
                    break;
                }
            }
            let _ = write.close().await;
        });

        let agent = agent.clone();
        let uri = uri.to_string();
        let reader_tx = tx.clone();
        tokio::spawn(async move {
            while let Some(frame) = read.next().await {
                let data = match frame {
                    Ok(WsMessage::Text(text)) => text.as_bytes().to_vec(),
                    Ok(WsMessage::Binary(bytes)) => bytes.to_vec(),
                    Ok(WsMessage::Close(_)) | Err(_) => break,
                    Ok(_) => continue,
                };
                tokio::spawn(agent.clone().receive_owned(data));
            }
            tracing::debug!(%uri, "WebSocket closed");
            drop(reader_tx);
            agent.websocket_closed(&uri);
            agent.emit(AgentEvent::TransportClosed { uri });
        });
        Ok(tx)
    }

    /// Forget the socket to `uri` (after it closed).
    pub fn remove(&self, uri: &str) {
        self.sockets.lock().unwrap().remove(uri);
    }

    pub fn is_open(&self, uri: &str) -> bool {
        self.sockets.lock().unwrap().get(uri).is_some_and(|tx| !tx.is_closed())
    }
}
