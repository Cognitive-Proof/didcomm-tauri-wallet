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
    /// Sockets that belong to one connection, never to every user of their URL: opened with a ticket.
    of_connections: Mutex<HashMap<String, mpsc::Sender<String>>>,
}

impl WsPool {
    pub(crate) fn of_connection(&self, id: &str) -> Option<mpsc::Sender<String>> {
        self.of_connections.lock().unwrap().get(id).filter(|tx| !tx.is_closed()).cloned()
    }

    pub(crate) fn close_of_connection(&self, id: &str) {
        self.of_connections.lock().unwrap().remove(id);
    }

    pub(crate) async fn open_of_connection(&self, agent: &Agent, id: &str, endpoint: &str, token: &str) -> Result<()> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let fail = || AgentError::Send("WebSocket handshake failed".into());
        let mut url = url::Url::parse(endpoint).map_err(|_| fail())?;
        let scheme = match url.scheme() {
            "https" => "wss",
            "http" if matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) => "ws",
            _ => return Err(fail()),
        };
        if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
            return Err(fail());
        }
        url.set_scheme(scheme).map_err(|_| fail())?;
        let mut request = url.as_str().into_client_request().map_err(|_| fail())?;
        let mut auth = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| fail())?;
        auth.set_sensitive(true);
        request.headers_mut().insert("authorization", auth);
        let (mut socket, _) = tokio::time::timeout(std::time::Duration::from_secs(10),
            tokio_tungstenite::connect_async(request)).await.map_err(|_| fail())?.map_err(|_| fail())?;
        let (tx, mut rx) = mpsc::channel::<String>(16);
        let weak_tx = tx.downgrade();
        self.of_connections.lock().unwrap().insert(id.to_owned(), tx);
        let weak = std::sync::Arc::downgrade(&agent.inner);
        let id = id.to_owned();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    outgoing = rx.recv() => {
                        let Some(text) = outgoing else { break };
                        if socket.send(WsMessage::Text(text.into())).await.is_err() { break }
                    }
                    incoming = socket.next() => {
                        let data = match incoming {
                            Some(Ok(WsMessage::Text(text))) if text.len() <= 1024 * 1024 => text.as_bytes().to_vec(),
                            Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => continue,
                            _ => break,
                        };
                        let Some(inner) = weak.upgrade() else { break };
                        tokio::spawn(Agent { inner }.receive_owned(data));
                    }
                }
            }
            if let (Some(inner), Some(tx)) = (weak.upgrade(), weak_tx.upgrade()) {
                let agent = Agent { inner };
                let lost = {
                    let mut channels = agent.inner.ws.of_connections.lock().unwrap();
                    let current = channels.get(&id).is_some_and(|v| v.same_channel(&tx));
                    if current { channels.remove(&id); }
                    current
                };
                if lost {
                    agent.inner.hooks.connection_socket_lost(&id, url.as_str());
                }
            }
            let _ = socket.close(None).await;
        });
        Ok(())
    }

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
            agent.inner.ws.remove(&uri);
            agent.inner.hooks.socket_closed(&uri);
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

impl Agent {
    /// Open a WebSocket that carries one connection's messages (see [`crate::hooks::SocketUse`]), at the WebSocket form
    /// of the peer's `endpoint`, with the `ticket` the peer gave us for it.
    pub async fn open_connection_socket(&self, connection_id: &str, endpoint: &str, ticket: &str) -> Result<()> {
        self.inner.ws.open_of_connection(self, connection_id, endpoint, ticket).await
    }

    pub fn has_connection_socket(&self, connection_id: &str) -> bool {
        self.inner.ws.of_connection(connection_id).is_some()
    }

    pub fn close_connection_socket(&self, connection_id: &str) {
        self.inner.ws.close_of_connection(connection_id);
    }

    /// Whether the shared WebSocket to `uri` is open.
    pub fn has_socket(&self, uri: &str) -> bool {
        self.inner.ws.is_open(uri)
    }
}
