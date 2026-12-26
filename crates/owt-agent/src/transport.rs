//! Transports, HTTP and WebSocket, inbound (peers reach us) and outbound.
//!
//! A WebSocket stays open after the first message. On ours, whatever the peer sends back (replies with return routing,
//! live delivery from a mediator) goes to the agent. On the peer's, we may send what we have for the peer.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message as Frame, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use owt_didcomm::DIDCOMM_ENCRYPTED_MEDIA_TYPE;

use crate::agent::{Agent, AgentEvent, Channel};
use crate::error::{AgentError, Result};

const MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;

/// Messages of one socket that wait to be handled. More make the peer wait.
const MAX_WAITING: usize = 32;

/// How long opening a WebSocket may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// When to ping a WebSocket of ours: first after one interval, and never in a burst to catch up.
fn pings(every: Duration) -> tokio::time::Interval {
    let mut pings = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    pings
}

/// A message in a request: refused, answered in the response if the peer asks for that, or accepted.
async fn inbound(State(agent): State<Agent>, body: Bytes) -> Response {
    let reply = match agent.accept(&body, &Channel::Http).await {
        Ok(Some(accepted)) if accepted.reply_in_response => agent.clone().handle(accepted).await,
        Ok(Some(accepted)) => {
            // The peer does not wait for our handling
            tokio::spawn(agent.handle(accepted));
            Ok(None)
        }
        Ok(None) => Ok(None),
        Err(error) => Err(error),
    };
    match reply {
        Ok(Some(reply)) => ([(header::CONTENT_TYPE, DIDCOMM_ENCRYPTED_MEDIA_TYPE)], reply).into_response(),
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Err(error) => {
            let (status, why) = match error {
                AgentError::DidComm(_) | AgentError::Protocol(_) => (StatusCode::BAD_REQUEST, format!("DIDComm message refused: {error}")),
                _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string()),
            };
            (status, Json(serde_json::json!({ "error": why }))).into_response()
        }
    }
}

async fn inbound_websocket(State(agent): State<Agent>, upgrade: WebSocketUpgrade) -> Response {
    upgrade.max_message_size(MAX_MESSAGE_BYTES).on_upgrade(move |socket| peer_socket(agent, socket))
}

/// A WebSocket that a peer opened: its messages, and ours to the peer.
async fn peer_socket(agent: Agent, socket: WebSocket) {
    let (mut write, mut read) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        while let Some(payload) = rx.recv().await {
            if write.send(Frame::Text(payload.into())).await.is_err() {
                break;
            }
        }
    });
    // Handled in the order they came, while we go on reading: a handler may wait for the reply to a message of its own.
    // A message's handling starts at once, so that its reply goes ahead of what others send once they hear of it.
    let mut waiting = VecDeque::new();
    let mut handling = None;
    let channel = Channel::WebSocket(tx);
    loop {
        if handling.is_none() {
            handling = waiting.pop_front().map(|accepted| agent.clone().handle(accepted));
        }
        let frame = tokio::select! {
            biased;
            _ = async { handling.as_mut().expect("checked").await }, if handling.is_some() => {
                handling = None;
                continue;
            }
            frame = read.next(), if waiting.len() < MAX_WAITING => frame,
        };
        let data = match frame {
            Some(Ok(Frame::Text(text))) => text.as_bytes().to_vec(),
            Some(Ok(Frame::Binary(bytes))) => bytes.to_vec(),
            Some(Ok(Frame::Ping(_) | Frame::Pong(_))) => continue,
            Some(Ok(Frame::Close(_)) | Err(_)) | None => break,
        };
        match agent.accept(&data, &channel).await {
            Ok(Some(accepted)) => waiting.push_back(accepted),
            Ok(None) => {}
            // What we refuse is reported to us as an event. We can't answer it: a peer with no connection here, whose
            // invitation was used or ended, learns that from the closed socket. Another may go on.
            Err(_) if agent.inner.connections_only && !agent.inner.ws.is_of_a_peer(&channel) => break,
            Err(_) => {}
        }
    }
    // The peer left, but what it sent still counts
    let rest = agent.clone();
    tokio::spawn(async move {
        if let Some(handling) = handling {
            let _ = handling.await;
        }
        for accepted in waiting {
            let _ = rest.clone().handle(accepted).await;
        }
    });
    // Ends the channel, and so the socket's use
    writer.abort();
    let _ = writer.await;
    agent.inner.ws.forget_closed();
}

pub async fn serve_http(agent: Agent, bind: SocketAddr) -> Result<(SocketAddr, JoinHandle<()>)> {
    let app = agent.router();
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
    /// Sockets that peers opened to us, by connection: the last that a message of the peer came on.
    of_peers: Mutex<HashMap<String, PeerSocket>>,
}

#[derive(Clone)]
pub(crate) struct PeerSocket {
    pub(crate) tx: mpsc::UnboundedSender<String>,
    /// The peer asked for our messages here (`return_route`). Otherwise the socket may be of someone who passes the
    /// peer's messages on, and is only for a peer that can't be reached elsewhere.
    pub(crate) asked: bool,
}

impl WsPool {
    pub(crate) fn of_peer(&self, connection_id: &str) -> Option<PeerSocket> {
        self.of_peers.lock().unwrap().get(connection_id).filter(|socket| !socket.tx.is_closed()).cloned()
    }

    pub(crate) fn opened_by_peer(&self, connection_id: &str, tx: &mpsc::UnboundedSender<String>, asks: bool) {
        let mut sockets = self.of_peers.lock().unwrap();
        let asked = asks || sockets.get(connection_id).is_some_and(|socket| socket.asked && socket.tx.same_channel(tx));
        sockets.insert(connection_id.to_string(), PeerSocket { tx: tx.clone(), asked });
    }

    fn is_of_a_peer(&self, channel: &Channel) -> bool {
        let Channel::WebSocket(tx) = channel else { return false };
        self.of_peers.lock().unwrap().values().any(|socket| socket.tx.same_channel(tx))
    }

    pub(crate) fn close_of_peer(&self, connection_id: &str) {
        self.of_peers.lock().unwrap().remove(connection_id);
    }

    fn forget_closed(&self) {
        self.of_peers.lock().unwrap().retain(|_, socket| !socket.tx.is_closed());
    }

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
        let (mut socket, _) = tokio::time::timeout(CONNECT_TIMEOUT,
            tokio_tungstenite::connect_async(request)).await.map_err(|_| fail())?.map_err(|_| fail())?;
        let (tx, mut rx) = mpsc::channel::<String>(16);
        let weak_tx = tx.downgrade();
        self.of_connections.lock().unwrap().insert(id.to_owned(), tx);
        let weak = std::sync::Arc::downgrade(&agent.inner);
        let id = id.to_owned();
        let mut pings = pings(agent.inner.ping_every);
        tokio::spawn(async move {
            let mut heard = true;
            loop {
                tokio::select! {
                    _ = pings.tick() => {
                        if !std::mem::replace(&mut heard, false) {
                            tracing::debug!(%url, "WebSocket silent");
                            break;
                        }
                        if socket.send(WsMessage::Ping(Default::default())).await.is_err() { break }
                    }
                    outgoing = rx.recv() => {
                        let Some(text) = outgoing else { break };
                        if socket.send(WsMessage::Text(text.into())).await.is_err() { break }
                    }
                    incoming = socket.next() => {
                        heard = true;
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
            // A dead one can't be told
            let _ = tokio::time::timeout(CONNECT_TIMEOUT, socket.close(None)).await;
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
        let (socket, _) = tokio::time::timeout(CONNECT_TIMEOUT, tokio_tungstenite::connect_async(uri))
            .await
            .map_err(|_| AgentError::Send(format!("WebSocket to {uri}: no answer")))?
            .map_err(|e| AgentError::Send(format!("WebSocket to {uri}: {e}")))?;
        tracing::debug!(%uri, "WebSocket open");
        let (mut write, mut read) = socket.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        self.sockets.lock().unwrap().insert(uri.to_string(), tx.clone());

        let heard = Arc::new(AtomicBool::new(true));
        let mut pings = pings(agent.inner.ping_every);
        let mut writer = tokio::spawn({
            let heard = heard.clone();
            async move {
                loop {
                    let frame = tokio::select! {
                        payload = rx.recv() => match payload {
                            Some(payload) => WsMessage::Text(payload.into()),
                            None => break,
                        },
                        _ = pings.tick() => match heard.swap(false, Ordering::Relaxed) {
                            true => WsMessage::Ping(Default::default()),
                            false => break,
                        },
                    };
                    if write.send(frame).await.is_err() {
                        break;
                    }
                }
                // Not waited for: a dead one can't be told
                tokio::spawn(async move { tokio::time::timeout(CONNECT_TIMEOUT, write.close()).await });
            }
        });

        let agent = agent.clone();
        let uri = uri.to_string();
        let reader_tx = tx.clone();
        tokio::spawn(async move {
            loop {
                // The writer ends first when the peer is silent, or can't be written to
                let frame = tokio::select! {
                    frame = read.next() => frame,
                    _ = &mut writer => break,
                };
                let Some(frame) = frame else { break };
                heard.store(true, Ordering::Relaxed);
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
    /// The endpoints peers send to: `POST /`, and a WebSocket at `/ws`. A service nests it in its own router, and names
    /// the place in [`crate::AgentConfig::service`].
    pub fn router(&self) -> Router {
        Router::new()
            .route("/", post(inbound))
            .route("/ws", get(inbound_websocket))
            .layer(axum::extract::DefaultBodyLimit::max(MAX_MESSAGE_BYTES))
            .with_state(self.clone())
    }

    /// Whether the peer of a connection has a WebSocket open to us.
    pub fn has_peer_socket(&self, connection_id: &str) -> bool {
        self.inner.ws.of_peer(connection_id).is_some()
    }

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
