//! The agent: DIDs, connections over out-of-band 2.0, and message handling.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use owt_didcomm::did::peer::{create_peer2, create_peer4, is_peer4_long_form, peer4_input_doc, peer4_short_form};
use owt_didcomm::did::{did_of, same_did, DidDoc, DidResolver};
use owt_didcomm::encoding::{b64url_decode, b64url_encode};
use owt_didcomm::envelope::{pack_authcrypt, unpack, wrap_in_forwards};
use owt_didcomm::message::{now_seconds, PLAINTEXT_MEDIA_TYPE};
use owt_didcomm::routing::{route_to, Route};
use owt_didcomm::{Ed25519KeyPair, Message, Unpacked, X25519KeyPair, DIDCOMM_ENCRYPTED_MEDIA_TYPE};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::error::{AgentError, Result};
use crate::hooks::{Hooks, NoHooks, SocketUse};
use crate::protocol::{is_of, Inbound, Outcome, Protocol};
use crate::protocols::{self, *};
use crate::records::{canonical_did, BasicMessageRecord, Connection, ConnectionRole, ConnectionState, Invitation, OwnDid, PeerDid, PeerMethod};
use crate::storage::{MemoryStorage, Storage, Stored, MAX_ATTEMPTS};
use crate::transport::{is_http, is_websocket, WsPool};

/// How long to wait for the reply to a request (mediation, pickup).
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone)]
pub struct AgentConfig {
    pub storage: Arc<dyn Storage>,
    pub hooks: Arc<dyn Hooks>,
    /// The URL peers send messages to. None: set by `start_http_inbound`, or no endpoint (messages to us then
    /// need a mediator or return routing).
    pub endpoint: Option<String>,
    /// The WebSocket URL peers may use instead of `endpoint`: `<endpoint>/ws` where [`Agent::router`] is mounted.
    pub websocket_endpoint: Option<String>,
    /// The method of the DIDs we make.
    pub peer_method: PeerMethod,
    /// Refuse what is not authcrypted by the peer of a connection, or by who takes one of our invitations. Otherwise
    /// such messages are [`AgentEvent::Unhandled`].
    pub connections_only: bool,
    /// Whether we send to peers' endpoints. Without, messages go only where a peer reached us: in the response to its
    /// request, or on a WebSocket it opened.
    pub dials: bool,
    /// Tell a peer when we don't support a message of its, with a problem report.
    pub reports_unsupported: bool,
    /// Whether to take basic messages, and keep them.
    pub basic_messages: bool,
    /// The base of invitation URLs we make (`<base>?_oob=…`).
    pub invitation_base_url: String,
    /// Published hosts served on this machine instead (local runs).
    pub hosts: crate::web::Hosts,
    /// CAs (PEM) to trust for https besides the public ones, for tests against services with certificates of their own.
    pub test_roots: Vec<String>,
    /// How often to ping the WebSockets we opened. One that is silent from one ping to the next is dead: it is closed,
    /// and the hooks hear of it. Nothing else tells, when the network changed or the computer slept.
    pub ping_every: Duration,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            storage: Arc::new(MemoryStorage::default()),
            hooks: Arc::new(NoHooks),
            endpoint: None,
            websocket_endpoint: None,
            peer_method: PeerMethod::default(),
            connections_only: false,
            dials: true,
            reports_unsupported: false,
            basic_messages: true,
            invitation_base_url: "https://owt.invalid/".into(),
            hosts: Default::default(),
            test_roots: vec![],
            ping_every: Duration::from_secs(15),
        }
    }
}

impl AgentConfig {
    /// For a service that peers connect to: reached at `url`, where it mounts [`Agent::router`]; takes only messages of
    /// its peers, answers on the connections they opened, and says what it doesn't support, basic
    /// messages among that.
    pub fn service(url: &str) -> Self {
        let url = url.trim_end_matches('/');
        Self {
            endpoint: Some(url.to_string()),
            websocket_endpoint: Some(format!("{}/ws", url.replacen("http", "ws", 1))),
            connections_only: true,
            dials: false,
            reports_unsupported: true,
            basic_messages: false,
            ..Default::default()
        }
    }
}

/// Where a message came in, and so where its reply may go.
#[derive(Clone, Debug)]
pub enum Channel {
    /// In a request, whose response carries the reply if the message asks for that (`return_route`).
    Http,
    /// On a WebSocket the peer opened. What is sent here goes out on it.
    WebSocket(mpsc::UnboundedSender<String>),
    /// On an exchange that we started: replies go to the peer's endpoint.
    Ours,
}

/// A message that was taken, and is still to be handled.
pub(crate) struct Accepted {
    message: Message,
    connection_id: Option<String>,
    /// The sender waits for our reply in the response.
    pub(crate) reply_in_response: bool,
}

/// How a message is to leave.
enum Reach {
    /// Through the peer's service, or on its WebSocket.
    Any,
    /// To the peer itself: on a connection it opened to us.
    Direct,
}

/// What the agent tells the app.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AgentEvent {
    ConnectionCreated { connection: Connection },
    ConnectionUpdated { connection: Connection },
    BasicMessageReceived { message: BasicMessageRecord },
    TrustPingReceived { connection_id: String, id: String },
    TrustPingResponseReceived { connection_id: String, thid: String },
    FeaturesDisclosed { connection_id: String, disclosures: Value },
    ProblemReport { connection_id: Option<String>, body: Value },
    /// We moved a connection to a new DID of ours (`from_prior`).
    DidRotated { connection_id: String, from: String, to: String },
    ConnectionDeleted { connection_id: String },
    TransportClosed { uri: String },
    Unhandled { connection_id: Option<String>, message: Value },
    Error { error: String },
}

pub(crate) struct Inner {
    storage: Arc<dyn Storage>,
    pub(crate) hooks: Arc<dyn Hooks>,
    endpoint: RwLock<Option<String>>,
    websocket_endpoint: Option<String>,
    peer_method: PeerMethod,
    pub(crate) connections_only: bool,
    dials: bool,
    pub(crate) ping_every: Duration,
    reports_unsupported: bool,
    invitation_base_url: String,
    http: reqwest::Client,
    /// For what others publish on their own hosts.
    web: crate::web::Web,
    pub(crate) ws: WsPool,
    events: broadcast::Sender<AgentEvent>,
    /// Who handles received messages, in order.
    protocols: RwLock<Vec<Arc<dyn Protocol>>>,
    /// Requests waiting for their reply, by thread id.
    pending: Mutex<HashMap<String, oneshot::Sender<Message>>>,
}

#[derive(Clone)]
pub struct Agent {
    pub(crate) inner: Arc<Inner>,
}

/// A parsed out-of-band 2.0 invitation.
#[derive(Clone, Debug)]
pub struct OutOfBandInvitation {
    pub id: String,
    pub from: String,
    pub goal: Option<String>,
    pub goal_code: Option<String>,
    pub accept: Vec<String>,
    pub raw: Value,
}

impl OutOfBandInvitation {
    /// Whether the inviter can only be reached on its WebSocket. It then answers there too, so also an agent that nobody can
    /// reach hears back.
    pub fn is_websocket_only(&self) -> bool {
        let Ok(doc) = owt_didcomm::did::resolve_local(&self.from) else { return false };
        let services = doc.didcomm_v2_services();
        !services.is_empty() && services.iter().all(|s| crate::transport::is_websocket(&s.uri))
    }

    /// Parse an invitation URL (`?_oob=` or `?oob=`) or invitation JSON.
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        let raw: Value = if input.starts_with('{') {
            serde_json::from_str(input).map_err(|e| AgentError::Invitation(e.to_string()))?
        } else {
            let url = url::Url::parse(input).map_err(|e| AgentError::Invitation(e.to_string()))?;
            let encoded = url
                .query_pairs()
                .find(|(k, _)| k == "_oob" || k == "oob")
                .map(|(_, v)| v.into_owned())
                .ok_or_else(|| AgentError::Invitation("the URL has no _oob parameter".into()))?;
            serde_json::from_slice(&b64url_decode(&encoded)?).map_err(|e| AgentError::Invitation(e.to_string()))?
        };
        let s = |k: &str| raw.get(k).and_then(Value::as_str).map(str::to_string);
        if s("type").as_deref() != Some(OOB_INVITATION) {
            return Err(AgentError::Invitation(format!("not an out-of-band 2.0 invitation: type {:?}", s("type"))));
        }
        let body = raw.get("body").cloned().unwrap_or(json!({}));
        let accept: Vec<String> = body
            .get("accept")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        Ok(Self {
            id: s("id").ok_or_else(|| AgentError::Invitation("no id".into()))?,
            from: s("from").ok_or_else(|| AgentError::Invitation("no from".into()))?,
            goal: body.get("goal").and_then(Value::as_str).map(str::to_string),
            goal_code: body.get("goal_code").and_then(Value::as_str).map(str::to_string),
            accept,
            raw,
        })
    }
}

impl Agent {
    /// An agent that speaks the core protocols; [`Self::register`] adds others.
    pub fn new(config: AgentConfig) -> Result<Self> {
        // An idle connection may have died unseen, and a request on it would wait in vain: keep them for a moment only
        let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).connect_timeout(Duration::from_secs(10)).pool_idle_timeout(Duration::from_secs(10));
        let http = crate::web::trusting(http, &config.test_roots)?.build()?;
        let (events, _) = broadcast::channel(256);
        Ok(Self {
            inner: Arc::new(Inner {
                storage: config.storage,
                hooks: config.hooks,
                endpoint: RwLock::new(config.endpoint),
                websocket_endpoint: config.websocket_endpoint,
                peer_method: config.peer_method,
                connections_only: config.connections_only,
                dials: config.dials,
                ping_every: config.ping_every,
                reports_unsupported: config.reports_unsupported,
                invitation_base_url: config.invitation_base_url,
                http,
                web: crate::web::Web::new(config.hosts, &config.test_roots)?,
                ws: WsPool::default(),
                events,
                protocols: RwLock::new(crate::protocol::core(config.basic_messages)),
                pending: Mutex::new(HashMap::new()),
            }),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AgentEvent> {
        self.inner.events.subscribe()
    }

    pub fn endpoint(&self) -> Option<String> {
        self.inner.endpoint.read().unwrap().clone()
    }

    pub fn storage(&self) -> &dyn Storage {
        &*self.inner.storage
    }

    /// The HTTP client messages go out on.
    pub fn http(&self) -> &reqwest::Client {
        &self.inner.http
    }

    pub fn web(&self) -> &crate::web::Web {
        &self.inner.web
    }

    pub fn emit(&self, event: AgentEvent) {
        tracing::debug!(?event, "agent event");
        self.inner.hooks.event(&event);
        let _ = self.inner.events.send(event);
    }

    /// Listen for DIDComm messages over HTTP on `bind`. Sets our endpoint to it when none was configured.
    pub async fn start_http_inbound(&self, bind: SocketAddr) -> Result<SocketAddr> {
        let (addr, _task) = crate::transport::serve_http(self.clone(), bind).await?;
        let mut endpoint = self.inner.endpoint.write().unwrap();
        if endpoint.is_none() {
            // An unspecified bind address (0.0.0.0) is no address a peer can use: advertise loopback, and leave
            // anything else to an explicit endpoint
            let host = if addr.ip().is_unspecified() { std::net::Ipv4Addr::LOCALHOST.into() } else { addr.ip() };
            *endpoint = Some(format!("http://{}", SocketAddr::new(host, addr.port())));
        }
        Ok(addr)
    }

    pub async fn connections(&self) -> Result<Vec<Connection>> {
        Ok(self.storage().select(&vec![]).await?.into_iter().map(|c| c.value).collect())
    }

    pub async fn connection(&self, id: &str) -> Result<Connection> {
        Ok(self.stored_connection(id).await?.value)
    }

    async fn stored_connection(&self, id: &str) -> Result<Stored<Connection>> {
        self.storage().load(id).await?.ok_or_else(|| AgentError::NotFound(format!("connection {id}")))
    }

    pub async fn basic_messages(&self, connection_id: Option<&str>) -> Result<Vec<BasicMessageRecord>> {
        let tags = connection_id.map(|id| ("connection_id", id.to_string())).into_iter().collect();
        Ok(self.storage().select(&tags).await?.into_iter().map(|m| m.value).collect())
    }

    pub async fn invitations(&self) -> Result<Vec<Invitation>> {
        Ok(self.storage().select(&vec![]).await?.into_iter().map(|i| i.value).collect())
    }

    /// A new DID of ours with `service` (a URL, or a mediator's routing DID) as its DIDComm v2 endpoint.
    pub async fn create_did_with_service(&self, service: Option<&str>) -> Result<OwnDid> {
        self.create_did_with_endpoints(service.as_slice()).await
    }

    async fn create_did_with_endpoints(&self, endpoints: &[&str]) -> Result<OwnDid> {
        let authentication = Ed25519KeyPair::generate();
        let key_agreement = X25519KeyPair::generate();
        let (auth, agreement) = (authentication.public(), key_agreement.public());
        let (did, short_did, [authentication_id, key_agreement_id]) = match self.inner.peer_method {
            PeerMethod::Peer4 => {
                let (long, short) = create_peer4(&peer4_input_doc(&auth, &agreement, endpoints, &[]))?;
                (long, short, ["key-1", "key-2"])
            }
            PeerMethod::Peer2 => {
                let did = create_peer2(&auth, &agreement, endpoints);
                (did.clone(), did, ["key-2", "key-1"])
            }
        };
        let own = OwnDid {
            did,
            short_did,
            authentication,
            key_agreement,
            authentication_id: authentication_id.into(),
            key_agreement_id: key_agreement_id.into(),
            service: endpoints.first().map(|s| s.to_string()),
            created_at: now_seconds(),
        };
        self.storage().insert(own.clone()).await?;
        Ok(own)
    }

    /// A new DID for a connection: reachable where our [`Hooks`] say (through our mediator, which is then told about
    /// it), else at our endpoint.
    pub async fn create_did(&self) -> Result<OwnDid> {
        let endpoints: Vec<String> = match self.inner.hooks.service() {
            Some(service) => vec![service],
            None => self.endpoint().into_iter().chain(self.inner.websocket_endpoint.clone()).collect(),
        };
        let own = self.create_did_with_endpoints(&endpoints.iter().map(String::as_str).collect::<Vec<_>>()).await?;
        self.inner.hooks.did_created(&own.did).await?;
        Ok(own)
    }

    /// Make an out-of-band 2.0 invitation. Whoever accepts it connects with its first message.
    pub async fn create_invitation(&self, goal: Option<&str>, goal_code: Option<&str>, reusable: bool) -> Result<Invitation> {
        let own = self.create_did().await?;
        let id = uuid::Uuid::new_v4().to_string();
        let mut body = json!({ "accept": ["didcomm/v2"] });
        if let Some(goal) = goal {
            body["goal"] = json!(goal);
        }
        if let Some(goal_code) = goal_code {
            body["goal_code"] = json!(goal_code);
        }
        let invitation = json!({ "typ": PLAINTEXT_MEDIA_TYPE, "type": OOB_INVITATION, "id": id, "from": own.did, "body": body });
        let url = format!("{}?_oob={}", self.inner.invitation_base_url, b64url_encode(serde_json::to_vec(&invitation).unwrap()));
        let record =
            Invitation { id, did: own.did, reusable, used: false, goal: goal.map(str::to_string), url, created_at: now_seconds() };
        self.storage().insert(record.clone()).await?;
        Ok(record)
    }

    /// Accept an out-of-band 2.0 invitation (URL or JSON): make a DID for the connection and send a trust ping,
    /// which makes the connection on the inviter's side.
    pub async fn accept_invitation(&self, invitation: &str) -> Result<Connection> {
        let invitation = OutOfBandInvitation::parse(invitation)?;
        let own = self.create_did().await?;
        let (connection, ping) = self.start_connection(&invitation, own).await?;
        self.send(&connection.id, ping).await?;
        Ok(connection)
    }

    /// Make the connection for an invitation, with our DID `own`, and wait for the answer to our first message.
    pub async fn connect_and_wait(&self, invitation: &OutOfBandInvitation, own: OwnDid) -> Result<Connection> {
        let (connection, ping) = self.start_connection(invitation, own).await?;
        self.send_and_wait(&connection.id, ping).await?;
        self.connection(&connection.id).await
    }

    /// Record the connection for an invitation and build the first message (a trust ping).
    async fn start_connection(&self, invitation: &OutOfBandInvitation, own: OwnDid) -> Result<(Connection, Message)> {
        if !invitation.accept.is_empty() && !invitation.accept.iter().any(|a| a == "didcomm/v2") {
            return Err(AgentError::Invitation(format!("the inviter does not accept didcomm/v2: {:?}", invitation.accept)));
        }
        // The inviter's DID must resolve, and lead somewhere
        self.with_dids(|known| self.route_to(&known.resolve(&invitation.from)?, known, false)).await.map_err(|e| AgentError::Invitation(e.to_string()))?;
        let connection = self.add_connection(invitation, &own).await?;
        // Out-of-band 2.0 has no handshake: our first message, which names the invitation as its parent thread,
        // makes the connection on the inviter's side
        let ping = protocols::trust_ping(true).pthid(invitation.id.clone());
        Ok((connection, ping))
    }

    /// Record the connection for an invitation, with our DID `own`. The first message is up to the caller.
    pub async fn add_connection(&self, invitation: &OutOfBandInvitation, own: &OwnDid) -> Result<Connection> {
        let connection = Connection {
            id: uuid::Uuid::new_v4().to_string(),
            our_did: own.did.clone(),
            their_did: invitation.from.clone(),
            previous_their_dids: vec![],
            previous_our_dids: vec![],
            pending_from_prior: None,
            role: ConnectionRole::Invitee,
            state: ConnectionState::Requested,
            invitation_id: Some(invitation.id.clone()),
            label: invitation.goal.clone(),
            created_at: now_seconds(),
        };
        self.retry(|| async {
            // The long form of the inviter's DID is what later short forms refer to
            let mut writes = vec![Stored::new(connection.clone()).put()?];
            if let Some(peer) = self.new_peer_did(&invitation.from).await? {
                writes.push(peer.put()?);
            }
            self.storage().commit(writes).await
        })
        .await?;
        self.emit(AgentEvent::ConnectionCreated { connection: connection.clone() });
        Ok(connection)
    }

    /// Run a change that reads, then commits, again from the start when another change got in between.
    async fn retry<T, F: std::future::Future<Output = Result<T>> + Send>(&self, change: impl Fn() -> F + Send + Sync) -> Result<T> {
        for _ in 0..MAX_ATTEMPTS {
            match change().await {
                Err(AgentError::Conflict) => tokio::task::yield_now().await,
                done => return done,
            }
        }
        Err(AgentError::Conflict)
    }

    /// The long form of a peer's did:peer:4, if `did` is one we haven't stored yet.
    async fn new_peer_did(&self, did: &str) -> Result<Option<Stored<PeerDid>>> {
        let Some(short) = peer4_short_form(did).filter(|_| is_peer4_long_form(did)) else { return Ok(None) };
        let known = self.storage().load::<PeerDid>(&short).await?.is_some();
        Ok((!known).then(|| Stored::new(PeerDid { short, long: did.to_string() })))
    }

    pub async fn send_basic_message(&self, connection_id: &str, content: &str) -> Result<BasicMessageRecord> {
        let message = protocols::basic_message(content);
        let record = BasicMessageRecord {
            id: message.id.clone(),
            connection_id: connection_id.to_string(),
            sent: true,
            content: content.to_string(),
            created_time: message.created_time,
            thid: message.thid.clone(),
        };
        self.send(connection_id, message).await?;
        self.storage().insert(record.clone()).await?;
        Ok(record)
    }

    /// Send a trust ping; returns its id, the thid of the response.
    pub async fn send_ping(&self, connection_id: &str) -> Result<String> {
        let ping = protocols::trust_ping(true);
        let id = ping.id.clone();
        self.send(connection_id, ping).await?;
        Ok(id)
    }

    /// Ask which protocols the peer supports (`*` matches any run of characters).
    pub async fn query_features(&self, connection_id: &str, pattern: &str) -> Result<String> {
        let query = protocols::features_query(pattern);
        let id = query.id.clone();
        self.send(connection_id, query).await?;
        Ok(id)
    }

    /// Send `message` and wait for the message that answers it (same thread). When the answer will wait at a
    /// mediator that does not push it to us, pick it up from there meanwhile.
    ///
    /// A boxed `Send` future: waiting can pick up, which waits for replies, and the explicit type breaks that cycle.
    pub fn send_and_wait<'a>(
        &'a self,
        connection_id: &'a str,
        message: Message,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Message>> + Send + 'a>> {
        Box::pin(self.send_and_wait_inner(connection_id, message))
    }

    async fn send_and_wait_inner(&self, connection_id: &str, message: Message) -> Result<Message> {
        let thid = message.thread_id().to_string();
        let (tx, mut rx) = oneshot::channel();
        self.inner.pending.lock().unwrap().insert(thid.clone(), tx);
        let result = async {
            self.send(connection_id, message).await?;
            let deadline = tokio::time::Instant::now() + REPLY_TIMEOUT;
            let fetch_from = self.inner.hooks.replies_wait_at(connection_id);
            loop {
                let wait = if fetch_from.is_some() { Duration::from_millis(300) } else { REPLY_TIMEOUT };
                match tokio::time::timeout_at(deadline.min(tokio::time::Instant::now() + wait), &mut rx).await {
                    Ok(Ok(reply)) => return Ok(reply),
                    Ok(Err(_)) => break,
                    Err(_) if tokio::time::Instant::now() >= deadline => break,
                    Err(_) => {
                        if let Some(place) = &fetch_from {
                            if let Err(error) = self.inner.hooks.fetch(place).await {
                                tracing::warn!(%error, "could not fetch while waiting for a reply");
                            }
                        }
                    }
                }
            }
            Err(AgentError::Send(format!("no reply to {thid} within {}s", REPLY_TIMEOUT.as_secs())))
        }
        .await;
        self.inner.pending.lock().unwrap().remove(&thid);
        result
    }

    /// Move a connection to a new DID of ours, reachable as new DIDs are. The peer learns it from the `from_prior`
    /// our messages carry until it writes to the new DID; a trust ping carries it now, and its answer confirms it.
    pub async fn rotate_did(&self, connection_id: &str) -> Result<Connection> {
        let new = self.create_did().await?;
        let (connection, old_did) = self
            .retry(|| async {
                let mut stored = self.stored_connection(connection_id).await?;
                let c = &mut stored.value;
                let old = self.own_did(&c.our_did).await?.ok_or_else(|| AgentError::NotFound(format!("our DID {}", c.our_did)))?;
                let from_prior = owt_didcomm::envelope::sign_from_prior(&old.authentication_kid(), &old.authentication, &new.did)?;
                c.previous_our_dids.push(std::mem::replace(&mut c.our_did, new.did.clone()));
                c.pending_from_prior = Some(from_prior);
                self.storage().commit(vec![stored.put()?]).await?;
                Ok((stored.value, old.did))
            })
            .await?;
        self.emit(AgentEvent::DidRotated { connection_id: connection.id, from: old_did, to: new.did });
        self.send_and_wait(connection_id, protocols::trust_ping(true)).await?;
        let connection = self.connection(connection_id).await?;
        if connection.pending_from_prior.is_some() {
            return Err(AgentError::Send(format!("the peer of {connection_id} answered, but not to our new DID")));
        }
        Ok(connection)
    }

    /// Forget an invitation, so that nobody can take it any more. Connections it made stay.
    pub async fn delete_invitation(&self, id: &str) -> Result<()> {
        self.retry(|| async {
            let stored = self.storage().load::<Invitation>(id).await?.ok_or_else(|| AgentError::NotFound(format!("invitation {id}")))?;
            self.storage().commit(vec![stored.delete()]).await
        })
        .await
    }

    /// Forget an invitation with all that came of it: its connections, and its DID with the keys.
    pub async fn end_invitation(&self, id: &str) -> Result<()> {
        let invitation = self.storage().load::<Invitation>(id).await?.ok_or_else(|| AgentError::NotFound(format!("invitation {id}")))?;
        // First the invitation: from then on nobody can connect
        self.delete_invitation(id).await?;
        let did = invitation.value.did;
        for connection in self.connections().await?.iter().filter(|c| c.is_ours(&did)) {
            self.delete_connection(&connection.id).await?;
        }
        self.delete_did(&did).await
    }

    /// Forget a DID of ours and its keys: messages to it can't be read any more. Not one that a connection or an
    /// invitation uses.
    pub async fn delete_did(&self, did: &str) -> Result<()> {
        self.retry(|| async {
            let stored = self.storage().load::<OwnDid>(&canonical_did(did)).await?.ok_or_else(|| AgentError::NotFound(format!("our DID {did}")))?;
            let used = !self.storage().select::<Connection>(&vec![("our_did", canonical_did(did))]).await?.is_empty()
                || !self.storage().select::<Invitation>(&vec![("did", canonical_did(did))]).await?.is_empty();
            if used {
                return Err(AgentError::Protocol(format!("our DID {did} is in use")));
            }
            self.storage().commit(vec![stored.delete()]).await
        })
        .await
    }

    /// Forget a connection and its messages.
    pub async fn delete_connection(&self, connection_id: &str) -> Result<()> {
        let connection = self
            .retry(|| async {
                let stored = self.stored_connection(connection_id).await?;
                let messages = self.storage().select::<BasicMessageRecord>(&vec![("connection_id", connection_id.to_string())]).await?;
                let writes = messages.iter().map(Stored::delete).chain([stored.delete()]).collect();
                self.storage().commit(writes).await?;
                Ok(stored.value)
            })
            .await?;
        self.inner.ws.close_of_peer(connection_id);
        self.emit(AgentEvent::ConnectionDeleted { connection_id: connection_id.to_string() });
        for did in std::iter::once(connection.our_did).chain(connection.previous_our_dids) {
            if let Err(error) = self.inner.hooks.did_released(&did).await {
                tracing::warn!(%error, %did, "could not let go of a DID");
            }
        }
        Ok(())
    }

    /// Authcrypt `message` from our DID of the connection to the peer's, and deliver it: on a WebSocket the peer opened
    /// and wants to hear from us on, else to the peer's endpoint, through the peer's mediator when it has one.
    pub async fn send(&self, connection_id: &str, message: Message) -> Result<()> {
        let peer_socket = self.inner.ws.of_peer(connection_id);
        if let Some(socket) = peer_socket.as_ref().filter(|socket| socket.asked || !self.inner.dials) {
            let (_, payload, _) = self.pack(connection_id, message.clone(), Reach::Direct).await?;
            if socket.tx.send(payload).is_ok() {
                return Ok(());
            }
        }
        if !self.inner.dials {
            return Err(AgentError::Send("the peer has no open WebSocket to us".into()));
        }
        let (message, payload, uri) = self.pack(connection_id, message, Reach::Any).await?;
        let socket_use = self.inner.hooks.socket_use(&message);
        if socket_use != SocketUse::Never {
            if let Some(tx) = self.inner.ws.of_connection(connection_id) {
                return tx.try_send(payload).map_err(|_| AgentError::Send("the connection's WebSocket is unavailable".into()));
            }
            if socket_use == SocketUse::Only {
                return Err(AgentError::Send("the connection's WebSocket is closed".into()));
            }
        }
        match (uri, peer_socket) {
            (Some(uri), _) => self.deliver(&uri, payload).await,
            (None, Some(socket)) => socket.tx.send(payload).map_err(|_| AgentError::Send("the peer closed its WebSocket".into())),
            (None, None) => Err(AgentError::Send("the peer has no open WebSocket to us".into())),
        }
    }

    fn route_to(&self, doc: &DidDoc, resolver: &dyn DidResolver, websocket_only: bool) -> Result<Route> {
        route_to(doc, resolver, |uri| is_websocket(uri) || (!websocket_only && is_http(uri)))
            .ok_or_else(|| AgentError::Send(format!("{} has no reachable DIDComm v2 endpoint", doc.id)))
    }

    /// Address and authcrypt a message on a connection. Returns it with what to send, and to which transport URI: none
    /// when it can only go on a WebSocket the peer opened.
    async fn pack(&self, connection_id: &str, mut message: Message, reach: Reach) -> Result<(Message, String, Option<String>)> {
        let connection = self.connection(connection_id).await?;
        let own = self
            .own_did(&connection.our_did)
            .await?
            .ok_or_else(|| AgentError::NotFound(format!("our DID {}", connection.our_did)))?;
        let websocket_only = self.inner.hooks.websocket_only(connection_id);
        message.from = Some(own.did.clone());
        message.to = Some(vec![connection.their_did.clone()]);
        if message.from_prior.is_none() {
            message.from_prior = connection.pending_from_prior.clone();
        }
        let has_socket = self.inner.ws.of_peer(connection_id).is_some();
        let (route, packed) = self
            .with_dids(|known| {
                let mut message = message.clone();
                let their_doc = known.resolve(&connection.their_did)?;
                let route = match reach {
                    Reach::Direct => None,
                    Reach::Any => match self.route_to(&their_doc, known, websocket_only) {
                        Ok(route) => Some(route),
                        Err(_) if has_socket => None,
                        Err(error) => return Err(error),
                    },
                };
                // Ask for replies on this exchange when our DID has no endpoint (as with the mediator), or over a
                // WebSocket, which stays open for them
                if let Some(route) = &route {
                    if message.return_route.is_none() && (own.service.is_none() || is_websocket(&route.uri)) {
                        message.return_route = Some("all".into());
                    }
                }
                let packed = pack_authcrypt(&message, &own.key_agreement_kid(), &own.key_agreement, &their_doc)?;
                let packed = match &route {
                    Some(route) if !route.routing_keys.is_empty() => wrap_in_forwards(packed, &their_doc.id, &route.routing_keys, known)?,
                    _ => packed,
                };
                Ok((route, packed))
            })
            .await?;
        let uri = route.map(|r| r.uri);
        tracing::debug!(r#type = %message.type_, uri = uri.as_deref().unwrap_or("the peer's own connection"), "sending DIDComm v2 message");
        Ok((message, serde_json::to_string(&packed).unwrap(), uri))
    }

    /// Put an encrypted message on the wire to `uri`.
    async fn deliver(&self, uri: &str, payload: String) -> Result<()> {
        if is_websocket(uri) {
            return self.inner.ws.send(self, uri, payload).await;
        }
        let response = self
            .inner
            .http
            .post(uri)
            .header(reqwest::header::CONTENT_TYPE, DIDCOMM_ENCRYPTED_MEDIA_TYPE)
            .body(payload)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AgentError::Send(format!("{uri} answered {status}: {text}")));
        }
        // A reply on the same exchange (return routing)
        let body = response.bytes().await?;
        if !body.is_empty() && body.first() == Some(&b'{') {
            tokio::spawn(self.clone().receive_owned(body.to_vec()));
        }
        Ok(())
    }

    /// `receive` as a boxed `Send` future: sending can receive a reply (return routing) and receiving can send,
    /// and the explicit type breaks that cycle for the compiler.
    pub fn receive_owned(self, raw: Vec<u8>) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move { self.receive(&raw).await })
    }

    /// Process a message that came back to us, or that was fetched. Errors are reported as events, not returned.
    pub async fn receive(&self, raw: &[u8]) {
        let _ = self.receive_on(raw, Channel::Ours).await;
    }

    /// Process a message that came in on `channel`. Returns the encrypted reply when it goes back in the response.
    /// Errors are reported as events too.
    pub async fn receive_on(&self, raw: &[u8], channel: Channel) -> Result<Option<String>> {
        match self.accept(raw, &channel).await? {
            Some(accepted) => self.clone().handle(accepted).await,
            None => Ok(None),
        }
    }

    fn report<T>(&self, result: Result<T>) -> Result<T> {
        result.inspect_err(|error| {
            tracing::warn!(%error, "could not process a received message");
            self.emit(AgentEvent::Error { error: error.to_string() });
        })
    }

    /// Decrypt a message and find its connection. None when it is the reply someone waited for: that is all there is to
    /// do then.
    pub(crate) async fn accept(&self, raw: &[u8], channel: &Channel) -> Result<Option<Accepted>> {
        self.report(self.try_accept(raw, channel).await)
    }

    async fn try_accept(&self, raw: &[u8], channel: &Channel) -> Result<Option<Accepted>> {
        let unpacked = self.with_dids(|known| Ok(unpack(raw, known, known)?)).await?;
        tracing::debug!(r#type = %unpacked.message.type_, from = ?unpacked.message.from, "received DIDComm v2 message");
        let proven = unpacked.metadata.authenticated && !unpacked.metadata.anonymous_sender;
        if self.inner.connections_only && !proven {
            return Err(AgentError::Protocol("only authcrypt messages are accepted".into()));
        }
        let (connection_id, events) = self.retry(|| self.find_connection(&unpacked)).await?;
        let message = unpacked.message;
        let asks = message.return_route.as_deref() == Some("all");
        // Before the events: who hears of the connection may write to the peer at once
        if let (Some(id), Channel::WebSocket(tx)) = (&connection_id, channel) {
            self.inner.ws.opened_by_peer(id, tx, asks);
        }
        for event in events {
            self.emit(event);
        }
        if connection_id.is_some() {
            // A problem report names the thread it ends as its parent
            let threads = [message.thid.clone(), message.pthid.clone().filter(|_| message.type_ == PROBLEM_REPORT)];
            for thid in threads.into_iter().flatten() {
                let waiting = self.inner.pending.lock().unwrap().remove(&thid);
                if let Some(waiting) = waiting {
                    let _ = waiting.send(message);
                    return Ok(None);
                }
            }
        }
        Ok(Some(Accepted { message, connection_id, reply_in_response: asks && matches!(channel, Channel::Http) }))
    }

    /// Have the protocols handle a message, and send their reply. Returns the reply if it goes in the response.
    ///
    /// A boxed `Send` future, as with [`Self::receive_owned`].
    pub(crate) fn handle(self, accepted: Accepted) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<String>>> + Send>> {
        Box::pin(async move { self.report(self.try_handle(accepted).await) })
    }

    async fn try_handle(&self, Accepted { message, connection_id, reply_in_response }: Accepted) -> Result<Option<String>> {
        let Some(connection_id) = connection_id else {
            // Messages without an authenticated peer: nothing here needs one yet
            self.emit(AgentEvent::Unhandled { connection_id: None, message: serde_json::to_value(&message).unwrap() });
            return Ok(None);
        };
        let Some(reply) = self.dispatch(message, &connection_id).await? else { return Ok(None) };
        if reply_in_response {
            return Ok(Some(self.pack(&connection_id, reply, Reach::Direct).await?.1));
        }
        self.send(&connection_id, reply).await?;
        Ok(None)
    }

    /// The connection a message came on, by its proven sender and the DID of ours it was sent to: made now when it
    /// answers one of our invitations, and brought up to date with what the message shows.
    async fn find_connection(&self, unpacked: &Unpacked) -> Result<(Option<String>, Vec<AgentEvent>)> {
        let Some(from) = unpacked.message.from.as_deref().filter(|_| unpacked.metadata.authenticated) else { return Ok((None, vec![])) };
        let our_did = match unpacked.metadata.recipient_kid.as_deref() {
            Some(kid) => self.own_did(did_of(kid)).await?.map(|own| own.did),
            None => None,
        };
        let mut writes = Vec::new();
        if let Some(peer) = self.new_peer_did(from).await? {
            writes.push(peer.put()?);
        }
        let mut events = Vec::new();
        let mut connection_id = None;
        // Whether the message is for an invitation (which another peer may have)
        let mut taken = false;
        if let Some(our_did) = our_did {
            let between = |theirs: &str| vec![("our_did", canonical_did(&our_did)), ("their_did", canonical_did(theirs))];
            let mut connection: Option<Stored<Connection>> = None;
            let mut changed = false;
            // A peer that rotated its DID names the old one in from_prior
            if let Some(rotation) = &unpacked.metadata.from_prior {
                connection = self.storage().select(&between(&rotation.iss)).await?.into_iter().next();
                if let Some(c) = connection.as_mut().map(|c| &mut c.value) {
                    let old = std::mem::replace(&mut c.their_did, rotation.sub.clone());
                    c.previous_their_dids.push(old);
                    events.push(AgentEvent::ConnectionUpdated { connection: c.clone() });
                    changed = true;
                }
            }
            if connection.is_none() {
                connection = self.storage().select(&between(from)).await?.into_iter().next();
            }
            // The first message from someone who accepted one of our invitations
            if connection.is_none() {
                let invitations: Vec<Stored<Invitation>> = self.storage().select(&vec![("did", canonical_did(&our_did))]).await?;
                taken = !invitations.is_empty();
                if let Some(mut invitation) = invitations.into_iter().find(|i| i.value.reusable || !i.value.used) {
                    // Written even when it was used before: of two first messages at once, one then starts over, and
                    // finds the connection the other made
                    invitation.value.used = true;
                    writes.push(invitation.put()?);
                    let new = Connection {
                        id: uuid::Uuid::new_v4().to_string(),
                        our_did: invitation.value.did.clone(),
                        their_did: from.to_string(),
                        previous_their_dids: vec![],
                        previous_our_dids: vec![],
                        pending_from_prior: None,
                        role: ConnectionRole::Inviter,
                        state: ConnectionState::Active,
                        invitation_id: Some(invitation.value.id.clone()),
                        label: None,
                        created_at: now_seconds(),
                    };
                    events.push(AgentEvent::ConnectionCreated { connection: new.clone() });
                    connection = Some(Stored::new(new));
                    changed = true;
                }
            }
            if let Some(mut stored) = connection {
                let c = &mut stored.value;
                // Hearing back makes a connection we requested active
                if c.state == ConnectionState::Requested {
                    c.state = ConnectionState::Active;
                    events.push(AgentEvent::ConnectionUpdated { connection: c.clone() });
                    changed = true;
                }
                // Writing to our new DID: the peer took our rotation
                if c.pending_from_prior.is_some() && same_did(&c.our_did, &our_did) {
                    c.pending_from_prior = None;
                    events.push(AgentEvent::ConnectionUpdated { connection: c.clone() });
                    changed = true;
                }
                connection_id = Some(c.id.clone());
                if changed {
                    writes.push(stored.put()?);
                }
            }
        }
        if connection_id.is_none() && self.inner.connections_only {
            let why = if taken { "the connection of this invitation belongs to another peer" } else { "there is no connection for this message" };
            return Err(AgentError::Protocol(why.into()));
        }
        if !writes.is_empty() {
            self.storage().commit(writes).await?;
        }
        Ok((connection_id, events))
    }

    /// Give a message on a connection to the protocol that takes it. Returns the reply.
    async fn dispatch(&self, message: Message, connection_id: &str) -> Result<Option<Message>> {
        let inbound = Inbound { connection_id: connection_id.to_string(), message };
        let handlers = self.inner.protocols.read().unwrap().clone();
        for protocol in handlers.iter().filter(|p| p.protocols().iter().any(|piuri| is_of(&inbound.message.type_, piuri))) {
            match protocol.handle(self, &inbound).await? {
                Outcome::Done => return Ok(None),
                Outcome::Reply(reply) => return Ok(Some(*reply)),
                Outcome::NotMine => {}
            }
        }
        let Inbound { connection_id, message } = inbound;
        if matches!(message.type_.as_str(), PROBLEM_REPORT | PICKUP_PROBLEM_REPORT) {
            self.emit(AgentEvent::ProblemReport { connection_id: Some(connection_id), body: message.body });
            return Ok(None);
        }
        self.emit(AgentEvent::Unhandled { connection_id: Some(connection_id), message: serde_json::to_value(&message).unwrap() });
        Ok(self.inner.reports_unsupported.then(|| {
            protocols::problem_report(&message, "e.p.msg.unsupported", &format!("message type {} is not supported", message.type_))
        }))
    }

    /// Handle `protocol`'s messages too, after the protocols registered before it.
    pub fn register(&self, protocol: Arc<dyn Protocol>) {
        self.inner.protocols.write().unwrap().push(protocol);
    }

    /// What Discover Features tells peers we speak.
    pub(crate) fn disclosed_protocols(&self) -> Vec<String> {
        let mut disclosed = vec![REPORT_PROBLEM_PROTOCOL.to_string()];
        for protocol in self.inner.protocols.read().unwrap().iter() {
            disclosed.extend(protocol.disclosed().iter().map(|p| p.to_string()));
        }
        disclosed
    }

    /// The short form of a did:peer:4, for display.
    pub fn short_did(did: &str) -> String {
        peer4_short_form(did).unwrap_or_else(|| did.to_string())
    }
}
