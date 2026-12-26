//! A service on the framework: peers reach it, over HTTP and WebSockets, and it reaches nobody.

mod network;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use owt_agent::protocols::{basic_message, trust_ping, PROBLEM_REPORT, TRUST_PING_RESPONSE};
use owt_agent::{Agent, AgentConfig, AgentError, AgentEvent, Hooks, Hosts, Inbound, Outcome, PeerMethod, Protocol};
use owt_didcomm::did::web::{did_web_of, WebDid};
use owt_didcomm::{pack_authcrypt, unpack, Ed25519KeyPair, Identity, LocalResolver, Message, SecretsResolver, X25519KeyPair};
use serde_json::{json, Value};

/// A service mounted at `/didcomm`, with a protocol of its own.
async fn service(hosts: Hosts) -> (Agent, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/didcomm", listener.local_addr().unwrap());
    let agent = Agent::new(AgentConfig { peer_method: PeerMethod::Peer2, hosts, ..AgentConfig::service(&url) }).unwrap();
    agent.register(Arc::new(Sums));
    let app = axum::Router::new().nest("/didcomm", agent.router());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (agent, url)
}

const SUMS: &str = "https://example.org/sums/1.0";

/// `add` asks for the numbers, with a message of its own, before it answers with their sum.
struct Sums;

#[async_trait]
impl Protocol for Sums {
    fn protocols(&self) -> &[&str] {
        &[SUMS]
    }
    async fn handle(&self, agent: &Agent, inbound: &Inbound) -> owt_agent::Result<Outcome> {
        if inbound.message.type_ != format!("{SUMS}/add") {
            return Ok(Outcome::NotMine);
        }
        let numbers = agent.send_and_wait(&inbound.connection_id, Message::new(format!("{SUMS}/which"), json!({}))).await?;
        let sum: i64 = numbers.body["numbers"].as_array().unwrap().iter().filter_map(Value::as_i64).sum();
        Ok(Outcome::Reply(Box::new(Message::new(format!("{SUMS}/sum"), json!({ "sum": sum })).thid(inbound.message.id.clone()))))
    }
}

/// The peer's side of [`Sums`].
struct Numbers;

#[async_trait]
impl Protocol for Numbers {
    fn protocols(&self) -> &[&str] {
        &[SUMS]
    }
    async fn handle(&self, _: &Agent, inbound: &Inbound) -> owt_agent::Result<Outcome> {
        Ok(match inbound.message.type_.ends_with("/which") {
            true => Outcome::Reply(Box::new(Message::new(format!("{SUMS}/these"), json!({ "numbers": [1, 2, 3] })).thid(inbound.message.id.clone()))),
            false => Outcome::NotMine,
        })
    }
}

/// A peer that nobody reaches, like a wallet without a mediator.
struct Sockets(bool);

impl Hooks for Sockets {
    fn websocket_only(&self, _: &str) -> bool {
        self.0
    }
}

fn wallet(websocket: bool) -> Agent {
    let agent = Agent::new(AgentConfig { hooks: Arc::new(Sockets(websocket)), ..Default::default() }).unwrap();
    agent.register(Arc::new(Numbers));
    agent
}

async fn post(url: &str, body: String) -> (u16, String) {
    let response = reqwest::Client::new().post(url).body(body).send().await.unwrap();
    (response.status().as_u16(), response.text().await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_go_in_the_response() {
    let (service, _) = service(Hosts::default()).await;
    let invitation = service.create_invitation(None, Some("test"), false).await.unwrap();
    assert!(invitation.did.starts_with("did:peer:2."));
    let wallet = wallet(false);
    let c = wallet.accept_invitation(&invitation.url).await.unwrap();
    assert_eq!(wallet.send_and_wait(&c.id, trust_ping(true)).await.unwrap().type_, TRUST_PING_RESPONSE);

    let unknown = wallet.send_and_wait(&c.id, basic_message("hi"));
    let report = unknown.await.unwrap();
    assert_eq!((report.type_.as_str(), &report.body["code"]), (PROBLEM_REPORT, &json!("e.p.msg.unsupported")));

    // There is no way to the wallet but its own requests
    let theirs = &service.connections().await.unwrap()[0];
    assert!(!service.has_peer_socket(&theirs.id));
    assert!(matches!(service.send(&theirs.id, trust_ping(true)).await, Err(AgentError::Send(_))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_peers_websocket_carries_both_ways() {
    let (service, _) = service(Hosts::default()).await;
    let invitation = service.create_invitation(None, None, false).await.unwrap();
    let wallet = wallet(true);
    let c = wallet.accept_invitation(&invitation.url).await.unwrap();
    // The service asks something back before it answers: over the same socket
    let sum = wallet.send_and_wait(&c.id, Message::new(format!("{SUMS}/add"), json!({}))).await.unwrap();
    assert_eq!(sum.body["sum"], 6);

    let theirs = service.connections().await.unwrap().remove(0);
    assert!(service.has_peer_socket(&theirs.id));
    let mut events = wallet.subscribe();
    service.send(&theirs.id, basic_message("pushed")).await.unwrap();
    let pushed = async {
        loop {
            if let AgentEvent::BasicMessageReceived { message } = events.recv().await.unwrap() {
                return message.content;
            }
        }
    };
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), pushed).await.unwrap(), "pushed");

    // Rotating moves neither the connection nor the socket
    service.rotate_did(&theirs.id).await.unwrap();
    wallet.rotate_did(&c.id).await.unwrap();
    assert_eq!(service.connections().await.unwrap().len(), 1);
    service.delete_connection(&theirs.id).await.unwrap();
    assert!(!service.has_peer_socket(&theirs.id));
}

struct Key(String, X25519KeyPair);

impl SecretsResolver for Key {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        (kid == self.0).then(|| self.1.clone())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_refused() {
    let (service, url) = service(Hosts::default()).await;
    let invitation = service.create_invitation(None, None, false).await.unwrap();
    assert_eq!(post(&url, "garbage".into()).await.0, 400);
    let plaintext = json!({ "id": "1", "type": "https://didcomm.org/trust-ping/2.0/ping", "from": "did:example:x", "to": [invitation.did], "body": {} });
    let (status, why) = post(&url, plaintext.to_string()).await;
    assert!(status == 400 && why.contains("only authcrypt"), "{why}");

    let (alice, mallory) = (wallet(false), wallet(false));
    alice.accept_invitation(&invitation.url).await.unwrap();
    let refused = mallory.accept_invitation(&invitation.url).await.unwrap_err().to_string();
    assert!(refused.contains("belongs to another peer"), "{refused}");
    assert_eq!(service.connections().await.unwrap().len(), 1);

    // An invitation that is gone, with its DID
    let gone = service.create_invitation(None, None, false).await.unwrap();
    assert!(service.delete_did(&gone.did).await.is_err(), "in use");
    service.delete_invitation(&gone.id).await.unwrap();
    service.delete_did(&gone.did).await.unwrap();
    assert!(mallory.accept_invitation(&gone.url).await.is_err());
    assert!(service.delete_did(&invitation.did).await.is_err(), "a connection has it");
}

/// The peer's DID leads somewhere, but the service answers where the peer came from only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_does_not_dial() {
    let (service, _) = service(Hosts::default()).await;
    let invitation = service.create_invitation(None, None, false).await.unwrap();
    let trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", trap.local_addr().unwrap());
    let peer = Agent::new(AgentConfig { endpoint: Some(endpoint), ..Default::default() }).unwrap();
    peer.accept_invitation(&invitation.url).await.unwrap();
    let theirs = service.connections().await.unwrap().remove(0);
    assert!(service.send(&theirs.id, trust_ping(true)).await.is_err());
    assert!(tokio::time::timeout(Duration::from_millis(200), trap.accept()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_with_a_did_web() {
    let (auth, agreement) = (Ed25519KeyPair::generate(), X25519KeyPair::generate());
    let web = WebDid { did: did_web_of("https://peer.example"), authentication: auth.public(), key_agreement: agreement.public(), endpoints: vec![] };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hosts = Hosts::parse(&format!("peer.example=http://{}", listener.local_addr().unwrap())).unwrap();
    let fetched = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (document, count) = (web.document(), fetched.clone());
    let serve = move || {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let document = document.clone();
        async move { axum::Json(document) }
    };
    let app = axum::Router::new().route("/.well-known/did.json", axum::routing::get(serve));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let (service, url) = service(hosts).await;
    let invitation = service.create_invitation(None, None, false).await.unwrap();
    let ours = owt_didcomm::did::resolve_local(&invitation.did).unwrap();
    for _ in 0..3 {
        let mut ping = trust_ping(true);
        ping.from = Some(web.did.clone());
        ping.to = Some(vec![invitation.did.clone()]);
        ping.return_route = Some("all".into());
        let packed = pack_authcrypt(&ping, &web.key_agreement_kid(), &agreement, &ours).unwrap();
        let (status, reply) = post(&url, packed.to_string()).await;
        assert_eq!(status, 200, "{reply}");
        let reply = unpack(reply.as_bytes(), &LocalResolver, &Key(web.key_agreement_kid(), agreement.clone())).unwrap();
        assert_eq!((reply.message.type_.as_str(), reply.message.thid), (TRUST_PING_RESPONSE, Some(ping.id)));
    }
    assert_eq!(fetched.load(std::sync::atomic::Ordering::SeqCst), 1, "the document is kept");
    assert_eq!(service.connections().await.unwrap()[0].their_did, web.did);
}

/// Whoever writes to a peer on hearing that it connected does not get ahead of the reply to its first message.
#[tokio::test]
async fn the_first_reply_goes_first() {
    let (service, _) = service(Hosts::default()).await;
    let (other, mut events) = (service.clone(), service.subscribe());
    tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            if let AgentEvent::ConnectionCreated { connection } = event {
                other.send(&connection.id, basic_message("welcome")).await.unwrap();
            }
        }
    });
    for _ in 0..10 {
        let invitation = service.create_invitation(None, None, false).await.unwrap();
        let wallet = wallet(true);
        let mut events = wallet.subscribe();
        wallet.accept_invitation(&invitation.url).await.unwrap();
        let mut seen = vec![];
        while seen.len() < 2 {
            match tokio::time::timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap() {
                AgentEvent::TrustPingResponseReceived { .. } => seen.push("reply"),
                AgentEvent::BasicMessageReceived { .. } => seen.push("welcome"),
                _ => {}
            }
        }
        assert_eq!(seen, ["reply", "welcome"]);
    }
}

/// A peer whose invitation was used or ended is told by the closed socket, at once. A connected one may go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_socket_of_nobody_is_closed() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as Frame;

    let (service, url) = service(Hosts::default()).await;
    let invitation = service.create_invitation(None, None, false).await.unwrap();
    let ours = owt_didcomm::did::resolve_local(&invitation.did).unwrap();
    let (mut socket, _) = tokio_tungstenite::connect_async(format!("{}/ws", url.replacen("http", "ws", 1))).await.unwrap();
    let peer = Identity::generate(&[]);
    let ping = || {
        let mut ping = trust_ping(true);
        ping.from = Some(peer.did().into());
        Frame::text(peer.pack(&ping, &ours).unwrap().to_string())
    };
    for frame in [ping(), Frame::text("garbage"), ping()] {
        socket.send(frame).await.unwrap();
    }
    for _ in 0..2 {
        let reply = tokio::time::timeout(Duration::from_secs(5), socket.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(peer.unpack(&reply.into_data(), &LocalResolver).unwrap().message.type_, TRUST_PING_RESPONSE);
    }

    service.end_invitation(&invitation.id).await.unwrap();
    assert!(service.connections().await.unwrap().is_empty() && service.invitations().await.unwrap().is_empty());
    assert!(service.own_did(&invitation.did).await.unwrap().is_none());
    socket.send(ping()).await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), socket.next()).await.expect("the socket closes");
    assert!(matches!(end, None | Some(Err(_)) | Some(Ok(Frame::Close(_)))), "{end:?}");
}

/// An https server on localhost, its certificate from the CA in `tests/tls`.
async fn https_server() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use tokio_rustls::rustls::{crypto::ring, ServerConfig};
    let certificate = CertificateDer::from_pem_slice(include_bytes!("tls/server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("tls/server.key")).unwrap();
    #[allow(deprecated)] // It has no post-quantum algorithms, which a test can do without
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider())).with_safe_default_protocol_versions().unwrap();
    let config = config.with_no_client_auth().with_single_cert(vec![certificate], key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://localhost:{}/", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            // Who doesn't trust the certificate hangs up
            let Ok(mut stream) = acceptor.accept(stream).await else { continue };
            let _ = stream.read(&mut [0; 4096]).await;
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello").await;
            let _ = stream.shutdown().await;
        }
    });
    url
}

#[tokio::test]
async fn test_certificates_are_trusted_only_when_named() {
    let url = https_server().await;
    let agent = |test_roots| Agent::new(AgentConfig { test_roots, ..Default::default() });
    assert!(agent(vec![]).unwrap().http().get(&url).send().await.unwrap_err().is_connect());
    let trusting = agent(vec![include_str!("tls/ca.pem").to_string()]).unwrap();
    assert_eq!(trusting.http().get(&url).send().await.unwrap().text().await.unwrap(), "hello");
    // Nor does it open our own network to what a peer names
    assert!(trusting.web().get(&url, "*/*", 100).await.is_err());
    assert!(agent(vec!["not a certificate".into()]).is_err());
}

/// Tells which sockets of ours closed.
struct Closed(tokio::sync::mpsc::UnboundedSender<String>, bool);

impl Hooks for Closed {
    fn websocket_only(&self, _: &str) -> bool {
        self.1
    }
    fn socket_closed(&self, uri: &str) {
        self.0.send(uri.into()).unwrap();
    }
    fn connection_socket_lost(&self, connection_id: &str, _: &str) {
        self.0.send(connection_id.into()).unwrap();
    }
}

/// A silent WebSocket is closed, whether it is shared or of one connection. An idle one whose peer is there stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_websocket_is_noticed() {
    let every = Duration::from_millis(300);
    for ticketed in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = network::Proxy::to(listener.local_addr().unwrap()).await;
        let url = format!("http://{}/didcomm", proxy.addr);
        let service = Agent::new(AgentConfig::service(&url)).unwrap();
        let app = axum::Router::new().nest("/didcomm", service.router());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let invitation = service.create_invitation(None, None, false).await.unwrap();

        let (tx, mut closed) = tokio::sync::mpsc::unbounded_channel();
        let wallet = Agent::new(AgentConfig { hooks: Arc::new(Closed(tx, !ticketed)), ping_every: every, ..Default::default() }).unwrap();
        let c = wallet.accept_invitation(&invitation.url).await.unwrap();
        let ws = format!("{url}/ws");
        let shared = ws.replace("http", "ws");
        let open = || if ticketed { wallet.has_connection_socket(&c.id) } else { wallet.has_socket(&shared) };
        if ticketed {
            wallet.open_connection_socket(&c.id, &ws, "ticket").await.unwrap();
        }
        assert!(open());
        tokio::time::sleep(every * 6).await;
        assert!(open(), "an idle WebSocket was closed (ticketed: {ticketed})");
        assert!(closed.try_recv().is_err());

        proxy.kill_first(proxy.opened());
        let lost = tokio::time::timeout(every * 4, closed.recv()).await.expect("nobody noticed").unwrap();
        assert_eq!(lost, if ticketed { c.id.clone() } else { shared.clone() });
        assert!(!open());

        // And another can be opened at once
        if ticketed {
            wallet.open_connection_socket(&c.id, &ws, "ticket").await.unwrap();
        } else {
            assert_eq!(wallet.send_and_wait(&c.id, trust_ping(true)).await.unwrap().type_, TRUST_PING_RESPONSE);
        }
        assert!(open());
    }
}
