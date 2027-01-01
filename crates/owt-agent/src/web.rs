//! Fetching what an issuer publishes on its own host: did:web documents, and status lists. Over
//! https, without redirects (the host is what vouches for the document), with a limit on size, and never from an address
//! inside our own network: the hosts are named by peers and credentials.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use owt_didcomm::did::DidDoc;
use serde_json::Value;
use url::Url;

use crate::error::{problem, Result};

const MAX_DID_DOCUMENT_BYTES: usize = 256 * 1024;
/// How long a peer's did:web document is used before it is fetched again, and how long a failure to fetch it is.
const KEEP: Duration = Duration::from_secs(5 * 60);
const KEEP_FAILURE: Duration = Duration::from_secs(20);
const MAX_KEPT: usize = 1000;

/// Published hosts that are served on this machine instead, for local runs: `citizens.utopia-world.dev` at
/// `http://localhost:4101`. Only loopback addresses are taken, so this can't send the wallet elsewhere.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hosts(BTreeMap<String, Url>);

impl Hosts {
    /// `host=http://localhost:port`, separated by commas.
    pub fn parse(text: &str) -> Result<Self> {
        let mut out = BTreeMap::new();
        for entry in text.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let (host, url) = entry.split_once('=').ok_or_else(|| problem(format!("{entry}: not host=http://localhost:port")))?;
            let url = Url::parse(url).map_err(|_| problem(format!("{url} is not a URL")))?;
            if url.scheme() != "http" || !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) {
                return Err(problem(format!("{url}: a host can only be mapped to http on this machine")));
            }
            out.insert(host.to_ascii_lowercase(), url);
        }
        Ok(Self(out))
    }

    /// From `OWT_HOSTS`, or none.
    pub fn from_env() -> Self {
        let Ok(text) = std::env::var("OWT_HOSTS") else { return Self::default() };
        Self::parse(&text).unwrap_or_else(|error| {
            tracing::warn!(%error, "OWT_HOSTS is ignored");
            Self::default()
        })
    }

    /// Where an https URL is fetched from.
    pub fn locate(&self, url: &str) -> Result<Url> {
        let mut url = Url::parse(url).map_err(|_| problem(format!("{url} is not a URL")))?;
        if url.scheme() != "https" {
            return Err(problem(format!("{url} is not an https URL")));
        }
        if let Some(target) = self.0.get(&authority(&url)) {
            let mut local = target.clone();
            local.set_path(url.path());
            local.set_query(url.query());
            url = local;
        }
        Ok(url)
    }

    /// As [`Self::locate`], for a URL from the user: one on this machine that isn't mapped is fetched over http.
    fn locate_users(&self, url: Url) -> Result<Url> {
        if matches!(url.host_str(), Some("localhost" | "127.0.0.1")) && !self.0.contains_key(&authority(&url)) {
            let http = url.as_str().replacen("https://", "http://", 1);
            return Url::parse(&http).map_err(|_| problem(format!("{http} is not a URL")));
        }
        self.locate(url.as_str())
    }
}

/// `host`, or `host:port` when the port isn't the scheme's own.
pub fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    url.port().map_or_else(|| host.to_string(), |port| format!("{host}:{port}"))
}

/// The host (and port) of a did:web.
pub fn did_web_host(did: &str) -> Result<String> {
    Ok(authority(&did_web_url(did)?))
}

/// Where a did:web's document is.
fn did_web_url(did: &str) -> Result<Url> {
    let bad = || problem(format!("{did} is not a did:web"));
    let mut parts = did.strip_prefix("did:web:").ok_or_else(bad)?.split(':');
    // Only a port is escaped in the host
    let host = parts.next().unwrap_or_default().replace("%3A", ":").replace("%3a", ":");
    let plain = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~:".contains(&b)) && s != "." && s != "..";
    let path: Vec<&str> = parts.collect();
    if !plain(&host) || !path.iter().all(|p| plain(p)) {
        return Err(bad());
    }
    let path = if path.is_empty() { ".well-known".to_string() } else { path.join("/") };
    Url::parse(&format!("https://{host}/{path}/did.json")).map_err(|_| bad())
}

/// Whether an address is on the public internet, and so not of our own machine or network.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || ip.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
                || (a, b, c) == (192, 0, 0)
                || (a == 198 && (b == 18 || b == 19))) // benchmarking
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let v4 = |high: u16, low: u16| {
                let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
                is_public(Ipv4Addr::new(a, b, c, d).into())
            };
            match s {
                // An IPv4 address in another form: mapped, NAT64, 6to4
                [0, 0, 0, 0, 0, 0xffff, high, low] | [0x64, 0xff9b, 0, 0, 0, 0, high, low] | [0x2002, high, low, ..] => v4(high, low),
                // Global unicast, but for documentation
                _ => s[0] & 0xe000 == 0x2000 && !(s[0] == 0x2001 && s[1] == 0xdb8),
            }
        }
    }
}

/// Looks up names, and gives only public addresses: the check is on the address that is then connected to.
struct PublicAddresses;

impl reqwest::dns::Resolve for PublicAddresses {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public: Vec<SocketAddr> = found.filter(|addr| is_public(addr.ip())).collect();
            if public.is_empty() {
                return Err(format!("{} has no public address", name.as_str()).into());
            }
            Ok(Box::new(public.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

type Kept = (Instant, Result<DidDoc, String>);

/// The client for issuers' own documents.
pub struct Web {
    /// Connects to public addresses only, and so directly: a proxy may be inside our network, and look names up itself.
    public: reqwest::Client,
    /// For the hosts that are served on this machine.
    local: reqwest::Client,
    pub hosts: Hosts,
    peers: Mutex<HashMap<String, Kept>>,
}

/// `client`, trusting these CAs (PEM) too.
pub(crate) fn trusting(client: reqwest::ClientBuilder, roots: &[String]) -> Result<reqwest::ClientBuilder> {
    roots.iter().try_fold(client, |client, pem| {
        let roots = reqwest::Certificate::from_pem_bundle(pem.as_bytes())?;
        if roots.is_empty() {
            return Err(problem("a test root is not a certificate in PEM"));
        }
        Ok(roots.into_iter().fold(client, |client, root| client.add_root_certificate(root)))
    })
}

impl Web {
    pub fn new(hosts: Hosts, test_roots: &[String]) -> Result<Self> {
        let client = || reqwest::Client::builder().timeout(Duration::from_secs(15)).redirect(reqwest::redirect::Policy::none()).no_proxy();
        let public = trusting(client(), test_roots)?.dns_resolver(Arc::new(PublicAddresses)).build()?;
        Ok(Self { public, local: client().build()?, hosts, peers: Mutex::default() })
    }

    pub async fn get(&self, url: &str, accept: &str, max_bytes: usize) -> Result<Vec<u8>> {
        self.fetch(self.hosts.locate(url)?, accept, max_bytes).await
    }

    /// As [`Self::get`], for a URL on a host that the user named: on this machine it may be plain http.
    pub async fn get_users(&self, url: &str, accept: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let mut parsed = Url::parse(url).map_err(|_| problem(format!("{url} is not a URL")))?;
        if parsed.scheme() == "http" && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1")) {
            let _ = parsed.set_scheme("https");
        }
        self.fetch(self.hosts.locate_users(parsed)?, accept, max_bytes).await
    }

    /// Send JSON, and get the answer.
    pub async fn post(&self, url: &str, body: &Value, max_bytes: usize) -> Result<Vec<u8>> {
        self.request(self.hosts.locate(url)?, "application/json", Some(body), max_bytes).await
    }

    async fn fetch(&self, url: Url, accept: &str, max_bytes: usize) -> Result<Vec<u8>> {
        self.request(url, accept, None, max_bytes).await
    }

    async fn request(&self, url: Url, accept: &str, body: Option<&Value>, max_bytes: usize) -> Result<Vec<u8>> {
        // Plain http only comes out of `Hosts` for this machine
        let client = if url.scheme() == "http" { &self.local } else { &self.public };
        // The client looks up no address that the URL spells out
        let ip = match url.host() {
            Some(url::Host::Ipv4(ip)) => Some(IpAddr::from(ip)),
            Some(url::Host::Ipv6(ip)) => Some(IpAddr::from(ip)),
            _ => None,
        };
        if url.scheme() != "http" && ip.is_some_and(|ip| !is_public(ip)) {
            return Err(problem(format!("{url} is not on the public internet")));
        }
        let request = match body {
            Some(body) => client.post(url.clone()).json(body),
            None => client.get(url.clone()),
        };
        let mut response = request.header(reqwest::header::ACCEPT, accept).send().await?;
        if !response.status().is_success() {
            return Err(problem(format!("{url} answered {}", response.status())));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > max_bytes {
                return Err(problem(format!("{url} is too large")));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// The DID document of a did:web.
    pub async fn did_web(&self, did: &str) -> Result<DidDoc> {
        self.did_web_answer(did).await?
    }

    /// As [`Self::did_web`], but tells a host that can't be asked (the outer error) from one that answers with something
    /// that is not the DID's document (the inner one).
    pub async fn did_web_answer(&self, did: &str) -> Result<Result<DidDoc>> {
        let url = self.hosts.locate(did_web_url(did)?.as_str())?;
        let body = self.fetch_did_document(&url).await?;
        Ok(did_document(&url, did, &body).and_then(|document| Ok(DidDoc::from_json(did, &document)?)))
    }

    /// As [`Self::did_web`], for a peer's DID, which each of its messages asks for: kept for a few minutes.
    pub(crate) async fn peers_did_web(&self, did: &str) -> Result<DidDoc, String> {
        let keep = |kept: &Kept| kept.0.elapsed() < if kept.1.is_ok() { KEEP } else { KEEP_FAILURE };
        if let Some((_, found)) = self.peers.lock().unwrap().get(did).filter(|kept| keep(kept)) {
            return found.clone();
        }
        let found = self.did_web(did).await.map_err(|error| error.to_string());
        let mut peers = self.peers.lock().unwrap();
        if peers.len() >= MAX_KEPT {
            peers.retain(|_, kept| keep(kept));
            if peers.len() >= MAX_KEPT {
                peers.clear();
            }
        }
        peers.insert(did.to_string(), (Instant::now(), found.clone()));
        found
    }

    /// The DID document of a did:web that the user named, as JSON. On this machine it may be served over plain http, for
    /// local registries; a DID that a peer names never is, unless [`Hosts`] maps it.
    pub async fn users_did_web_document(&self, did: &str) -> Result<Value> {
        self.did_web_document(self.hosts.locate_users(did_web_url(did)?)?, did).await
    }

    async fn did_web_document(&self, url: Url, did: &str) -> Result<Value> {
        let body = self.fetch_did_document(&url).await?;
        did_document(&url, did, &body)
    }

    async fn fetch_did_document(&self, url: &Url) -> Result<Vec<u8>> {
        self.fetch(url.clone(), "application/did+json, application/did+ld+json, application/json", MAX_DID_DOCUMENT_BYTES).await
    }
}

/// What `url` answered, if it is the document of `did`.
fn did_document(url: &Url, did: &str, body: &[u8]) -> Result<Value> {
    let document: Value = serde_json::from_slice(body).map_err(|_| problem(format!("{url} is not JSON")))?;
    if document.get("id").and_then(Value::as_str) != Some(did) {
        return Err(problem(format!("the DID document at {url} is not that of {did}")));
    }
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_mapped_to_this_machine_only() {
        let hosts = Hosts::parse("a.example=http://localhost:4101, localhost:4102=http://127.0.0.1:4102").unwrap();
        assert_eq!(hosts.locate("https://a.example/x/y?z=1").unwrap().as_str(), "http://localhost:4101/x/y?z=1");
        assert_eq!(hosts.locate("https://localhost:4102/x").unwrap().as_str(), "http://127.0.0.1:4102/x");
        assert_eq!(hosts.locate("https://b.example/x").unwrap().as_str(), "https://b.example/x");
        assert!(hosts.locate("http://b.example/x").is_err());
        // Plain http on this machine is for what the user names
        let users = |did: &str| hosts.locate_users(did_web_url(did).unwrap()).unwrap().to_string();
        assert_eq!(hosts.locate("https://localhost:4005/x").unwrap().as_str(), "https://localhost:4005/x");
        assert_eq!(users("did:web:localhost%3A4005"), "http://localhost:4005/.well-known/did.json");
        assert_eq!(users("did:web:localhost%3A4102"), "http://127.0.0.1:4102/.well-known/did.json");
        assert_eq!(users("did:web:b.example"), "https://b.example/.well-known/did.json");
        for bad in ["a.example=https://b.example", "a.example=http://b.example", "a.example"] {
            assert!(Hosts::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses_of_our_own_network_are_not_public() {
        for public in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
        for ours in [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1",
            "::1", "::", "fe80::1", "fd00::1", "ff02::1", "::ffff:127.0.0.1", "::127.0.0.1", "64:ff9b::a00:1", "2002:7f00:1::", "2001:db8::1",
        ] {
            assert!(!is_public(ours.parse().unwrap()), "{ours}");
        }
    }

    #[tokio::test]
    async fn nothing_is_fetched_from_our_own_network() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let web = Web::new(Hosts::default(), &[]).unwrap();
        for did in [format!("did:web:localhost%3A{port}"), format!("did:web:127.0.0.1%3A{port}")] {
            assert!(web.did_web(&did).await.is_err(), "{did}");
        }
        let connected = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(connected.is_err(), "it connected");
    }

    #[test]
    fn did_web_locations() {
        let url = |did: &str| did_web_url(did).map(|u| u.to_string());
        assert_eq!(url("did:web:a.example").unwrap(), "https://a.example/.well-known/did.json");
        assert_eq!(url("did:web:localhost%3A4101").unwrap(), "https://localhost:4101/.well-known/did.json");
        assert_eq!(url("did:web:a.example:issuers:1").unwrap(), "https://a.example/issuers/1/did.json");
        for bad in ["did:web:", "did:web:a.example%2Fx", "did:web:a@b.example", "did:web:a.example:..", "did:web:a.example:", "did:key:z6Mk"] {
            assert!(url(bad).is_err(), "{bad}");
        }
        assert_eq!(did_web_host("did:web:a.example:issuers:1").unwrap(), "a.example");
    }
}
