//! Fetching what an issuer publishes on its own host: did:web documents, and the status lists of [`crate::sdvc`]. Over
//! https, without redirects (the host is what vouches for the document), and with a limit on size.

use std::collections::BTreeMap;
use std::time::Duration;

use owt_didcomm::did::DidDoc;
use serde_json::Value;
use url::Url;

use crate::credentials::problem;
use crate::error::{AgentError, Result};

const MAX_DID_DOCUMENT_BYTES: usize = 256 * 1024;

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
    pub(crate) fn locate(&self, url: &str) -> Result<Url> {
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
}

/// `host`, or `host:port` when the port isn't the scheme's own.
pub(crate) fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    url.port().map_or_else(|| host.to_string(), |port| format!("{host}:{port}"))
}

/// The host (and port) of a did:web.
pub(crate) fn did_web_host(did: &str) -> Result<String> {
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

/// The client for issuers' own documents.
pub(crate) struct Web {
    client: reqwest::Client,
    pub hosts: Hosts,
}

impl Web {
    pub fn new(hosts: Hosts) -> Result<Self> {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(15)).redirect(reqwest::redirect::Policy::none()).build()?;
        Ok(Self { client, hosts })
    }

    pub async fn get(&self, url: &str, accept: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let mut response = self.client.get(self.hosts.locate(url)?).header(reqwest::header::ACCEPT, accept).send().await?;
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
        let url = did_web_url(did)?;
        let body = self.get(url.as_str(), "application/did+json, application/did+ld+json, application/json", MAX_DID_DOCUMENT_BYTES).await?;
        let document: Value = serde_json::from_slice(&body).map_err(|_| problem(format!("{url} is not JSON")))?;
        if document.get("id").and_then(Value::as_str) != Some(did) {
            return Err(problem(format!("the DID document at {url} is not that of {did}")));
        }
        DidDoc::from_json(did, &document).map_err(AgentError::from)
    }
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
        for bad in ["a.example=https://b.example", "a.example=http://b.example", "a.example"] {
            assert!(Hosts::parse(bad).is_err(), "{bad}");
        }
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
