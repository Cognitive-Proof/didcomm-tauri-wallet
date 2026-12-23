//! Signing keys: where they are kept, and whom they sign for.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use owt_agent::error::problem;
use owt_agent::{Agent, Result};
use owt_didcomm::did::key::did_key;
use owt_didcomm::did::{did_of, resolve_local};
use owt_didcomm::message::now_seconds;
use owt_didcomm::{PublicKey, SigningKey};
use owt_vc::x509::Certificate;
use owt_vc::Unsigned;
use serde_json::{json, Map, Value};

use crate::{fault, invalid, Inner};

/// How long a DID document that was found to have our key is believed to.
const CONFIRMED_FOR: Duration = Duration::from_secs(60 * 60);

/// Keeps signing keys, by names of its own, and signs with them. They never leave it.
#[async_trait]
pub trait KeyManager: Send + Sync {
    async fn public(&self, key: &str) -> Result<PublicKey>;
    /// Sign `message`: with Ed25519, or with ECDSA P-256 over its SHA-256, as `r ‖ s` (64 bytes; not DER, which key
    /// management services tend to give).
    async fn sign(&self, key: &str, message: &[u8]) -> Result<Vec<u8>>;
}

/// Keys in this process.
#[derive(Default)]
pub struct LocalKeys(HashMap<String, SigningKey>);

impl LocalKeys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, name: impl Into<String>, key: impl Into<SigningKey>) -> Self {
        self.0.insert(name.into(), key.into());
        self
    }

    fn get(&self, name: &str) -> Result<&SigningKey> {
        self.0.get(name).ok_or_else(|| fault(format!("no key named {name}")))
    }
}

#[async_trait]
impl KeyManager for LocalKeys {
    async fn public(&self, key: &str) -> Result<PublicKey> {
        Ok(self.get(key)?.public())
    }

    async fn sign(&self, key: &str, message: &[u8]) -> Result<Vec<u8>> {
        Ok(self.get(key)?.sign(message))
    }
}

/// Whom a key signs for.
#[derive(Clone, Debug)]
pub struct Signer {
    /// The [`KeyManager`]'s name of the key.
    pub(crate) key: String,
    pub(crate) named: Named,
}

#[derive(Clone, Debug)]
pub(crate) enum Named {
    /// The key's DID URL.
    Did(String),
    Certificate { chain: Vec<Certificate>, iss: Option<String> },
}

impl Signer {
    /// An issuer known by its DID (did:key or did:web). The DID document must have the key as `kid`, for
    /// assertionMethod: a did:web's is looked at before signing, once an hour.
    pub fn did(kid: impl Into<String>, key: impl Into<String>) -> Self {
        Self { key: key.into(), named: Named::Did(kid.into()) }
    }

    /// An issuer (for an mdoc: a document signer) known by a certificate. `chain` is leaf first, and needs no root.
    pub fn certificate(chain: Vec<Certificate>, key: impl Into<String>) -> Self {
        Self { key: key.into(), named: Named::Certificate { chain, iss: None } }
    }

    /// The URL that SD-JWT VCs by a certificate have as `iss`. The certificate must name it, or its host.
    pub fn known_as(mut self, url: impl Into<String>) -> Self {
        if let Named::Certificate { iss, .. } = &mut self.named {
            *iss = Some(url.into());
        }
        self
    }

    /// Our DID, if that is how we are known.
    pub(crate) fn issuer_did(&self) -> Option<&str> {
        match &self.named {
            Named::Did(kid) => Some(did_of(kid)),
            Named::Certificate { .. } => None,
        }
    }

    /// What stays the same when a DID gets another key, or a key another certificate: whose status lists it can sign.
    pub(crate) fn identity(&self, public: &PublicKey) -> String {
        match &self.named {
            Named::Did(kid) => did_of(kid).to_string(),
            Named::Certificate { .. } => format!("x509:{}", did_key(public)),
        }
    }

    /// The JOSE header that says whose signature it is.
    pub(crate) fn header(&self) -> Map<String, Value> {
        match &self.named {
            Named::Did(kid) => Map::from_iter([("kid".to_string(), json!(kid))]),
            Named::Certificate { chain, .. } => Map::from_iter([("x5c".to_string(), json!(chain.iter().map(Certificate::to_base64).collect::<Vec<_>>()))]),
        }
    }

    pub(crate) fn check(&self, public: &PublicKey) -> Result<()> {
        if public.alg().is_none() {
            return Err(problem(format!("a {} key doesn't sign", public.crv())));
        }
        match &self.named {
            Named::Did(kid) => {
                let did = did_of(kid);
                if did == kid || !["did:key:", "did:web:"].iter().any(|method| did.starts_with(method)) {
                    return Err(problem(format!("{kid} is not a DID URL of a key, of a did:key or did:web")));
                }
                // Of a DID that takes no fetching we can tell now
                if let Ok(doc) = resolve_local(did) {
                    if doc.assertion_key(kid).is_none_or(|method| method.key != *public) {
                        return Err(problem(format!("the key is not {kid}")));
                    }
                }
            }
            Named::Certificate { chain, iss } => {
                let leaf = chain.first().ok_or_else(|| problem("no certificate"))?;
                if leaf.public_key().map_err(invalid)? != *public {
                    return Err(problem(format!("the key is not that of the certificate of {}", leaf.subject())));
                }
                if leaf.is_ca() || !leaf.may_sign() {
                    return Err(problem(format!("the certificate of {} may not sign credentials", leaf.subject())));
                }
                if let Some(iss) = iss {
                    let host = url::Url::parse(iss).ok().and_then(|url| url.host_str().map(str::to_string)).unwrap_or_default();
                    if !leaf.uris().contains(iss) && !leaf.dns_names().iter().any(|name| name.eq_ignore_ascii_case(&host)) {
                        return Err(problem(format!("the certificate of {} doesn't name {iss}", leaf.subject())));
                    }
                }
            }
        }
        Ok(())
    }
}

impl Inner {
    pub(crate) fn public(&self, signer: &Signer) -> &PublicKey {
        &self.publics[&signer.key]
    }

    pub(crate) fn alg(&self, signer: &Signer) -> &'static str {
        self.public(signer).alg().expect("a signing key: checked at the start")
    }

    /// Sign for `signer`, if it is still known by this key.
    pub(crate) async fn sign<T: 'static>(&self, agent: &Agent, signer: &Signer, unsigned: Unsigned<T>) -> Result<T> {
        self.confirm(agent, signer).await?;
        let signature = self.config.keys.sign(&signer.key, unsigned.bytes()).await?;
        // A signature in another form, or by another key, would go unnoticed until a verifier sees it
        if self.public(signer).verify(self.alg(signer), unsigned.bytes(), &signature).is_err() {
            return Err(fault(format!("the key manager's signature with {} doesn't verify", signer.key)));
        }
        Ok(unsigned.finish(&signature))
    }

    async fn confirm(&self, agent: &Agent, signer: &Signer) -> Result<()> {
        let kid = match &signer.named {
            Named::Certificate { chain, .. } => {
                let leaf = &chain[0];
                return if leaf.not_after() > now_seconds() { Ok(()) } else { Err(fault(format!("the certificate of {} has expired", leaf.subject()))) };
            }
            Named::Did(kid) => kid,
        };
        let did = did_of(kid);
        if !did.starts_with("did:web:") || self.confirmed.lock().unwrap().get(kid).is_some_and(|at| at.elapsed() < CONFIRMED_FOR) {
            return Ok(());
        }
        let doc = agent.web().did_web(did).await.map_err(|error| fault(format!("our own DID: {error}")))?;
        if doc.assertion_key(kid).is_none_or(|method| method.key != *self.public(signer)) {
            return Err(fault(format!("the DID document of {did} doesn't have our key as {kid}, for assertionMethod")));
        }
        self.confirmed.lock().unwrap().insert(kid.clone(), Instant::now());
        Ok(())
    }
}
