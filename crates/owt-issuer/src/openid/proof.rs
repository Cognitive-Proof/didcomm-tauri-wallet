//! Nonces, and the proofs that carry them: DPoP (RFC 9449), and that a wallet holds a key.
//!
//! Nonces are not stored: each is a time, with our MAC over it. So one can be used again until it expires, and doing so
//! gains nothing: a credential is issued once, whatever the proof.

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use owt_agent::storage::{Entity, Stored};
use owt_agent::{Agent, AgentError, Result};
use owt_didcomm::encoding::{b64url_decode, b64url_encode};
use owt_didcomm::jws::Jwt;
use owt_didcomm::message::now_seconds;
use owt_didcomm::PublicKey;
use owt_vc::jsonld::jcs;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{hash, one_header, Refusal, HOLDER_ALGS};
use crate::credential::Holder;
use crate::issue_credential::holder_named;
use crate::fault;

/// How long a nonce is good for, in seconds.
const NONCE_LIFETIME: u64 = 300;
/// How far a wallet's clock may be off, in seconds.
const SKEW: u64 = 300;

#[derive(Clone, Copy)]
pub(crate) enum Purpose {
    Dpop,
    Credential,
}

/// Makes nonces, and knows them again. All processes with the same storage know each other's.
pub(crate) struct Nonces([u8; 32]);

#[derive(Serialize, Deserialize)]
struct NonceKey {
    key: String,
}

impl Entity for NonceKey {
    const KIND: &'static str = "openid-nonce-key";
    fn id(&self) -> String {
        "key".into()
    }
}

impl Nonces {
    pub async fn load(agent: &Agent) -> Result<Self> {
        for _ in 0..2 {
            if let Some(stored) = agent.storage().load::<NonceKey>("key").await? {
                let key = b64url_decode(&stored.value.key)?.try_into().map_err(|_| fault("the key for nonces is damaged"))?;
                return Ok(Self(key));
            }
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            match agent.storage().commit(vec![Stored::new(NonceKey { key: b64url_encode(key) }).put()?]).await {
                // Another process was first: take its key
                Ok(()) | Err(AgentError::Conflict) => {}
                Err(error) => return Err(error),
            }
        }
        Err(fault("no key for nonces"))
    }

    fn mac(&self, purpose: Purpose, body: &[u8]) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("takes a key of any length");
        mac.update(match purpose {
            Purpose::Dpop => b"dpop",
            Purpose::Credential => b"cred",
        });
        mac.update(body);
        mac
    }

    pub fn make(&self, purpose: Purpose) -> String {
        let mut nonce = now_seconds().to_be_bytes().to_vec();
        nonce.extend_from_slice(&OsRng.next_u64().to_be_bytes());
        let mac = self.mac(purpose, &nonce).finalize().into_bytes();
        nonce.extend_from_slice(&mac);
        b64url_encode(nonce)
    }

    fn is_good(&self, purpose: Purpose, nonce: &str) -> bool {
        let Ok(nonce) = b64url_decode(nonce) else { return false };
        let Some((body, mac)) = nonce.split_at_checked(16) else { return false };
        let made = u64::from_be_bytes(body[..8].try_into().expect("8 bytes"));
        self.mac(purpose, body).verify_slice(mac).is_ok() && made + NONCE_LIFETIME > now_seconds()
    }
}

/// A JWK's thumbprint (RFC 7638): of the members that make the key.
fn thumbprint(key: &PublicKey) -> String {
    b64url_encode(Sha256::digest(jcs(&key.to_jwk())))
}

fn typ_and_alg(jwt: &Jwt, typ: &str) -> std::result::Result<(), String> {
    let header = |name: &str| jwt.header.get(name).and_then(Value::as_str).unwrap_or_default();
    if header("typ") != typ {
        return Err(format!("its typ is not {typ}"));
    }
    if !HOLDER_ALGS.contains(&header("alg")) {
        return Err(format!("it is not signed with {}", HOLDER_ALGS.join(" or ")));
    }
    let iat = jwt.claims.get("iat").and_then(Value::as_u64).ok_or("it has no iat")?;
    let now = now_seconds();
    if iat > now + SKEW || iat + SKEW < now {
        return Err("its iat is not now".into());
    }
    Ok(())
}

/// The thumbprint of the key that a request's DPoP proof shows, if it has one. `token` is the access token it comes with.
pub(super) fn dpop(nonces: &Nonces, headers: &HeaderMap, url: &str, token: Option<&str>) -> std::result::Result<Option<String>, Refusal> {
    let Some(proof) = one_header(headers, "DPoP")? else { return Ok(None) };
    let refuse = |error, reason: &str| {
        let make = if token.is_some() { Refusal::token } else { Refusal::new };
        make(error, format!("the DPoP proof: {reason}"))
    };
    let wrong = |reason: &str| refuse("invalid_dpop_proof", reason);
    let jwt = Jwt::parse(proof).map_err(|error| wrong(&error.to_string()))?;
    typ_and_alg(&jwt, "dpop+jwt").map_err(|reason| wrong(&reason))?;
    let jwk = jwt.header.get("jwk").filter(|jwk| jwk.get("d").is_none()).ok_or_else(|| wrong("it has no public key"))?;
    let key = PublicKey::from_jwk(jwk).map_err(|error| wrong(&error.to_string()))?;
    jwt.verify(&key).map_err(|error| wrong(&error.to_string()))?;
    let htu = jwt.claim("htu").and_then(|htu| url::Url::parse(htu).ok());
    let ours = url::Url::parse(url).ok();
    if jwt.claim("htm") != Some("POST") || htu.is_none() || htu.map(plain) != ours.map(plain) {
        return Err(wrong("it is for another request"));
    }
    if jwt.claim("jti").is_none_or(str::is_empty) {
        return Err(wrong("it has no jti"));
    }
    if token.is_some_and(|token| jwt.claim("ath") != Some(hash(token).as_str())) {
        return Err(wrong("it is for another token"));
    }
    if !jwt.claim("nonce").is_some_and(|nonce| nonces.is_good(Purpose::Dpop, nonce)) {
        return Err(refuse("use_dpop_nonce", "use the nonce of this answer"));
    }
    Ok(Some(thumbprint(&key)))
}

fn plain(mut url: url::Url) -> url::Url {
    url.set_query(None);
    url.set_fragment(None);
    url
}

/// The holder of the key that a `jwt` proof was signed with, for `issuer`.
pub(super) fn holder(nonces: &Nonces, proof: &str, issuer: &str, client_id: Option<&str>) -> std::result::Result<Holder, Refusal> {
    let wrong = |reason: String| Refusal::new("invalid_proof", format!("the proof: {reason}"));
    let jwt = Jwt::parse(proof).map_err(|error| wrong(error.to_string()))?;
    typ_and_alg(&jwt, "openid4vci-proof+jwt").map_err(wrong)?;
    let holder = holder_named(&jwt.header).map_err(|error| wrong(error.to_string()))?;
    jwt.verify(holder.public()).map_err(|error| wrong(error.to_string()))?;
    if jwt.claim("aud").map(|aud| aud.trim_end_matches('/')) != Some(issuer) {
        return Err(wrong("it is for another issuer".into()));
    }
    if client_id.is_some() && jwt.claim("iss").is_some_and(|iss| Some(iss) != client_id) {
        return Err(wrong("it is by another client".into()));
    }
    if !jwt.claim("nonce").is_some_and(|nonce| nonces.is_good(Purpose::Credential, nonce)) {
        return Err(Refusal::new("invalid_nonce", "the proof needs a nonce from the nonce endpoint"));
    }
    Ok(holder)
}
