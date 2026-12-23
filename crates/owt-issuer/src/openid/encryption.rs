//! Credential requests and responses that are encrypted (OpenID4VCI 1.0, section 10), end to end between the wallet and us:
//! what ends TLS in front of the service doesn't read them.
//!
//! The wallet names a key of its own for the response, in a request that is encrypted to ours: otherwise somebody in
//! between could put theirs in its place.

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use owt_agent::storage::Entity;
use owt_agent::{Agent, Result};
use owt_didcomm::encoding::b64url_decode;
use owt_didcomm::{jwe, P256KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::proof::thumbprint;
use super::{first_of, Answer, Refusal};
use crate::fault;

const ALG: &str = "ECDH-ES";
const ENCS: [&str; 2] = ["A128GCM", "A256GCM"];

/// The key that wallets encrypt requests to. All processes with the same storage have the same.
pub(crate) struct RequestKey {
    key: P256KeyPair,
    kid: String,
}

#[derive(Serialize, Deserialize)]
struct RequestKeyRecord {
    key: P256KeyPair,
}

impl Entity for RequestKeyRecord {
    const KIND: &'static str = "openid-request-key";
    fn id(&self) -> String {
        "key".into()
    }
}

fn wrong(what: impl std::fmt::Display) -> Refusal {
    Refusal::new("invalid_encryption_parameters", what.to_string())
}

impl RequestKey {
    pub async fn load(agent: &Agent) -> Result<Self> {
        let RequestKeyRecord { key } = first_of(agent, || RequestKeyRecord { key: P256KeyPair::generate() }).await?;
        let kid = thumbprint(&key.public());
        Ok(Self { key, kid })
    }

    /// What the issuer's metadata says of encryption.
    pub fn metadata(&self, required: bool) -> [(&'static str, Value); 2] {
        let mut jwk = self.key.public().to_jwk();
        for (name, value) in [("kid", self.kid.as_str()), ("use", "enc"), ("alg", ALG)] {
            jwk[name] = json!(value);
        }
        [
            ("credential_request_encryption", json!({ "jwks": { "keys": [jwk] }, "enc_values_supported": ENCS, "encryption_required": required })),
            ("credential_response_encryption", json!({ "alg_values_supported": [ALG], "enc_values_supported": ENCS, "encryption_required": required })),
        ]
    }

    /// A request, and how to encrypt the response to it, if the wallet asks for that or it is `required`.
    pub(super) fn read(&self, headers: &HeaderMap, body: &[u8], required: bool) -> std::result::Result<(Map<String, Value>, Reply), Refusal> {
        let content_type = headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or_default();
        let encrypted = content_type.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("application/jwt");
        let request = match encrypted {
            true => object(&self.decrypt(body)?)?,
            false => object(body)?,
        };
        let reply = match request.get("credential_response_encryption") {
            None if required => return Err(wrong("credential_response_encryption is required")),
            None => Reply(None),
            Some(_) if !encrypted => return Err(wrong("a request with credential_response_encryption must be encrypted itself")),
            Some(asked) => Reply(Some(WalletKey::parse(asked)?)),
        };
        Ok((request, reply))
    }

    fn decrypt(&self, body: &[u8]) -> std::result::Result<Vec<u8>, Refusal> {
        let not = || wrong("the request is not a JWE that is encrypted to our key");
        let body = std::str::from_utf8(body).map_err(|_| not())?.trim();
        let protected = body.split('.').next().and_then(|part| b64url_decode(part).ok()).ok_or_else(not)?;
        let header: Map<String, Value> = serde_json::from_slice(&protected).map_err(|_| not())?;
        if header.contains_key("zip") || header.contains_key("crit") {
            return Err(wrong("the request's JWE has a zip or crit header, which are not supported"));
        }
        if header.get("kid").is_some_and(|kid| kid != &json!(self.kid)) {
            return Err(wrong("the request is encrypted to another key than the metadata has now"));
        }
        self.key.decrypt(body).map_err(|_| not())
    }
}

pub(super) fn object(body: &[u8]) -> std::result::Result<Map<String, Value>, Refusal> {
    serde_json::from_slice(body).map_err(|_| Refusal::new("invalid_credential_request", "the request is not a JSON object"))
}

/// The key a wallet wants a response encrypted to.
struct WalletKey {
    jwk: Value,
    enc: String,
}

impl WalletKey {
    fn parse(asked: &Value) -> std::result::Result<Self, Refusal> {
        let jwk = asked.get("jwk").filter(|jwk| jwk.get("d").is_none()).ok_or_else(|| wrong("there is no public jwk to encrypt to"))?;
        if jwk.get("alg").and_then(Value::as_str) != Some(ALG) || jwk.get("use").is_some_and(|r#use| r#use != "enc") {
            return Err(wrong(format!("the jwk is not for {ALG}")));
        }
        if asked.get("zip").is_some() {
            return Err(wrong("compression is not supported"));
        }
        let enc = asked.get("enc").and_then(Value::as_str).unwrap_or_default();
        let key = Self { jwk: jwk.clone(), enc: enc.into() };
        // Found out now, and not once there is a credential that can't be handed over
        key.encrypt(b"{}").map_err(wrong)?;
        Ok(key)
    }

    fn encrypt(&self, plaintext: &[u8]) -> owt_didcomm::Result<String> {
        let kid = self.jwk.get("kid").map(|kid| ("kid".to_string(), kid.clone()));
        jwe::ecdh_es_compact(plaintext, &self.jwk, &self.enc, &kid.into_iter().collect())
    }
}

/// How to answer a request: encrypted, if there is a key. Errors never are.
pub(super) struct Reply(Option<WalletKey>);

impl Reply {
    pub fn with(&self, status: StatusCode, body: &Value) -> Answer {
        let Some(key) = &self.0 else { return Ok((status, Json(body)).into_response()) };
        let jwe = key.encrypt(body.to_string().as_bytes()).map_err(|error| Refusal::of("server_error")(fault(error.to_string())))?;
        let response: Response = (status, [(header::CONTENT_TYPE, "application/jwt")], jwe).into_response();
        Ok(response)
    }
}
