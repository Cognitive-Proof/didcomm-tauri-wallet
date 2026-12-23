//! Showing an issuer that this is a genuine wallet (attestation-based client authentication,
//! draft-ietf-oauth-attestation-based-client-auth-07, as HAIP issuers want it): whoever provides the app vouches for a key
//! of ours, and we show that we have that key. Each offer gets a key of its own, so that issuers can't tell by it that
//! two offers went to the same wallet.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use owt_didcomm::jws::Jwt;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{PublicKey, SigningKey};
use reqwest::header::HeaderMap;
use reqwest::{Method, RequestBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{checked_url, new_key, pick_alg, sign_jwt, strings, Body};
use crate::agent::Agent;
use crate::error::{problem, Result};

const METHOD: &str = "attest_jwt_client_auth";
/// How long an attestation must still be good for, in seconds, to be used.
const MARGIN: u64 = 30;

/// Vouches for this app: the service of whoever provides it, which finds out that the app is genuine (by what the device's
/// platform says of it, for one). For [`AgentConfig::attester`](crate::AgentConfig::attester).
#[async_trait]
pub trait Attester: Send + Sync {
    /// A client attestation for this key, a JWT: `cnf.jwk` is the key, and `sub` the app's `client_id`, the same for all its
    /// users. It should be good for minutes rather than months: another is asked for when it has expired.
    async fn attest(&self, key: &PublicKey) -> Result<String>;
}

/// The [`Attester`] of an agent, if it has one.
#[derive(Clone, Default)]
pub struct AttestedBy(pub Option<Arc<dyn Attester>>);

impl AttestedBy {
    pub fn new(attester: impl Attester + 'static) -> Self {
        Self(Some(Arc::new(attester)))
    }
}

impl fmt::Debug for AttestedBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() { "an attester" } else { "nobody" })
    }
}

/// How an authorization server takes attestations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Attestations {
    /// The server's issuer identifier.
    server: String,
    /// What to sign proofs with.
    alg: String,
    challenge_endpoint: Option<String>,
}

impl Attestations {
    /// From the server's metadata: `None` if it takes none. `anonymous`: whether it can do without knowing the wallet.
    pub fn from_metadata(metadata: &Value, anonymous: bool, attester: &AttestedBy) -> Result<Option<Self>> {
        let methods = strings(metadata.get("token_endpoint_auth_methods_supported"));
        let takes = |method: &str| methods.iter().any(|m| m == method);
        if !takes(METHOD) {
            return Ok(None);
        }
        if attester.0.is_none() {
            if takes("none") || anonymous {
                return Ok(None);
            }
            return Err(problem("the issuer only takes wallets that their provider vouches for (client attestation), and nobody does for this one"));
        }
        let algs = strings(metadata.get("client_attestation_pop_signing_alg_values_supported"));
        let alg = if algs.is_empty() { Some("ES256") } else { pick_alg(&algs) };
        let alg = alg.ok_or_else(|| problem(format!("the issuer takes proofs of client attestations signed with {} only", algs.join(", "))))?;
        let string = |name: &str| metadata.get(name).and_then(Value::as_str).map(str::to_string);
        let challenge_endpoint = string("challenge_endpoint");
        if let Some(endpoint) = &challenge_endpoint {
            checked_url(endpoint, "challenge endpoint")?;
        }
        let server = string("issuer").ok_or_else(|| problem("the authorization server's metadata doesn't say whose it is"))?;
        Ok(Some(Self { server, alg: alg.into(), challenge_endpoint }))
    }
}

/// This wallet as an authorization server knows it, for one offer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Instance {
    to: Attestations,
    key: SigningKey,
    pub client_id: String,
    attestation: String,
    expires_at: u64,
    /// For the next proof, if the server gave one.
    challenge: Option<String>,
}

impl Agent {
    /// Have our provider vouch for a new key, if the server takes that.
    pub(super) async fn new_instance(&self, to: &Option<Attestations>) -> Result<Option<Instance>> {
        let Some(to) = to.clone() else { return Ok(None) };
        let mut instance = Instance { key: new_key(&to.alg), to, client_id: String::new(), attestation: String::new(), expires_at: 0, challenge: None };
        self.attest(&mut instance).await?;
        Ok(Some(instance))
    }

    async fn attest(&self, instance: &mut Instance) -> Result<()> {
        let attester = self.inner.attester.0.as_ref().ok_or_else(|| problem("nobody vouches for this wallet any more"))?;
        let attestation = attester.attest(&instance.key.public()).await?;
        let bad = |reason: &str| problem(format!("the client attestation we were given {reason}"));
        let jwt = Jwt::parse(&attestation).map_err(|error| bad(&format!("can't be read: {error}")))?;
        let bound_to = jwt.claims.get("cnf").and_then(|cnf| cnf.get("jwk")).and_then(|jwk| PublicKey::from_jwk(jwk).ok());
        if bound_to != Some(instance.key.public()) {
            return Err(bad("is for another key"));
        }
        let client_id = jwt.claim("sub").filter(|sub| !sub.is_empty()).ok_or_else(|| bad("has no sub"))?;
        if !instance.client_id.is_empty() && instance.client_id != client_id {
            return Err(bad("is for another client than before"));
        }
        instance.expires_at = jwt.claims.get("exp").and_then(Value::as_f64).ok_or_else(|| bad("has no exp"))? as u64;
        instance.client_id = client_id.into();
        instance.attestation = attestation;
        Ok(())
    }

    /// Add who we are to a request.
    pub(super) async fn show_instance(&self, instance: &mut Instance, request: RequestBuilder) -> Result<RequestBuilder> {
        if instance.expires_at <= now_seconds() + MARGIN {
            self.attest(instance).await?;
        }
        // Each is for one request
        let mut challenge = instance.challenge.take();
        if let (None, Some(endpoint)) = (&challenge, &instance.to.challenge_endpoint) {
            let (status, answer) = Box::pin(self.oauth_call(&mut None, &mut None, Method::POST, endpoint, None, Body::Empty)).await?;
            challenge = answer.get("attestation_challenge").and_then(Value::as_str).filter(|_| status.is_success()).map(str::to_string);
            if challenge.is_none() {
                return Err(super::oauth_error("the issuer gave no challenge for the client attestation", &answer));
            }
        }
        let header = json!({ "typ": "oauth-client-attestation-pop+jwt", "alg": instance.to.alg });
        let mut claims = json!({ "iss": instance.client_id, "aud": instance.to.server, "jti": uuid::Uuid::new_v4().to_string(), "iat": now_seconds() });
        if let Some(challenge) = challenge {
            claims["challenge"] = json!(challenge);
        }
        let proof = sign_jwt(&instance.key, &header, &claims);
        Ok(request.header("OAuth-Client-Attestation", &instance.attestation).header("OAuth-Client-Attestation-PoP", proof))
    }
}

impl Instance {
    /// Keep the challenge that came with an answer.
    pub fn heard(&mut self, headers: &HeaderMap) {
        if let Some(challenge) = headers.get("OAuth-Client-Attestation-Challenge").and_then(|value| value.to_str().ok()) {
            self.challenge = Some(challenge.into());
        }
    }
}
