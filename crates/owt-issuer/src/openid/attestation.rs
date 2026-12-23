//! Which wallet it is that asks (attestation-based client authentication, draft-ietf-oauth-attestation-based-client-auth-07,
//! as the high assurance profile wants it): whoever provides the wallet vouches for a key of the app on the user's device,
//! and the wallet shows with each request that it has that key.

use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::Json;
use owt_didcomm::jws::Jwt;
use owt_didcomm::message::now_seconds;
use owt_didcomm::PublicKey;
use owt_vc::sdjwt::x5c_chain;
use owt_vc::x509::{verify_chain, Certificate};
use serde_json::{json, Value};

use super::proof::{thumbprint, typ_and_alg, Nonces, Purpose, SKEW};
use super::{one_header, Refusal, HOLDER_ALGS};
use crate::Issuer;

const ATTESTATION: &str = "OAuth-Client-Attestation";
const PROOF: &str = "OAuth-Client-Attestation-PoP";
pub(super) const CHALLENGE: &str = "OAuth-Client-Attestation-Challenge";
/// The authentication method's name in metadata.
pub(super) const METHOD: &str = "attest_jwt_client_auth";

/// Who vouches for wallets: a wallet provider.
#[derive(Clone, Debug)]
pub struct Attester {
    issuer: String,
    by: By,
}

#[derive(Clone, Debug)]
enum By {
    Key(PublicKey),
    Certificate(Box<Certificate>),
}

impl Attester {
    /// The one that calls itself `issuer` (the `iss` of its attestations), and signs with this key.
    pub fn key(issuer: impl Into<String>, key: PublicKey) -> Self {
        Self { issuer: issuer.into(), by: By::Key(key) }
    }

    /// The one that calls itself `issuer`, and signs with this certificate or, if it is a CA's, with any that it certified.
    /// So take a CA that certifies wallet providers only.
    pub fn certificate(issuer: impl Into<String>, certificate: Certificate) -> Self {
        Self { issuer: issuer.into(), by: By::Certificate(Box::new(certificate)) }
    }

    fn signed(&self, jwt: &Jwt) -> std::result::Result<(), String> {
        let key = match &self.by {
            By::Key(key) => key.clone(),
            By::Certificate(anchor) => {
                let chain = x5c_chain(&jwt.header).map_err(|error| error.to_string())?;
                verify_chain(&chain, std::slice::from_ref(anchor), now_seconds()).map_err(|error| error.to_string())?;
                if !chain[0].may_sign() {
                    return Err("its certificate is not for signing".into());
                }
                chain[0].public_key().map_err(|error| error.to_string())?
            }
        };
        jwt.verify(&key).map_err(|error| error.to_string())
    }
}

/// A wallet that someone we trust vouched for.
pub(super) struct Attested {
    pub client_id: String,
    /// The thumbprint of the key of this one installation.
    pub instance: String,
}

/// The wallet that a request to our authorization server `server` comes from.
pub(super) fn attested(attesters: &[Attester], nonces: &Nonces, headers: &HeaderMap, server: &str) -> std::result::Result<Attested, Refusal> {
    let (Some(attestation), Some(proof)) = (one_header(headers, ATTESTATION)?, one_header(headers, PROOF)?) else {
        return Err(Refusal::client("invalid_client", format!("only for wallets that are attested: {ATTESTATION} and {PROOF} are needed")));
    };
    let wrong = |what: &str, reason: String| Refusal::client("invalid_client_attestation", format!("the {what}: {reason}"));

    let bad = |reason: String| wrong("client attestation", reason);
    let jwt = Jwt::parse(attestation).map_err(|error| bad(error.to_string()))?;
    typ_and_alg(&jwt, "oauth-client-attestation+jwt").map_err(bad)?;
    let mut trusted = attesters.iter().filter(|attester| jwt.claim("iss") == Some(&attester.issuer)).peekable();
    if trusted.peek().is_none() {
        return Err(bad("it is by nobody we trust".into()));
    }
    let checked: Vec<_> = trusted.map(|attester| attester.signed(&jwt)).collect();
    if let (false, Some(Err(reason))) = (checked.iter().any(Result::is_ok), checked.into_iter().last()) {
        return Err(bad(reason));
    }
    let now = now_seconds();
    let time = |name: &str| match jwt.claims.get(name) {
        None => Ok(None),
        Some(time) => time.as_f64().map(|time| Some(time as u64)).ok_or_else(|| bad(format!("its {name} is not a time"))),
    };
    if time("nbf")?.max(time("iat")?).is_some_and(|from| from > now + SKEW) {
        return Err(bad("it is not valid yet".into()));
    }
    if time("exp")?.ok_or_else(|| bad("it has no exp".into()))? <= now {
        return Err(Refusal::client("use_fresh_attestation", "the client attestation has expired"));
    }
    let client_id = jwt.claim("sub").filter(|sub| !sub.is_empty()).ok_or_else(|| bad("it has no sub".into()))?;
    let jwk = jwt.claims.get("cnf").and_then(|cnf| cnf.get("jwk")).filter(|jwk| jwk.get("d").is_none()).ok_or_else(|| bad("it has no public key".into()))?;
    let key = PublicKey::from_jwk(jwk).map_err(|error| bad(error.to_string()))?;

    let bad = |reason: String| wrong("proof of the client attestation", reason);
    let jwt = Jwt::parse(proof).map_err(|error| bad(error.to_string()))?;
    typ_and_alg(&jwt, "oauth-client-attestation-pop+jwt").map_err(bad)?;
    jwt.verify(&key).map_err(|error| bad(error.to_string()))?;
    if jwt.claim("iss") != Some(client_id) {
        return Err(bad("it is by another client".into()));
    }
    let ours = match jwt.claims.get("aud") {
        Some(Value::String(aud)) => aud == server,
        Some(Value::Array(all)) => all.iter().any(|aud| aud == server),
        _ => false,
    };
    if !ours {
        return Err(bad("it is for another server".into()));
    }
    if jwt.claim("jti").is_none_or(str::is_empty) {
        return Err(bad("it has no jti".into()));
    }
    super::proof::is_now(&jwt).map_err(bad)?;
    if !jwt.claim("challenge").is_some_and(|challenge| nonces.is_good(Purpose::Attestation, challenge)) {
        return Err(Refusal::client("use_attestation_challenge", "use the challenge of this answer"));
    }
    Ok(Attested { client_id: client_id.into(), instance: thumbprint(&key) })
}

/// What our metadata says of it.
pub(super) fn describe(metadata: &mut Value, challenge_endpoint: String) {
    metadata["token_endpoint_auth_methods_supported"] = json!([METHOD]);
    metadata["client_attestation_signing_alg_values_supported"] = json!(HOLDER_ALGS);
    metadata["client_attestation_pop_signing_alg_values_supported"] = json!(HOLDER_ALGS);
    metadata["challenge_endpoint"] = json!(challenge_endpoint);
}

pub(super) async fn challenge(State(issuer): State<Issuer>) -> Response {
    let challenge = issuer.inner.nonces.make(Purpose::Attestation);
    ([(header::CACHE_CONTROL, "no-store")], Json(json!({ "attestation_challenge": challenge }))).into_response()
}
