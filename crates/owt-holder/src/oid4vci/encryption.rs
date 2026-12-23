//! Credential requests and responses encrypted end to end (OpenID4VCI 1.0, section 10): `ECDH-ES` with P-256, and
//! AES-GCM. We encrypt whenever the issuer can, whether or not it insists: what ends TLS in front of it (a CDN, a
//! proxy) then doesn't read who gets what.
//!
//! A response is encrypted to a key made for that one request, which is itself encrypted: otherwise somebody in
//! between could put their own key in it.

use owt_didcomm::encoding::b64url_decode;
use owt_didcomm::{jwe, P256KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::{strings, Body};
use crate::error::{problem, Result};

const ALG: &str = "ECDH-ES";
/// Best first.
const ENCS: &[&str] = &["A256GCM", "A128GCM"];

/// How an issuer takes encrypted requests and gives encrypted responses, of the ways we know.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Encryption {
    /// The issuer's key, a JWK.
    jwk: Value,
    enc: String,
    /// For the response, if the issuer encrypts those.
    response_enc: Option<String>,
}

fn pick_enc(metadata: &Value) -> Option<String> {
    let offered = strings(metadata.get("enc_values_supported"));
    ENCS.iter().find(|enc| offered.iter().any(|o| o == *enc)).map(|enc| enc.to_string())
}

impl Encryption {
    /// From the issuer's metadata: `None` if it has none we can use. An error if it insists on encryption that we
    /// can't do.
    pub fn from_metadata(metadata: &Value) -> Result<Option<Self>> {
        let (request, response) = (&metadata["credential_request_encryption"], &metadata["credential_response_encryption"]);
        let insists = |on: &Value| on["encryption_required"] == json!(true);
        let usable = |jwk: &&Value| {
            jwk["kty"] == "EC" && jwk["crv"] == "P-256" && jwk.get("alg").is_none_or(|alg| alg == ALG) && jwk.get("use").is_none_or(|r#use| r#use == "enc")
        };
        let jwk = request.pointer("/jwks/keys").and_then(Value::as_array).and_then(|keys| keys.iter().find(usable));
        let (Some(jwk), Some(enc)) = (jwk, pick_enc(request)) else {
            return if insists(request) || insists(response) {
                Err(problem("the issuer insists on encryption, but not of a kind this wallet has (ECDH-ES with P-256, and AES-GCM)"))
            } else {
                Ok(None)
            };
        };
        let response_enc = pick_enc(response).filter(|_| strings(response.get("alg_values_supported")).iter().any(|alg| alg == ALG));
        if response_enc.is_none() && insists(response) {
            return Err(problem("the issuer insists on encrypting its answers, but not in a way this wallet can read (ECDH-ES and AES-GCM)"));
        }
        Ok(Some(Self { jwk: jwk.clone(), enc, response_enc }))
    }

    /// A request, encrypted, and how to read the answer to it.
    pub fn seal(&self, mut request: Value) -> Result<(Body, Reply)> {
        let reply = self.response_enc.as_ref().map(|enc| ReplyKey { key: P256KeyPair::generate(), kid: uuid::Uuid::new_v4().to_string(), enc: enc.clone() });
        if let Some(ReplyKey { key, kid, enc }) = &reply {
            let mut jwk = key.public().to_jwk();
            for (name, value) in [("kid", kid.as_str()), ("use", "enc"), ("alg", ALG)] {
                jwk[name] = json!(value);
            }
            request["credential_response_encryption"] = json!({ "jwk": jwk, "enc": enc });
        }
        let header: Map<String, Value> = self.jwk.get("kid").map(|kid| ("kid".to_string(), kid.clone())).into_iter().collect();
        let sealed = jwe::ecdh_es_compact(&serde_json::to_vec(&request).unwrap(), &self.jwk, &self.enc, &header)?;
        Ok((Body::Jwt(sealed), Reply(reply)))
    }
}

/// How to read the answer to a request.
pub(super) struct Reply(Option<ReplyKey>);

struct ReplyKey {
    key: P256KeyPair,
    kid: String,
    enc: String,
}

impl Reply {
    pub const PLAIN: Reply = Reply(None);

    /// The answer, decrypted if we asked for that. (Answers that refuse aren't encrypted: they don't come here.)
    pub fn open(&self, answer: Value) -> Result<Value> {
        match (&self.0, &answer) {
            (None, Value::String(_)) => Err(problem("the issuer encrypted its answer, which this wallet didn't ask for")),
            (None, _) => Ok(answer),
            (Some(reply), Value::String(jwe)) => reply.decrypt(jwe.trim()),
            (Some(_), _) => Err(problem("the issuer didn't encrypt its answer, as this wallet asked")),
        }
    }
}

impl ReplyKey {
    fn decrypt(&self, jwe: &str) -> Result<Value> {
        let header: Map<String, Value> = jwe
            .split('.')
            .next()
            .and_then(|part| b64url_decode(part).ok())
            .and_then(|header| serde_json::from_slice(&header).ok())
            .ok_or_else(|| problem("the issuer's encrypted answer is malformed"))?;
        if header.contains_key("zip") || header.contains_key("crit") {
            return Err(problem("the issuer's encrypted answer has a zip or crit header, which this wallet doesn't take"));
        }
        if header.get("enc") != Some(&json!(self.enc)) || header.get("kid").is_some_and(|kid| kid != &json!(self.kid)) {
            return Err(problem("the issuer didn't encrypt its answer as this wallet asked"));
        }
        let answer = self.key.decrypt(jwe).map_err(|_| problem("the issuer's encrypted answer doesn't decrypt"))?;
        serde_json::from_slice(&answer).map_err(|_| problem("the issuer's encrypted answer is not JSON"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(required: bool) -> (P256KeyPair, Value) {
        let key = P256KeyPair::generate();
        let mut jwk = key.public().to_jwk();
        (jwk["kid"], jwk["alg"], jwk["use"]) = (json!("theirs"), json!(ALG), json!("enc"));
        let other = json!({ "kty": "OKP", "crv": "X25519", "x": "", "alg": ALG });
        let metadata = json!({
            "credential_request_encryption": { "jwks": { "keys": [other, jwk] }, "enc_values_supported": ENCS, "encryption_required": required },
            "credential_response_encryption": { "alg_values_supported": [ALG], "enc_values_supported": ["A128GCM"], "encryption_required": required },
        });
        (key, metadata)
    }

    #[test]
    fn encryption_is_used_when_the_issuer_has_it() {
        assert_eq!(Encryption::from_metadata(&json!({})).unwrap(), None);
        let (theirs, metadata) = metadata(false);
        let encryption = Encryption::from_metadata(&metadata).unwrap().unwrap();
        let (Body::Jwt(sealed), reply) = encryption.seal(json!({ "proofs": 1 })).unwrap() else { panic!("not encrypted") };
        let request: Value = serde_json::from_slice(&theirs.decrypt(&sealed).unwrap()).unwrap();
        assert_eq!((&request["proofs"], &request["credential_response_encryption"]["enc"]), (&json!(1), &json!("A128GCM")));
        let ours = &request["credential_response_encryption"]["jwk"];
        assert!(ours.get("d").is_none());

        let answer = |to: &Value, enc: &str, header: Value| {
            Value::String(jwe::ecdh_es_compact(br#"{"credentials":[]}"#, to, enc, header.as_object().unwrap()).unwrap())
        };
        assert_eq!(reply.open(answer(ours, "A128GCM", json!({ "kid": ours["kid"] }))).unwrap(), json!({ "credentials": [] }));
        assert!(reply.open(json!({ "credentials": [] })).is_err(), "in the clear");
        assert!(reply.open(answer(ours, "A256GCM", json!({}))).is_err(), "another enc");
        assert!(reply.open(answer(ours, "A128GCM", json!({ "kid": "x" }))).is_err(), "another kid");
        assert!(reply.open(answer(ours, "A128GCM", json!({ "zip": "DEF" }))).is_err(), "zip");
        assert!(reply.open(answer(&theirs.public().to_jwk(), "A128GCM", json!({}))).is_err(), "another key");
        assert!(reply.open(json!("nonsense")).is_err());
        assert!(Reply::PLAIN.open(json!("a.b.c.d.e")).is_err());
    }

    #[test]
    fn issuers_that_insist_on_what_we_cannot_do_are_refused() {
        let (_, whole) = metadata(true);
        assert!(Encryption::from_metadata(&whole).unwrap().is_some());
        for (path, value) in [
            ("/credential_request_encryption", json!(null)),
            ("/credential_request_encryption/enc_values_supported", json!(["A256CBC-HS512"])),
            ("/credential_request_encryption/jwks/keys/1/alg", json!("ECDH-ES+A256KW")),
            ("/credential_response_encryption/alg_values_supported", json!(["RSA-OAEP-256"])),
        ] {
            let mut changed = whole.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(Encryption::from_metadata(&changed).is_err(), "{path}");
        }
        // Answers in the clear, to requests that aren't
        let (_, mut lax) = metadata(false);
        lax["credential_response_encryption"] = json!(null);
        assert_eq!(Encryption::from_metadata(&lax).unwrap().unwrap().response_enc, None);
    }
}
