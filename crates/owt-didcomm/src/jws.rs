//! DIDComm v2 signed messages (JWS JSON) and compact JWTs (`from_prior`), with EdDSA (Ed25519).

use serde_json::{json, Map, Value};

use crate::encoding::{b64url_decode, b64url_encode};
use crate::error::{malformed, Error, Result};
use crate::keys::{Ed25519KeyPair, PublicKey, SigningKey};

pub const SIGNED_MEDIA_TYPE: &str = "application/didcomm-signed+json";

/// Sign `payload` into a General JSON JWS with one signature.
pub fn sign(payload: &[u8], kid: &str, key: &Ed25519KeyPair) -> Result<Value> {
    let protected = json!({ "typ": SIGNED_MEDIA_TYPE, "alg": "EdDSA", "kid": kid });
    let protected_b64 = b64url_encode(serde_json::to_vec(&protected)?);
    let payload_b64 = b64url_encode(payload);
    let signature = key.sign(format!("{protected_b64}.{payload_b64}").as_bytes());
    Ok(json!({
        "payload": payload_b64,
        "signatures": [{ "protected": protected_b64, "signature": b64url_encode(signature), "header": { "kid": kid } }],
    }))
}

/// A parsed single-signer JWS (General or Flattened JSON serialization).
#[derive(Clone, Debug)]
pub struct Jws {
    payload_b64: String,
    protected_b64: String,
    pub protected: Map<String, Value>,
    signature: Vec<u8>,
    /// The signer's key id, from the protected or the unprotected header.
    pub kid: String,
}

impl Jws {
    pub fn looks_like(value: &Value) -> bool {
        value.get("payload").is_some() && (value.get("signatures").is_some() || value.get("signature").is_some())
    }

    pub fn parse(value: &Value) -> Result<Self> {
        let payload_b64 = value
            .get("payload")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("JWS without payload"))?
            .to_string();
        let sig = match value.get("signatures").and_then(Value::as_array) {
            Some(signatures) if signatures.len() == 1 => &signatures[0],
            Some(signatures) => {
                return Err(Error::Validation(format!("a signed message needs one signature, found {}", signatures.len())))
            }
            None => value,
        };
        let protected_b64 = sig
            .get("protected")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("JWS without protected header"))?
            .to_string();
        let protected: Map<String, Value> = serde_json::from_slice(&b64url_decode(&protected_b64)?)?;
        let signature = b64url_decode(
            sig.get("signature").and_then(Value::as_str).ok_or_else(|| malformed("JWS without signature"))?,
        )?;
        let kid = protected
            .get("kid")
            .or_else(|| sig.pointer("/header/kid"))
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("JWS without kid"))?
            .to_string();
        Ok(Self { payload_b64, protected_b64, protected, signature, kid })
    }

    pub fn alg(&self) -> Option<&str> {
        self.protected.get("alg").and_then(Value::as_str)
    }

    /// Verify the signature with the signer's key and return the payload.
    pub fn verify(&self, key: &PublicKey) -> Result<Vec<u8>> {
        if self.alg() != Some("EdDSA") {
            return Err(Error::Unsupported(format!("JWS alg {:?} (only EdDSA)", self.alg())));
        }
        if let Some(typ) = self.protected.get("typ").and_then(Value::as_str) {
            let typ = typ.to_ascii_lowercase();
            if typ != SIGNED_MEDIA_TYPE && typ != "application/jwm" && typ != "didcomm-signed+json" {
                return Err(Error::Validation(format!("JWS typ '{typ}'")));
            }
        }
        key.verify_ed25519(format!("{}.{}", self.protected_b64, self.payload_b64).as_bytes(), &self.signature)?;
        b64url_decode(&self.payload_b64)
    }
}

/// A compact JWT signed with EdDSA.
pub fn sign_jwt(claims: &Value, kid: &str, key: &Ed25519KeyPair) -> Result<String> {
    let header = json!({ "typ": "JWT", "alg": "EdDSA", "kid": kid });
    let input = format!("{}.{}", b64url_encode(serde_json::to_vec(&header)?), b64url_encode(serde_json::to_vec(claims)?));
    let signature = key.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64url_encode(signature)))
}

/// A compact JWT signed by `key`, with `alg` and what `header` adds to it (`typ`, and `kid` or `x5c`).
pub fn sign_jwt_with(header: &Map<String, Value>, claims: &Value, key: &SigningKey) -> Result<String> {
    let mut header = header.clone();
    header.insert("alg".into(), json!(key.alg()));
    let input = format!("{}.{}", b64url_encode(serde_json::to_vec(&header)?), b64url_encode(serde_json::to_vec(claims)?));
    let signature = key.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64url_encode(signature)))
}

/// A compact JWT, before verification.
#[derive(Clone, Debug)]
pub struct Jwt {
    signing_input: String,
    pub header: Map<String, Value>,
    pub claims: Map<String, Value>,
    signature: Vec<u8>,
}

impl Jwt {
    pub fn parse(compact: &str) -> Result<Self> {
        let parts: Vec<&str> = compact.split('.').collect();
        let [h, c, s] = parts.as_slice() else {
            return Err(malformed("a compact JWT has three parts"));
        };
        Ok(Self {
            signing_input: format!("{h}.{c}"),
            header: serde_json::from_slice(&b64url_decode(h)?)?,
            claims: serde_json::from_slice(&b64url_decode(c)?)?,
            signature: b64url_decode(s)?,
        })
    }

    pub fn kid(&self) -> Option<&str> {
        self.header.get("kid").and_then(Value::as_str)
    }

    pub fn claim(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }

    /// Verify the signature with `key`: EdDSA with an Ed25519 key, ES256 with a P-256 key.
    pub fn verify(&self, key: &PublicKey) -> Result<()> {
        match self.header.get("alg").and_then(Value::as_str) {
            Some(alg @ ("EdDSA" | "Ed25519" | "ES256")) => key.verify(alg, self.signing_input.as_bytes(), &self.signature),
            other => Err(Error::Unsupported(format!("JWT alg {other:?} (EdDSA and ES256 only)"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jws_roundtrip() {
        let key = Ed25519KeyPair::generate();
        let jws = sign(b"{\"a\":1}", "did:example:alice#key-1", &key).unwrap();
        let parsed = Jws::parse(&jws).unwrap();
        assert_eq!(parsed.kid, "did:example:alice#key-1");
        assert_eq!(parsed.verify(&key.public()).unwrap(), b"{\"a\":1}");
        assert!(parsed.verify(&Ed25519KeyPair::generate().public()).is_err());
    }

    #[test]
    fn jwt_roundtrip() {
        let key = Ed25519KeyPair::generate();
        let jwt = sign_jwt(&json!({ "sub": "did:new", "iss": "did:old" }), "did:old#key-1", &key).unwrap();
        let parsed = Jwt::parse(&jwt).unwrap();
        parsed.verify(&key.public()).unwrap();
        assert_eq!(parsed.claim("sub"), Some("did:new"));
    }
}
