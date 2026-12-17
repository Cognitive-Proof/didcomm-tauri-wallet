//! Key types: Ed25519 for signing, X25519 for key agreement, and their JWK and multibase forms.

use ed25519_dalek::{Signer, Verifier};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::encoding::{
    b64url_decode, b64url_encode, multibase_decode, multibase_encode, multicodec_decode, multicodec_encode,
    MULTICODEC_ED25519_PUB, MULTICODEC_X25519_PUB,
};
use crate::error::{crypto, malformed, Error, Result};

/// A public key that a DID document can hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519([u8; 32]),
    X25519([u8; 32]),
}

impl PublicKey {
    pub fn bytes(&self) -> &[u8; 32] {
        match self {
            PublicKey::Ed25519(b) | PublicKey::X25519(b) => b,
        }
    }

    pub fn crv(&self) -> &'static str {
        match self {
            PublicKey::Ed25519(_) => "Ed25519",
            PublicKey::X25519(_) => "X25519",
        }
    }

    pub fn to_jwk(&self) -> Value {
        json!({ "kty": "OKP", "crv": self.crv(), "x": b64url_encode(self.bytes()) })
    }

    pub fn from_jwk(jwk: &Value) -> Result<Self> {
        let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or_default();
        let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or_default();
        let x = jwk.get("x").and_then(Value::as_str).ok_or_else(|| malformed("JWK without x"))?;
        if kty != "OKP" {
            return Err(Error::Unsupported(format!("JWK kty '{kty}' (only OKP keys are supported)")));
        }
        let bytes = to_32(&b64url_decode(x)?)?;
        match crv {
            "Ed25519" => Ok(PublicKey::Ed25519(bytes)),
            "X25519" => Ok(PublicKey::X25519(bytes)),
            other => Err(Error::Unsupported(format!("JWK curve '{other}'"))),
        }
    }

    /// Multibase of the multicodec-prefixed key, as in `did:key` and `Multikey`.
    pub fn to_multibase(&self) -> String {
        let code = match self {
            PublicKey::Ed25519(_) => MULTICODEC_ED25519_PUB,
            PublicKey::X25519(_) => MULTICODEC_X25519_PUB,
        };
        multibase_encode(multicodec_encode(code, self.bytes()))
    }

    pub fn from_multibase(value: &str) -> Result<Self> {
        let raw = multibase_decode(value)?;
        let (code, key) = multicodec_decode(&raw)?;
        match code {
            MULTICODEC_ED25519_PUB => Ok(PublicKey::Ed25519(to_32(key)?)),
            MULTICODEC_X25519_PUB => Ok(PublicKey::X25519(to_32(key)?)),
            other => Err(Error::Unsupported(format!("multicodec key type 0x{other:x}"))),
        }
    }

    /// The X25519 key of an Ed25519 key (birational map), as did:key derives its key agreement key.
    pub fn ed25519_to_x25519(&self) -> Result<PublicKey> {
        match self {
            PublicKey::Ed25519(b) => {
                let vk = ed25519_dalek::VerifyingKey::from_bytes(b).map_err(|e| crypto(e.to_string()))?;
                Ok(PublicKey::X25519(vk.to_montgomery().to_bytes()))
            }
            PublicKey::X25519(_) => Ok(self.clone()),
        }
    }

    pub fn verify_ed25519(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let PublicKey::Ed25519(b) = self else {
            return Err(Error::Unsupported("signature verification needs an Ed25519 key".into()));
        };
        let vk = ed25519_dalek::VerifyingKey::from_bytes(b).map_err(|e| crypto(e.to_string()))?;
        let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|e| crypto(e.to_string()))?;
        vk.verify(message, &sig).map_err(|_| crypto("invalid Ed25519 signature"))
    }
}

pub(crate) fn to_32(bytes: &[u8]) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| malformed(format!("expected a 32 byte key, got {} bytes", bytes.len())))
}

/// An Ed25519 signing key.
#[derive(Clone, Serialize, Deserialize)]
pub struct Ed25519KeyPair {
    #[serde(with = "secret_b64")]
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519KeyPair").field("public", &self.public()).finish_non_exhaustive()
    }
}

impl Ed25519KeyPair {
    pub fn generate() -> Self {
        let sk = ed25519_dalek::SigningKey::generate(&mut OsRng);
        Self { secret: Zeroizing::new(sk.to_bytes()) }
    }

    pub fn from_secret(secret: [u8; 32]) -> Self {
        Self { secret: Zeroizing::new(secret) }
    }

    fn signing_key(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&self.secret)
    }

    pub fn public(&self) -> PublicKey {
        PublicKey::Ed25519(self.signing_key().verifying_key().to_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key().sign(message).to_bytes()
    }
}

/// An X25519 key agreement key.
#[derive(Clone, Serialize, Deserialize)]
pub struct X25519KeyPair {
    #[serde(with = "secret_b64")]
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for X25519KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519KeyPair").field("public", &self.public()).finish_non_exhaustive()
    }
}

impl X25519KeyPair {
    pub fn generate() -> Self {
        let sk = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        Self { secret: Zeroizing::new(sk.to_bytes()) }
    }

    pub fn from_secret(secret: [u8; 32]) -> Self {
        Self { secret: Zeroizing::new(secret) }
    }

    pub fn public(&self) -> PublicKey {
        let sk = x25519_dalek::StaticSecret::from(*self.secret);
        PublicKey::X25519(x25519_dalek::PublicKey::from(&sk).to_bytes())
    }

    /// X25519 Diffie-Hellman. Rejects a low-order peer key, which gives an all-zero shared secret.
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<Zeroizing<[u8; 32]>> {
        let PublicKey::X25519(peer) = peer else {
            return Err(Error::Unsupported(format!("key agreement with a {} key", peer.crv())));
        };
        let sk = x25519_dalek::StaticSecret::from(*self.secret);
        let shared = sk.diffie_hellman(&x25519_dalek::PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(crypto("X25519 key agreement with a low-order key"));
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

mod secret_b64 {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    use crate::encoding::{b64url_decode, b64url_encode};

    pub fn serialize<S: Serializer>(secret: &Zeroizing<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64url_encode(secret.as_ref()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<[u8; 32]>, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        let bytes = Zeroizing::new(b64url_decode(&text).map_err(serde::de::Error::custom)?);
        let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| serde::de::Error::custom("expected 32 bytes"))?;
        Ok(Zeroizing::new(arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multibase_prefixes() {
        assert!(Ed25519KeyPair::generate().public().to_multibase().starts_with("z6Mk"));
        assert!(X25519KeyPair::generate().public().to_multibase().starts_with("z6LS"));
    }

    #[test]
    fn x25519_agrees() {
        let a = X25519KeyPair::generate();
        let b = X25519KeyPair::generate();
        assert_eq!(*a.diffie_hellman(&b.public()).unwrap(), *b.diffie_hellman(&a.public()).unwrap());
    }

    #[test]
    fn rejects_low_order_point() {
        let a = X25519KeyPair::generate();
        assert!(a.diffie_hellman(&PublicKey::X25519([0u8; 32])).is_err());
    }
}
