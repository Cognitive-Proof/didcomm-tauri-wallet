//! Key types: Ed25519 and P-256 (ES256) for signing, X25519 for key agreement, and their JWK and multibase forms.
//! DIDComm uses Ed25519 and X25519; P-256 is for OpenID4VC issuers, verifiers and holder keys that need it.

use ed25519_dalek::{Signer, Verifier};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::encoding::{
    b64url_decode, b64url_encode, multibase_decode, multibase_encode, multicodec_decode, multicodec_encode,
    MULTICODEC_ED25519_PUB, MULTICODEC_P256_PUB, MULTICODEC_X25519_PUB,
};
use crate::error::{crypto, malformed, Error, Result};

/// A public key that a DID document can hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519([u8; 32]),
    X25519([u8; 32]),
    /// A P-256 key, as its compressed SEC1 point.
    P256([u8; 33]),
}

impl PublicKey {
    /// The key's bytes: the raw key for Ed25519 and X25519, the compressed point for P-256.
    pub fn bytes(&self) -> &[u8] {
        match self {
            PublicKey::Ed25519(b) | PublicKey::X25519(b) => b,
            PublicKey::P256(b) => b,
        }
    }

    pub fn crv(&self) -> &'static str {
        match self {
            PublicKey::Ed25519(_) => "Ed25519",
            PublicKey::X25519(_) => "X25519",
            PublicKey::P256(_) => "P-256",
        }
    }

    /// The JWS algorithm this key signs with, if it signs.
    pub fn alg(&self) -> Option<&'static str> {
        match self {
            PublicKey::Ed25519(_) => Some("EdDSA"),
            PublicKey::P256(_) => Some("ES256"),
            PublicKey::X25519(_) => None,
        }
    }

    fn p256(&self) -> Result<p256::PublicKey> {
        let PublicKey::P256(b) = self else { return Err(Error::Unsupported(format!("a {} key is not P-256", self.crv()))) };
        p256::PublicKey::from_sec1_bytes(b).map_err(|_| crypto("not a P-256 point"))
    }

    pub fn to_jwk(&self) -> Value {
        match self {
            PublicKey::P256(_) => {
                use p256::elliptic_curve::sec1::ToEncodedPoint;
                let point = self.p256().expect("a P-256 key holds a valid point").to_encoded_point(false);
                json!({ "kty": "EC", "crv": "P-256", "x": b64url_encode(point.x().unwrap()), "y": b64url_encode(point.y().unwrap()) })
            }
            _ => json!({ "kty": "OKP", "crv": self.crv(), "x": b64url_encode(self.bytes()) }),
        }
    }

    /// A P-256 key from its SEC1 encoding (compressed or not).
    pub fn p256_from_sec1(bytes: &[u8]) -> Result<Self> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let key = p256::PublicKey::from_sec1_bytes(bytes).map_err(|_| crypto("not a P-256 point"))?;
        let compressed = key.to_encoded_point(true);
        Ok(PublicKey::P256(compressed.as_bytes().try_into().map_err(|_| crypto("not a P-256 point"))?))
    }

    pub fn from_jwk(jwk: &Value) -> Result<Self> {
        let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or_default();
        let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or_default();
        let x = jwk.get("x").and_then(Value::as_str).ok_or_else(|| malformed("JWK without x"))?;
        if kty == "EC" {
            if crv != "P-256" {
                return Err(Error::Unsupported(format!("JWK curve '{crv}'")));
            }
            let y = jwk.get("y").and_then(Value::as_str).ok_or_else(|| malformed("EC JWK without y"))?;
            let (x, y) = (b64url_decode(x)?, b64url_decode(y)?);
            if x.len() != 32 || y.len() != 32 {
                return Err(malformed("P-256 JWK coordinates are 32 bytes"));
            }
            return Self::p256_from_sec1(&[&[4u8][..], &x, &y].concat());
        }
        if kty != "OKP" {
            return Err(Error::Unsupported(format!("JWK kty '{kty}' (OKP and EC P-256 keys only)")));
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
            PublicKey::P256(_) => MULTICODEC_P256_PUB,
        };
        multibase_encode(multicodec_encode(code, self.bytes()))
    }

    pub fn from_multibase(value: &str) -> Result<Self> {
        let raw = multibase_decode(value)?;
        let (code, key) = multicodec_decode(&raw)?;
        match code {
            MULTICODEC_ED25519_PUB => Ok(PublicKey::Ed25519(to_32(key)?)),
            MULTICODEC_X25519_PUB => Ok(PublicKey::X25519(to_32(key)?)),
            MULTICODEC_P256_PUB => Self::p256_from_sec1(key),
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
            PublicKey::P256(_) => Err(Error::Unsupported("an X25519 key for a P-256 key".into())),
        }
    }

    /// Verify a JWS signature with this key: `EdDSA` (or `Ed25519`) for Ed25519, `ES256` (raw r‖s) for P-256.
    pub fn verify(&self, alg: &str, message: &[u8], signature: &[u8]) -> Result<()> {
        match (alg, self) {
            ("EdDSA" | "Ed25519", PublicKey::Ed25519(_)) => self.verify_ed25519(message, signature),
            ("ES256", PublicKey::P256(_)) => {
                use p256::ecdsa::signature::Verifier as _;
                let key = p256::ecdsa::VerifyingKey::from(self.p256()?);
                let signature = p256::ecdsa::Signature::from_slice(signature).map_err(|_| crypto("not an ES256 signature"))?;
                key.verify(message, &signature).map_err(|_| crypto("invalid ES256 signature"))
            }
            (alg, key) => Err(Error::Unsupported(format!("JWS alg {alg} with a {} key", key.crv()))),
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

/// A P-256 signing key (ES256). Serialized under its own field name, so it reads apart from an Ed25519 key.
#[derive(Clone, Serialize, Deserialize)]
pub struct P256KeyPair {
    #[serde(with = "secret_b64")]
    p256_secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for P256KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P256KeyPair").field("public", &self.public()).finish_non_exhaustive()
    }
}

impl P256KeyPair {
    pub fn generate() -> Self {
        let sk = p256::SecretKey::random(&mut OsRng);
        Self { p256_secret: Zeroizing::new(sk.to_bytes().into()) }
    }

    /// The key in a PKCS #8 PEM file (`BEGIN PRIVATE KEY`), such as goes with a certificate.
    pub fn from_pem(pem: &str) -> Result<Self> {
        use p256::pkcs8::DecodePrivateKey as _;
        // What is wrong with it is not told: it is a secret
        let sk = p256::SecretKey::from_pkcs8_pem(pem.trim()).map_err(|_| malformed("not a P-256 private key in PKCS #8 PEM"))?;
        Ok(Self { p256_secret: Zeroizing::new(sk.to_bytes().into()) })
    }

    fn signing_key(&self) -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_bytes(self.p256_secret.as_ref().into()).expect("a valid P-256 secret")
    }

    pub fn public(&self) -> PublicKey {
        let point = self.signing_key().verifying_key().to_encoded_point(true);
        PublicKey::P256(point.as_bytes().try_into().expect("a compressed P-256 point is 33 bytes"))
    }

    /// An ES256 signature: r‖s, 64 bytes.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        use p256::ecdsa::signature::Signer as _;
        let signature: p256::ecdsa::Signature = self.signing_key().sign(message);
        signature.to_bytes().into()
    }

    /// Decrypt a compact ECDH-ES JWE made to this key, as [`crate::jwe::ecdh_es_compact`] makes them.
    pub fn decrypt(&self, jwe: &str) -> Result<Vec<u8>> {
        let secret = p256::SecretKey::from_slice(self.p256_secret.as_ref()).expect("a valid P-256 secret");
        crate::jwe::ecdh_es_compact_decrypt(jwe, &secret)
    }
}

/// A key that signs JWTs: Ed25519 (`EdDSA`) or P-256 (`ES256`). Untagged, so an Ed25519 key saved before P-256
/// support reads as one.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SigningKey {
    Ed25519(Ed25519KeyPair),
    P256(P256KeyPair),
}

impl SigningKey {
    pub fn alg(&self) -> &'static str {
        match self {
            SigningKey::Ed25519(_) => "EdDSA",
            SigningKey::P256(_) => "ES256",
        }
    }

    /// The name of this key's algorithm for one who takes `listed`: `Ed25519` if they know that, which RFC 9864 has in
    /// place of `EdDSA`, else the usual name.
    pub fn alg_among(&self, listed: &[String]) -> &'static str {
        match self.alg() {
            "EdDSA" if listed.iter().any(|alg| alg == "Ed25519") => "Ed25519",
            usual => usual,
        }
    }

    /// Whether one who takes `listed` takes a signature by this key. An empty list is of one who didn't say.
    pub fn fits(&self, listed: &[String]) -> bool {
        listed.is_empty() || listed.iter().any(|alg| alg == self.alg() || alg == self.alg_among(listed))
    }

    pub fn public(&self) -> PublicKey {
        match self {
            SigningKey::Ed25519(k) => k.public(),
            SigningKey::P256(k) => k.public(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            SigningKey::Ed25519(k) => k.sign(message).to_vec(),
            SigningKey::P256(k) => k.sign(message).to_vec(),
        }
    }

    /// The Ed25519 key, for what only signs with Ed25519 (Linked Data Proofs, DIDComm).
    pub fn ed25519(&self) -> Option<&Ed25519KeyPair> {
        match self {
            SigningKey::Ed25519(k) => Some(k),
            SigningKey::P256(_) => None,
        }
    }
}

impl From<Ed25519KeyPair> for SigningKey {
    fn from(key: Ed25519KeyPair) -> Self {
        SigningKey::Ed25519(key)
    }
}

impl From<P256KeyPair> for SigningKey {
    fn from(key: P256KeyPair) -> Self {
        SigningKey::P256(key)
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

    #[test]
    fn p256_keys() {
        let key = P256KeyPair::generate();
        let public = key.public();
        assert_eq!(PublicKey::from_jwk(&public.to_jwk()).unwrap(), public);
        assert_eq!(PublicKey::from_multibase(&public.to_multibase()).unwrap(), public);
        assert!(public.to_multibase().starts_with("zDn"), "did:key P-256 keys start zDn");
        let signature = key.sign(b"msg");
        public.verify("ES256", b"msg", &signature).unwrap();
        assert!(public.verify("ES256", b"other", &signature).is_err());
        assert!(public.verify("EdDSA", b"msg", &signature).is_err());

        // Saved keys read back as the kind they are
        let ed: SigningKey = Ed25519KeyPair::generate().into();
        let p: SigningKey = key.into();
        for k in [ed, p] {
            let back: SigningKey = serde_json::from_value(serde_json::to_value(&k).unwrap()).unwrap();
            assert_eq!(back.public(), k.public());
            assert_eq!(back.alg(), k.alg());
        }
    }
}
