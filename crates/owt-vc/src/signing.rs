//! Signing in two steps, for keys that aren't here: what is to be signed ([`Unsigned::bytes`]), and what a signature
//! over it makes ([`Unsigned::finish`]). In between, a key management service may be asked over the network.

use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::SigningKey;
use serde_json::{json, Map, Value};

use crate::error::Result;

type Finish<T> = Box<dyn FnOnce(&[u8]) -> T + Send>;

/// A document that lacks only its signature.
pub struct Unsigned<T> {
    bytes: Vec<u8>,
    finish: Finish<T>,
}

impl<T: 'static> Unsigned<T> {
    pub(crate) fn new(bytes: Vec<u8>, finish: impl FnOnce(&[u8]) -> T + Send + 'static) -> Self {
        Self { bytes, finish: Box::new(finish) }
    }

    /// What to sign, with the algorithm it was prepared for: the message, not its hash.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The signed document. ECDSA signatures are `r ‖ s`. The signature isn't checked here.
    pub fn finish(self, signature: &[u8]) -> T {
        (self.finish)(signature)
    }

    /// Both steps, with a key that is here.
    pub fn sign(self, key: &SigningKey) -> T {
        let signature = key.sign(&self.bytes);
        self.finish(&signature)
    }

    pub fn map<U: 'static>(self, then: impl FnOnce(T) -> U + Send + 'static) -> Unsigned<U> {
        let finish = self.finish;
        Unsigned { bytes: self.bytes, finish: Box::new(move |signature| then(finish(signature))) }
    }
}

/// A compact JWT to be signed with `alg` (EdDSA or ES256), which is added to what `header` says (`typ`, and `kid` or
/// `x5c`).
pub fn jwt(header: &Map<String, Value>, claims: &Value, alg: &str) -> Result<Unsigned<String>> {
    let mut header = header.clone();
    header.insert("alg".into(), json!(alg));
    let input = format!("{}.{}", b64url_encode(serde_json::to_vec(&header)?), b64url_encode(serde_json::to_vec(claims)?));
    Ok(Unsigned::new(input.clone().into_bytes(), move |signature| format!("{input}.{}", b64url_encode(signature))))
}
