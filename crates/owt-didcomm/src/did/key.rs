//! did:key for Ed25519 (with its derived X25519 key agreement key), X25519 and P-256 keys.

use super::{DidDoc, VerificationMethod};
use crate::error::{Error, Result};
use crate::keys::PublicKey;

pub fn did_key(key: &PublicKey) -> String {
    format!("did:key:{}", key.to_multibase())
}

/// The DID URL of the key of a did:key (`did:key:z…#z…`).
pub fn did_key_url(key: &PublicKey) -> String {
    let mb = key.to_multibase();
    format!("did:key:{mb}#{mb}")
}

pub fn resolve_did_key(did: &str) -> Result<DidDoc> {
    let mb = did
        .strip_prefix("did:key:")
        .ok_or_else(|| Error::DidResolution { did: did.into(), reason: "not a did:key".into() })?;
    let key = PublicKey::from_multibase(mb)?;
    let mut doc = DidDoc { id: did.to_string(), ..Default::default() };
    let id = format!("{did}#{mb}");
    match &key {
        PublicKey::Ed25519(_) => {
            let x = key.ed25519_to_x25519()?;
            let x_id = format!("{did}#{}", x.to_multibase());
            doc.authentication.push(id.clone());
            doc.assertion_method.push(id.clone());
            doc.key_agreement.push(x_id.clone());
            doc.verification_methods.push(VerificationMethod { id, key });
            doc.verification_methods.push(VerificationMethod { id: x_id, key: x });
        }
        PublicKey::X25519(_) => {
            doc.key_agreement.push(id.clone());
            doc.verification_methods.push(VerificationMethod { id, key });
        }
        PublicKey::P256(_) => {
            doc.authentication.push(id.clone());
            doc.assertion_method.push(id.clone());
            doc.verification_methods.push(VerificationMethod { id, key });
        }
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Ed25519KeyPair, X25519KeyPair};

    #[test]
    fn x25519_did_key() {
        let k = X25519KeyPair::generate().public();
        let doc = resolve_did_key(&did_key(&k)).unwrap();
        assert_eq!(doc.key_agreement_key(&did_key_url(&k)).unwrap().key, k);
    }

    #[test]
    fn ed25519_did_key_has_agreement_key() {
        let k = Ed25519KeyPair::generate().public();
        let doc = resolve_did_key(&did_key(&k)).unwrap();
        assert_eq!(doc.x25519_key_agreements().len(), 1);
        assert_eq!(doc.authentication_key(&did_key_url(&k)).unwrap().key, k);
    }
}
