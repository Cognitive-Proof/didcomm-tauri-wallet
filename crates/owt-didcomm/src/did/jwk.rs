//! did:jwk: a DID that is its key, as a JWK. The keys are those of did:key.

use serde_json::Value;

use super::{DidDoc, VerificationMethod};
use crate::encoding::b64url_decode;
use crate::error::{Error, Result};
use crate::keys::PublicKey;

pub fn resolve_did_jwk(did: &str) -> Result<DidDoc> {
    let bad = |reason: String| Error::DidResolution { did: did.into(), reason };
    let encoded = did.strip_prefix("did:jwk:").ok_or_else(|| bad("not a did:jwk".into()))?;
    let jwk: Value = serde_json::from_slice(&b64url_decode(encoded)?).map_err(|e| bad(format!("not a JWK: {e}")))?;
    let key = PublicKey::from_jwk(&jwk)?;
    let use_ = jwk.get("use").and_then(Value::as_str);
    let id = format!("{did}#0");
    let mut doc = DidDoc { id: did.to_string(), ..Default::default() };
    match &key {
        PublicKey::X25519(_) if use_ != Some("sig") => doc.key_agreement.push(id.clone()),
        PublicKey::Ed25519(_) | PublicKey::P256(_) if use_ != Some("enc") => {
            doc.authentication.push(id.clone());
            doc.assertion_method.push(id.clone());
        }
        _ => return Err(bad("the key can't do what it is said to be for".into())),
    }
    doc.verification_methods.push(VerificationMethod { id, key });
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::encoding::b64url_encode;
    use crate::keys::{Ed25519KeyPair, P256KeyPair, X25519KeyPair};

    fn did(jwk: &Value) -> String {
        format!("did:jwk:{}", b64url_encode(jwk.to_string()))
    }

    #[test]
    fn resolves_the_specs_example() {
        let did = "did:jwk:eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6ImFjYklRaXVNczNpOF91c3pFakoydHBUdFJNNEVVM3l6OTFQSDZDZEgyVjAiLCJ5IjoiX0tjeUxqOXZXTXB0bm1LdG00NkdxRHo4d2Y3NEk1TEtncmwyR3pIM25TRSJ9";
        let doc = super::super::resolve_local(&format!("{did}#0")).unwrap();
        assert_eq!(doc.id, did);
        let key = &doc.assertion_key(&format!("{did}#0")).unwrap().key;
        assert_eq!(key.to_jwk()["x"], "acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0");
        assert!(doc.key_agreement.is_empty());
    }

    #[test]
    fn a_key_is_for_what_it_says() {
        let (p256, ed) = (P256KeyPair::generate().public(), Ed25519KeyPair::generate().public());
        for key in [&p256, &ed] {
            let mut jwk = key.to_jwk();
            let doc = resolve_did_jwk(&did(&jwk)).unwrap();
            assert_eq!(&doc.authentication_key(&format!("{}#0", doc.id)).unwrap().key, key);
            jwk["use"] = json!("enc");
            assert!(resolve_did_jwk(&did(&jwk)).is_err());
        }
        let x = X25519KeyPair::generate().public();
        let doc = resolve_did_jwk(&did(&x.to_jwk())).unwrap();
        assert!(doc.assertion_method.is_empty() && doc.x25519_key_agreements().len() == 1);
        for bad in ["did:jwk:", "did:jwk:e30", "did:jwk:!!", "did:key:z6Mk"] {
            assert!(resolve_did_jwk(bad).is_err(), "{bad}");
        }
    }
}
