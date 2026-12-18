//! ES256 holder profile for ISO mdoc over OpenID4VC.
use crate::{
    error::{invalid, malformed, Result},
    path::{ClaimPath, PathElement::Key},
    status::{cose::Sign1, StatusReference},
    x509::{verify_chain, Certificate},
};
use ciborium::Value as C;
use owt_didcomm::{
    encoding::{b64url_decode, b64url_encode},
    PublicKey, SigningKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedMdoc {
    pub compact: String,
    pub doc_type: String,
    pub issuer: String,
    pub issuer_x5c: Vec<String>,
    pub claims: Map<String, Value>,
    pub status: Option<StatusReference>,
    pub valid_from: u64,
    pub valid_until: u64,
}
fn bad() -> crate::error::Error {
    malformed("invalid mdoc CBOR or missing field")
}
fn encode(v: &C) -> Vec<u8> {
    let mut b = vec![];
    ciborium::into_writer(v, &mut b).expect("CBOR value");
    b
}
fn decode(mut b: &[u8]) -> Result<C> {
    let v = ciborium::de::from_reader_with_recursion_limit(&mut b, 32).map_err(|_| bad())?;
    if !b.is_empty() {
        return Err(bad());
    }
    Ok(v)
}
fn tagged(c: C) -> C {
    C::Tag(24, Box::new(C::Bytes(encode(&c))))
}
fn inner(c: &C) -> Result<C> {
    match c {
        C::Tag(24, v) => decode(v.as_bytes().ok_or_else(bad)?),
        _ => Err(bad()),
    }
}
fn map(c: &C) -> Result<&[(C, C)]> {
    let m = c.as_map().ok_or_else(bad)?;
    let mut seen = std::collections::HashSet::new();
    if m.iter().any(|(k, _)| !seen.insert(encode(k))) {
        return Err(bad());
    }
    Ok(m)
}
fn get(c: &C, k: impl Into<C>) -> Result<&C> {
    let k = k.into();
    map(c)?
        .iter()
        .find(|(a, _)| *a == k)
        .map(|(_, v)| v)
        .ok_or_else(bad)
}
fn text(c: &C) -> Result<&str> {
    c.as_text().filter(|v| !v.is_empty()).ok_or_else(bad)
}
fn uint(c: &C) -> Result<u64> {
    c.as_integer()
        .and_then(|i| u64::try_from(i).ok())
        .ok_or_else(bad)
}
fn date(c: &C) -> Result<u64> {
    let C::Tag(0, v) = c else { return Err(bad()) };
    let s = text(v)?;
    if !s.is_ascii() {
        return Err(bad());
    }
    crate::time::parse_datetime(s)
        .and_then(|i| i.try_into().ok())
        .ok_or_else(bad)
}
fn claim(c: &C) -> Result<Value> {
    Ok(match c {
        C::Tag(0 | 1004, v) => json!(text(v)?),
        C::Bytes(b) => json!(b64url_encode(b)),
        C::Map(_) => Value::Object(
            map(c)?
                .iter()
                .map(|(k, v)| Ok((text(k)?.to_owned(), claim(v)?)))
                .collect::<Result<_>>()?,
        ),
        C::Array(a) => Value::Array(a.iter().map(claim).collect::<Result<_>>()?),
        C::Integer(i) => json!(i64::try_from(*i).map_err(|_| bad())?),
        C::Bool(v) => json!(v),
        C::Text(s) => json!(s),
        C::Null => Value::Null,
        _ => return Err(bad()),
    })
}
fn obj<const N: usize>(items: [(&str, C); N]) -> C {
    C::Map(items.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

// Validate the encoded IssuerSignedItemBytes before using any element in a preview.
fn verified_claims(issued: &C, mso: &C) -> Result<Map<String, Value>> {
    let mut claims = Map::new();
    for (namespace, items) in map(get(issued, "nameSpaces")?)? {
        let hashes = map(get(get(mso, "valueDigests")?, namespace.clone())?)?
            .iter()
            .map(|(id, digest)| Ok((uint(id)?, digest.as_bytes().ok_or_else(bad)?)))
            .collect::<Result<std::collections::HashMap<_, _>>>()?;
        let mut fields = Map::new();
        let mut ids = std::collections::HashSet::new();
        for item in items.as_array().ok_or_else(bad)? {
            let data = inner(item)?;
            let id = uint(get(&data, "digestID")?)?;
            if !ids.insert(id)
                || get(&data, "random")?.as_bytes().ok_or_else(bad)?.len() < 16
                || hashes.get(&id).ok_or_else(bad)?.as_slice() != &Sha256::digest(encode(item))[..]
            {
                return Err(invalid("invalid mdoc item digest"));
            }
            if fields
                .insert(
                    text(get(&data, "elementIdentifier")?)?.into(),
                    claim(get(&data, "elementValue")?)?,
                )
                .is_some()
            {
                return Err(bad());
            }
        }
        claims.insert(text(namespace)?.into(), Value::Object(fields));
    }
    Ok(claims)
}

impl VerifiedMdoc {
    pub fn verify(
        compact: &str,
        expected: &str,
        key: &PublicKey,
        anchors: &[Certificate],
        now: u64,
    ) -> Result<Self> {
        if compact.len() > 4_000_000 {
            return Err(bad());
        }
        let issued = decode(&b64url_decode(compact).map_err(|_| bad())?)?;
        let auth = get(&issued, "issuerAuth")?;
        let parts = match auth {
            C::Tag(18, v) => v.as_array(),
            v => v.as_array(),
        }
        .ok_or_else(bad)?;
        let [C::Bytes(headers), unprotected, C::Bytes(payload), _] = parts.as_slice() else {
            return Err(bad());
        };
        let protected = decode(headers)?;
        if get(&protected, 1)? != &C::from(-7)
            || get(&protected, 2).is_ok()
            || map(unprotected)?
                .iter()
                .any(|(k, _)| get(&protected, k.clone()).is_ok())
        {
            return Err(bad());
        }
        let sign = Sign1::parse(&encode(auth))?;
        let leaf = sign.x5chain.first().ok_or_else(bad)?;
        verify_chain(&sign.x5chain, anchors, now)?;
        let eku = leaf.extended_key_usages();
        if leaf.is_ca() || !leaf.may_sign() || !eku.iter().any(|s| s == "1.0.18013.5.1.2") {
            return Err(invalid("invalid mdoc signing certificate"));
        }
        sign.verify(&leaf.public_key()?)
            .map_err(|_| invalid("invalid mdoc signature"))?;
        let mso = inner(&decode(payload)?)?;
        if text(get(&mso, "version")?)? != "1.0"
            || text(get(&mso, "digestAlgorithm")?)? != "SHA-256"
            || text(get(&mso, "docType")?)? != expected
        {
            return Err(invalid("unexpected mdoc type, version or digest algorithm"));
        }
        let validity = get(&mso, "validityInfo")?;
        let valid_from = date(get(validity, "validFrom")?)?;
        let valid_until = date(get(validity, "validUntil")?)?;
        if date(get(validity, "signed")?)? > valid_from || now < valid_from || now >= valid_until {
            return Err(invalid("mdoc outside validity period"));
        }
        let device = get(get(&mso, "deviceKeyInfo")?, "deviceKey")?;
        let jwk = key.to_jwk();
        if uint(get(device, 1)?)? != 2
            || uint(get(device, -1)?)? != 1
            || jwk["crv"] != "P-256"
            || get(device, -4).is_ok()
        {
            return Err(bad());
        }
        for (label, name) in [(-2, "x"), (-3, "y")] {
            if jwk[name] != b64url_encode(get(device, label)?.as_bytes().ok_or_else(bad)?) {
                return Err(invalid("mdoc bound to another device"));
            }
        }
        let claims = verified_claims(&issued, &mso)?;
        let status = if let Ok(s) = get(&mso, "status") {
            let l = get(s, "status_list")?;
            Some(StatusReference::Token {
                uri: text(get(l, "uri")?)?.into(),
                index: uint(get(l, "idx")?)?,
            })
        } else {
            None
        };
        Ok(Self {
            compact: compact.into(),
            doc_type: expected.into(),
            issuer: leaf.subject(),
            issuer_x5c: sign.x5chain.iter().map(Certificate::to_base64).collect(),
            claims,
            status,
            valid_from,
            valid_until,
        })
    }

    pub fn present(
        &self,
        key: &SigningKey,
        paths: &[ClaimPath],
        client: &str,
        nonce: &str,
        uri: &str,
        encryption: Option<&Value>,
    ) -> Result<String> {
        let issued = decode(&b64url_decode(&self.compact).map_err(|_| bad())?)?;
        let mut spaces = vec![];
        for (ns, items) in map(get(&issued, "nameSpaces")?)? {
            let mut selected = vec![];
            for item in items.as_array().ok_or_else(bad)? {
                let data = inner(item)?;
                if paths.contains(&vec![
                    Key(text(ns)?.into()),
                    Key(text(get(&data, "elementIdentifier")?)?.into()),
                ]) {
                    selected.push(item.clone())
                }
            }
            if !selected.is_empty() {
                spaces.push((ns.clone(), C::Array(selected)))
            }
        }
        let issuer = obj([
            ("nameSpaces", C::Map(spaces)),
            ("issuerAuth", get(&issued, "issuerAuth")?.clone()),
        ]);
        // OpenID4VP 1.0 B.2.6.1 binds the response encryption key when present.
        let thumb = match encryption {
            None => C::Null,
            Some(j) => {
                let canonical = json!({"crv":j["crv"],"kty":j["kty"],"x":j["x"],"y":j["y"]});
                C::Bytes(Sha256::digest(canonical.to_string()).to_vec())
            }
        };
        let info = C::Array(vec![client.into(), nonce.into(), thumb, uri.into()]);
        let transcript = C::Array(vec![
            C::Null,
            C::Null,
            C::Array(vec![
                "OpenID4VPHandover".into(),
                C::Bytes(Sha256::digest(encode(&info)).to_vec()),
            ]),
        ]);
        let empty = tagged(C::Map(vec![]));
        let auth = tagged(C::Array(vec![
            "DeviceAuthentication".into(),
            transcript,
            self.doc_type.clone().into(),
            empty.clone(),
        ]));
        let protected = C::Bytes(encode(&C::Map(vec![(1.into(), (-7).into())])));
        let structure = C::Array(vec![
            "Signature1".into(),
            protected.clone(),
            C::Bytes(vec![]),
            C::Bytes(encode(&auth)),
        ]);
        let signature = C::Array(vec![
            protected,
            C::Map(vec![]),
            C::Null,
            C::Bytes(key.sign(&encode(&structure))),
        ]);
        let device = obj([
            ("nameSpaces", empty),
            ("deviceAuth", obj([("deviceSignature", signature)])),
        ]);
        let doc = obj([
            ("docType", self.doc_type.clone().into()),
            ("issuerSigned", issuer),
            ("deviceSigned", device),
        ]);
        Ok(b64url_encode(encode(&obj([
            ("version", "1.0".into()),
            ("documents", C::Array(vec![doc])),
            ("status", 0.into()),
        ]))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_item_digest_covers_value_and_encoding() {
        let item = |name: &str| {
            tagged(obj([
                ("digestID", 0.into()),
                ("random", C::Bytes(vec![7; 16])),
                ("elementIdentifier", "given_name".into()),
                ("elementValue", name.into()),
            ]))
        };
        let original = item("Ann");
        let digest = C::Bytes(Sha256::digest(encode(&original)).to_vec());
        let mso = obj([(
            "valueDigests",
            obj([("ns", C::Map(vec![(0.into(), digest)]))]),
        )]);
        let verify =
            |items| verified_claims(&obj([("nameSpaces", obj([("ns", C::Array(items))]))]), &mso);
        assert_eq!(
            verify(vec![original.clone()]).unwrap()["ns"]["given_name"],
            "Ann"
        );
        assert!(verify(vec![item("Eve")]).is_err());
        assert!(verify(vec![original.clone(), original]).is_err());
    }

    #[test]
    fn rejects_ambiguous_cbor() {
        assert!(decode(&[0xa0, 0xa0]).is_err());
        assert!(map(&obj([("status", C::Null), ("status", C::Null)])).is_err());
        assert!(inner(&C::Bytes(vec![0xa0])).is_err());
        assert!(decode(&[0x81; 100]).is_err());
    }

    #[test]
    fn requires_exact_doctype_and_element_paths() {
        use crate::dcql::{Candidate, DcqlQuery};
        let claims = json!({"ns":{"address":{"city":"Ottawa"}}});
        let candidate = Candidate {
            id: "one",
            format: "mso_mdoc",
            vct: "pid",
            claims: &claims,
            holder_bound: true,
        };
        let matches = |doc: &str, path: Value| {
            let query = DcqlQuery::parse(&json!({"credentials":[{"id":"pid","format":"mso_mdoc",
                "meta":{"doctype_value":doc},"claims":[{"path":path}]}]}))
            .unwrap();
            query
                .select(std::slice::from_ref(&candidate), &Default::default())
                .is_ok()
        };
        assert!(matches("pid", json!(["ns", "address"])));
        assert!(!matches("mdl", json!(["ns", "address"])));
        assert!(!matches("pid", json!(["ns"])));
        assert!(!matches("pid", json!(["ns", "address", "city"])));
    }
}
