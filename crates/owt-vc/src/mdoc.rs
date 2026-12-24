//! ISO mdocs over OpenID4VC: verifying, presenting, and issuing them ([`prepare`]).
use crate::{
    error::{invalid, malformed, Result},
    path::{ClaimPath, PathElement::Key},
    signing::Unsigned,
    status::{cose::Sign1, StatusReference},
    transaction::{Transaction, SHA_256},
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

/// The mobile driving licence document type.
pub const MDL_DOCTYPE: &str = "org.iso.18013.5.1.mDL";
/// id-mdl-kp-mdlDS: the key purpose of an mDL document signer certificate (ISO 18013-5 B.1.4).
pub const MDL_DOCUMENT_SIGNER: &str = "1.0.18013.5.1.2";

/// What a device signs to agree to a transaction, in a namespace named as the transaction's type.
const TRANSACTION_HASH: &str = "transaction_data_hash";
const TRANSACTION_HASH_ALG: &str = "transaction_data_hash_alg";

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
/// The device key of an MSO (a COSE_Key, no private part): EC2 P-256 or OKP Ed25519.
fn device_key(cose: &C) -> Result<PublicKey> {
    if get(cose, -4).is_ok() {
        return Err(invalid("the mdoc's device key has a private part"));
    }
    let bytes = |label: i64| get(cose, label).and_then(|v| v.as_bytes().ok_or_else(bad));
    match (uint(get(cose, 1)?)?, uint(get(cose, -1)?)?) {
        // EC2, P-256: x and y, 32 bytes each
        (2, 1) => {
            let (x, y) = (bytes(-2)?, bytes(-3)?);
            if x.len() != 32 || y.len() != 32 {
                return Err(bad());
            }
            let point = [&[4u8][..], x, y].concat();
            Ok(PublicKey::p256_from_sec1(&point).map_err(|_| invalid("the mdoc's device key is not a P-256 point"))?)
        }
        // OKP, Ed25519
        (1, 6) => Ok(PublicKey::Ed25519(bytes(-2)?.as_slice().try_into().map_err(|_| bad())?)),
        (kty, crv) => Err(crate::error::Error::Unsupported(format!("an mdoc device key of COSE key type {kty}, curve {crv}"))),
    }
}

fn obj<const N: usize>(items: [(&str, C); N]) -> C {
    C::Map(items.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

// Validate the encoded IssuerSignedItemBytes before using any element in a preview.
fn verified_claims(issued: &C, mso: &C) -> Result<Map<String, Value>> {
    let mut claims = Map::new();
    // A document may be shown without any of its elements
    let Ok(namespaces) = get(issued, "nameSpaces") else { return Ok(claims) };
    for (namespace, items) in map(namespaces)? {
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

/// A device key as a COSE_Key.
fn cose_key(key: &PublicKey) -> Result<C> {
    let int = |i: i64| C::from(i);
    Ok(match key {
        PublicKey::P256(compressed) => {
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let point = p256::PublicKey::from_sec1_bytes(compressed).map_err(|_| invalid("not a P-256 key"))?.to_encoded_point(false);
            let (x, y) = (point.x().ok_or_else(bad)?, point.y().ok_or_else(bad)?);
            C::Map(vec![(int(1), int(2)), (int(-1), int(1)), (int(-2), C::Bytes(x.to_vec())), (int(-3), C::Bytes(y.to_vec()))])
        }
        PublicKey::Ed25519(x) => C::Map(vec![(int(1), int(1)), (int(-1), int(6)), (int(-2), C::Bytes(x.to_vec()))]),
        other => return Err(crate::error::Error::Unsupported(format!("a {} device key", other.crv()))),
    })
}

fn tdate(s: &str) -> C {
    C::Tag(0, Box::new(s.into()))
}

/// How the elements of a document that JSON has no type for are written: by name, at any depth.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElementTypes {
    /// Dates (`2001-02-03`), as `full-date`.
    pub full_dates: Vec<String>,
    /// Bytes, given in base64url.
    pub byte_strings: Vec<String>,
}

impl Default for ElementTypes {
    /// Those of the mobile driving licence and of the EU's person identification data.
    fn default() -> Self {
        let names = |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
        Self {
            full_dates: names(&["birth_date", "issue_date", "expiry_date", "issuance_date", "portrait_capture_date"]),
            byte_strings: names(&["portrait", "signature_usual_mark"]),
        }
    }
}

impl ElementTypes {
    fn element(&self, name: &str, value: &Value) -> Result<C> {
        let wrong = |what: &str| invalid(format!("{name} is not {what}"));
        Ok(match value {
            Value::String(date) if self.full_dates.iter().any(|n| n == name) => {
                crate::time::parse_datetime(&format!("{date}T00:00:00Z")).filter(|_| date.len() == 10).ok_or_else(|| wrong("a date"))?;
                C::Tag(1004, Box::new(date.as_str().into()))
            }
            Value::String(bytes) if self.byte_strings.iter().any(|n| n == name) => C::Bytes(b64url_decode(bytes).map_err(|_| wrong("in base64url"))?),
            Value::String(text) => text.as_str().into(),
            Value::Bool(value) => C::Bool(*value),
            Value::Number(number) => number.as_i64().ok_or_else(|| wrong("a whole number"))?.into(),
            Value::Array(items) => C::Array(items.iter().map(|item| self.element(name, item)).collect::<Result<_>>()?),
            Value::Object(fields) => C::Map(fields.iter().map(|(k, v)| Ok((k.as_str().into(), self.element(k, v)?))).collect::<Result<_>>()?),
            Value::Null => return Err(wrong("given")),
        })
    }
}

/// A document to issue.
#[derive(Clone, Copy, Debug)]
pub struct Document<'a> {
    pub doc_type: &'a str,
    /// Elements by namespace and name.
    pub claims: &'a Map<String, Value>,
    pub types: &'a ElementTypes,
    /// The holder's key: P-256 or Ed25519.
    pub device: &'a PublicKey,
    pub valid_from: u64,
    pub valid_until: u64,
    /// The URI of a Token Status List, and the document's index in it.
    pub status: Option<(&'a str, u32)>,
    /// The types of transaction ([`crate::transaction`]) that the holder may agree to with it.
    pub transaction_types: &'a [String],
}

/// The document (IssuerSigned, in base64url), to be signed with `alg` by the document signer whose certificate `chain`
/// begins with.
pub fn prepare(document: &Document<'_>, chain: &[Certificate], alg: &str) -> Result<Unsigned<String>> {
    use rand_core::RngCore;
    let mut namespaces = vec![];
    let mut digests = vec![];
    for (namespace, elements) in document.claims {
        let elements = elements.as_object().filter(|e| !e.is_empty()).ok_or_else(|| invalid(format!("the namespace {namespace} has no elements")))?;
        // In no telling order: what is not disclosed keeps its digest, and that its id
        let mut ids: Vec<u64> = (0..elements.len() as u64).collect();
        for i in (1..ids.len()).rev() {
            ids.swap(i, (rand_core::OsRng.next_u64() % (i as u64 + 1)) as usize);
        }
        let mut items = vec![];
        let mut hashes = vec![];
        for ((name, value), id) in elements.iter().zip(ids) {
            let mut random = vec![0; 32];
            rand_core::OsRng.fill_bytes(&mut random);
            let item = tagged(obj([
                ("digestID", id.into()),
                ("random", C::Bytes(random)),
                ("elementIdentifier", name.as_str().into()),
                ("elementValue", document.types.element(name, value)?),
            ]));
            hashes.push((id, C::Bytes(Sha256::digest(encode(&item)).to_vec())));
            items.push(item);
        }
        hashes.sort_by_key(|(id, _)| *id);
        digests.push((namespace.as_str().into(), C::Map(hashes.into_iter().map(|(id, hash)| (id.into(), hash)).collect())));
        namespaces.push((namespace.as_str().into(), C::Array(items)));
    }
    if namespaces.is_empty() {
        return Err(invalid("a document without elements"));
    }
    if let Some(taken) = document.transaction_types.iter().find(|t| document.claims.contains_key(*t)) {
        return Err(invalid(format!("the namespace {taken} is both the issuer's and of a type of transaction")));
    }
    let mut device = vec![("deviceKey".into(), cose_key(document.device)?)];
    if !document.transaction_types.is_empty() {
        // Only what it takes to agree: nothing else in these namespaces
        let elements = C::Array(vec![TRANSACTION_HASH.into(), TRANSACTION_HASH_ALG.into()]);
        let allowed = document.transaction_types.iter().map(|t| (t.as_str().into(), elements.clone())).collect();
        device.push(("keyAuthorizations".into(), obj([("dataElements", C::Map(allowed))])));
    }
    let time = |seconds: u64| tdate(&crate::time::format_datetime(seconds as i64));
    let mut mso = vec![
        ("version".into(), "1.0".into()),
        ("digestAlgorithm".into(), "SHA-256".into()),
        ("valueDigests".into(), C::Map(digests)),
        ("deviceKeyInfo".into(), C::Map(device)),
        ("docType".into(), document.doc_type.into()),
        (
            "validityInfo".into(),
            obj([("signed", time(document.valid_from)), ("validFrom", time(document.valid_from)), ("validUntil", time(document.valid_until))]),
        ),
    ];
    if let Some((uri, index)) = document.status {
        mso.push(("status".into(), obj([("status_list", obj([("idx", index.into()), ("uri", uri.into())]))])));
    }
    let payload = encode(&tagged(C::Map(mso)));
    let alg: i64 = match alg {
        "ES256" => -7,
        "EdDSA" => -8,
        other => return Err(crate::error::Error::Unsupported(format!("an mdoc signed with {other}"))),
    };
    let protected = encode(&C::Map(vec![(1.into(), alg.into())]));
    let x5chain = match chain {
        [] => return Err(invalid("a document signer without a certificate")),
        [one] => C::Bytes(one.der().to_vec()),
        many => C::Array(many.iter().map(|c| C::Bytes(c.der().to_vec())).collect()),
    };
    let to_sign = encode(&C::Array(vec!["Signature1".into(), C::Bytes(protected.clone()), C::Bytes(vec![]), C::Bytes(payload.clone())]));
    Ok(Unsigned::new(to_sign, move |signature| {
        let auth = C::Array(vec![C::Bytes(protected), C::Map(vec![(33.into(), x5chain)]), C::Bytes(payload), C::Bytes(signature.to_vec())]);
        b64url_encode(encode(&obj([("nameSpaces", C::Map(namespaces)), ("issuerAuth", auth)])))
    }))
}

/// What a device's signature is bound to over OpenID4VP: the verifier's client id, nonce and response URI, and the key
/// the response is encrypted to, if it is.
#[derive(Clone, Copy, Debug)]
pub struct Handover<'a> {
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub response_uri: &'a str,
    /// The verifier's P-256 JWK.
    pub encryption_key: Option<&'a Value>,
}

impl Handover<'_> {
    /// The session transcript (OpenID4VP 1.0, B.2.6.1).
    fn transcript(&self) -> C {
        let thumbprint = match self.encryption_key {
            None => C::Null,
            Some(j) => {
                let canonical = json!({"crv":j["crv"],"kty":j["kty"],"x":j["x"],"y":j["y"]});
                C::Bytes(Sha256::digest(canonical.to_string()).to_vec())
            }
        };
        let info = C::Array(vec![self.client_id.into(), self.nonce.into(), thumbprint, self.response_uri.into()]);
        C::Array(vec![
            C::Null,
            C::Null,
            C::Array(vec!["OpenID4VPHandover".into(), C::Bytes(Sha256::digest(encode(&info)).to_vec())]),
        ])
    }
}

/// What a device signs (COSE Sig_structure), for its signature with this protected header.
fn device_authentication(protected: Vec<u8>, transcript: C, doc_type: &str, namespaces: &C) -> Vec<u8> {
    let auth = tagged(C::Array(vec!["DeviceAuthentication".into(), transcript, doc_type.into(), namespaces.clone()]));
    encode(&C::Array(vec!["Signature1".into(), C::Bytes(protected), C::Bytes(vec![]), C::Bytes(encode(&auth))]))
}

/// The DeviceResponse a holder presents, with one document, before verification.
pub struct DeviceResponse {
    document: C,
    doc_type: String,
}

impl DeviceResponse {
    pub fn parse(compact: &str) -> Result<Self> {
        if compact.len() > 4_000_000 {
            return Err(bad());
        }
        let response = decode(&b64url_decode(compact).map_err(|_| bad())?)?;
        if text(get(&response, "version")?)? != "1.0" || uint(get(&response, "status")?)? != 0 || get(&response, "documentErrors").is_ok() {
            return Err(invalid("not a successful mdoc response"));
        }
        let [document] = get(&response, "documents")?.as_array().ok_or_else(bad)?.as_slice() else {
            return Err(invalid("an mdoc presentation holds one document"));
        };
        Ok(Self { doc_type: text(get(document, "docType")?)?.into(), document: document.clone() })
    }

    pub fn doc_type(&self) -> &str {
        &self.doc_type
    }

    /// The document signer's certificate chain, leaf first, as presented.
    pub fn issuer_chain(&self) -> Result<Vec<Certificate>> {
        Ok(Sign1::parse(&encode(get(get(&self.document, "issuerSigned")?, "issuerAuth")?))?.x5chain)
    }

    /// Verify the document as [`VerifiedMdoc::verify`] does, and that the device it was issued to signed this
    /// `handover`. Returns that device's key too, and the transactions it agreed to.
    pub fn verify(&self, handover: &Handover<'_>, anchors: &[Certificate], now: u64) -> Result<(VerifiedMdoc, PublicKey, Vec<Agreement>)> {
        let (verified, device) = VerifiedMdoc::verify_issued(get(&self.document, "issuerSigned")?, &self.doc_type, anchors, now)?;
        let signed = get(&self.document, "deviceSigned")?;
        let namespaces = get(signed, "nameSpaces")?;
        let agreements = agreements(&inner(namespaces)?, &verified)?;
        let signature = get(get(signed, "deviceAuth")?, "deviceSignature")
            .map_err(|_| crate::error::Error::Unsupported("an mdoc without a device signature".into()))?;
        let parts = match signature {
            C::Tag(18, v) => v.as_array(),
            v => v.as_array(),
        }
        .ok_or_else(bad)?;
        let [C::Bytes(protected), _, C::Null, C::Bytes(signature)] = parts.as_slice() else {
            return Err(bad());
        };
        let headers = decode(protected)?;
        if get(&headers, 2).is_ok() {
            return Err(bad());
        }
        let alg = match get(&headers, 1)?.as_integer().map(i128::from) {
            Some(-7 | -9) => "ES256",
            Some(-8 | -19) => "EdDSA",
            other => return Err(crate::error::Error::Unsupported(format!("mdoc device algorithm {other:?}"))),
        };
        let message = device_authentication(protected.clone(), handover.transcript(), &self.doc_type, namespaces);
        device.verify(alg, &message, signature).map_err(|_| invalid("the mdoc's device didn't sign this presentation"))?;
        Ok((verified, device, agreements))
    }
}

/// A transaction that a device agreed to: its type, and the hash of its entry ([`crate::transaction::hash`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agreement {
    pub r#type: String,
    pub hash: String,
}

/// What a device says itself, its issuer didn't: we take only that it agrees to transactions, of types that its issuer let
/// it agree to.
fn agreements(namespaces: &C, document: &VerifiedMdoc) -> Result<Vec<Agreement>> {
    let mut all = vec![];
    for (namespace, elements) in map(namespaces)? {
        let r#type = text(namespace)?;
        for (name, _) in map(elements)? {
            let name = text(name)?;
            if ![TRANSACTION_HASH, TRANSACTION_HASH_ALG].contains(&name) {
                return Err(crate::error::Error::Unsupported("elements signed by the device, not the issuer".into()));
            }
            if !document.may_sign(r#type, name)? {
                return Err(invalid("the mdoc's device signed what its issuer doesn't let it"));
            }
        }
        if get(elements, TRANSACTION_HASH_ALG).is_ok_and(|alg| alg.as_text() != Some(SHA_256)) {
            return Err(crate::error::Error::Unsupported("transaction data hashed by another algorithm than sha-256".into()));
        }
        let hash = get(elements, TRANSACTION_HASH)?.as_bytes().ok_or_else(bad)?;
        all.push(Agreement { r#type: r#type.into(), hash: b64url_encode(hash) });
    }
    Ok(all)
}

impl VerifiedMdoc {
    /// Verify a document as issued (IssuerSigned): of this type, to this device `key`, at `now`, by a document signer
    /// whose chain leads to one of `anchors`.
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
        let (verified, device) = Self::verify_issued(&issued, expected, anchors, now)?;
        if device != *key {
            return Err(invalid("mdoc bound to another device"));
        }
        Ok(Self { compact: compact.into(), ..verified })
    }

    /// As [`Self::verify`], for whatever device it was issued to: returns that device's key.
    fn verify_issued(issued: &C, expected: &str, anchors: &[Certificate], now: u64) -> Result<(Self, PublicKey)> {
        let auth = get(issued, "issuerAuth")?;
        let parts = match auth {
            C::Tag(18, v) => v.as_array(),
            v => v.as_array(),
        }
        .ok_or_else(bad)?;
        let [C::Bytes(headers), unprotected, C::Bytes(payload), _] = parts.as_slice() else {
            return Err(bad());
        };
        let protected = decode(headers)?;
        // The algorithm (ES256, ES384 or EdDSA: Sign1 refuses others) is protected; no critical headers
        if get(&protected, 1).is_err()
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
        // ISO 18013-5 asks for the mDL document signer key purpose on mDL certificates; other document types (PID,
        // for one) are signed under their own schemes' certificate profiles
        if leaf.is_ca() || !leaf.may_sign() {
            return Err(invalid(format!("the certificate of {} may not sign documents", leaf.subject())));
        }
        if expected == MDL_DOCTYPE && !leaf.extended_key_usages().iter().any(|s| s == MDL_DOCUMENT_SIGNER) {
            return Err(invalid(format!("the certificate of {} is not an mDL document signer certificate", leaf.subject())));
        }
        sign.verify_certificate(leaf)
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
        let device = device_key(get(get(&mso, "deviceKeyInfo")?, "deviceKey")?)?;
        let claims = verified_claims(issued, &mso)?;
        let status = if let Ok(s) = get(&mso, "status") {
            let l = get(s, "status_list").map_err(|_| crate::error::Error::Unsupported("an mdoc with a status that isn't in a status list".into()))?;
            Some(StatusReference::Token {
                uri: text(get(l, "uri")?)?.into(),
                index: uint(get(l, "idx")?)?,
            })
        } else {
            None
        };
        let verified = Self {
            compact: b64url_encode(encode(issued)),
            doc_type: expected.into(),
            issuer: leaf.subject(),
            issuer_x5c: sign.x5chain.iter().map(Certificate::to_base64).collect(),
            claims,
            status,
            valid_from,
            valid_until,
        };
        Ok((verified, device))
    }

    /// Whether its issuer lets the device sign this element itself (KeyAuthorizations, ISO/IEC 18013-5 9.1.2.4).
    fn may_sign(&self, namespace: &str, element: &str) -> Result<bool> {
        let issued = decode(&b64url_decode(&self.compact).map_err(|_| bad())?)?;
        let auth = match get(&issued, "issuerAuth")? {
            C::Tag(18, v) => v.as_array(),
            v => v.as_array(),
        }
        .ok_or_else(bad)?;
        let mso = inner(&decode(auth.get(2).and_then(C::as_bytes).ok_or_else(bad)?)?)?;
        let Ok(allowed) = get(get(&mso, "deviceKeyInfo")?, "keyAuthorizations") else { return Ok(false) };
        let has = |list: &C, name: &str| list.as_array().is_some_and(|list| list.iter().any(|one| one.as_text() == Some(name)));
        Ok(get(allowed, "nameSpaces").is_ok_and(|all| has(all, namespace))
            || get(allowed, "dataElements").and_then(|some| get(some, namespace)).is_ok_and(|elements| has(elements, element)))
    }

    /// Whether the holder can agree to this transaction with it: whether its issuer allows that.
    pub fn may_agree_to(&self, transaction: &Transaction) -> Result<bool> {
        Ok(self.may_sign(&transaction.r#type, TRANSACTION_HASH)?
            && (!crate::transaction::names_hash_alg(&transaction.encoded)? || self.may_sign(&transaction.r#type, TRANSACTION_HASH_ALG)?))
    }

    /// What the device signs to agree to these entries of transaction data. OpenID4VP leaves it to each type of transaction
    /// (B.2.1): this is how walt.id has it. A document can agree to one transaction of each type.
    fn agreeing_to(&self, transactions: &[String]) -> Result<C> {
        let mut namespaces: Vec<(C, C)> = vec![];
        for entry in transactions {
            let data = crate::transaction::decode(entry)?;
            let r#type = data["type"].as_str().ok_or_else(|| invalid("transaction data without a type"))?;
            if namespaces.iter().any(|(taken, _)| taken.as_text() == Some(r#type)) {
                return Err(invalid("two transactions of one type to agree to with an mdoc"));
            }
            let mut elements = vec![(TRANSACTION_HASH, C::Bytes(Sha256::digest(entry).to_vec()))];
            if crate::transaction::names_hash_alg(entry)? {
                elements.push((TRANSACTION_HASH_ALG, SHA_256.into()));
            }
            for (name, _) in &elements {
                if !self.may_sign(r#type, name)? {
                    return Err(invalid("the mdoc's issuer doesn't let it agree to this type of transaction"));
                }
            }
            namespaces.push((r#type.into(), C::Map(elements.into_iter().map(|(name, value)| (name.into(), value)).collect())));
        }
        Ok(C::Map(namespaces))
    }

    /// Show the elements at `paths` to the verifier of this `handover`, and agree to these entries of its transaction data.
    pub fn present(&self, key: &SigningKey, paths: &[ClaimPath], handover: &Handover<'_>, transactions: &[String]) -> Result<String> {
        Ok(self.prepare_presentation(key.alg(), paths, handover, transactions)?.sign(key))
    }

    /// [`Self::present`], for a device key that isn't here: `alg` is its algorithm.
    pub fn prepare_presentation(&self, alg: &str, paths: &[ClaimPath], handover: &Handover<'_>, transactions: &[String]) -> Result<Unsigned<String>> {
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
        let auth = ("issuerAuth", get(&issued, "issuerAuth")?.clone());
        // ISO/IEC 18013-5 has it with something in it, or not at all
        let issuer = if spaces.is_empty() { obj([auth]) } else { obj([("nameSpaces", C::Map(spaces)), auth]) };
        let own = tagged(self.agreeing_to(transactions)?);
        let alg = match alg {
            "ES256" => -7,
            "EdDSA" => -8,
            other => return Err(crate::error::Error::Unsupported(format!("an mdoc device key for {other}"))),
        };
        let protected = encode(&C::Map(vec![(1.into(), alg.into())]));
        let signed = device_authentication(protected.clone(), handover.transcript(), &self.doc_type, &own);
        let doc_type = self.doc_type.clone();
        Ok(Unsigned::new(signed, move |signature| {
            let signature = C::Array(vec![C::Bytes(protected), C::Map(vec![]), C::Null, C::Bytes(signature.to_vec())]);
            let device = obj([("nameSpaces", own), ("deviceAuth", obj([("deviceSignature", signature)]))]);
            let doc = obj([("docType", doc_type.into()), ("issuerSigned", issuer), ("deviceSigned", device)]);
            b64url_encode(encode(&obj([("version", "1.0".into()), ("documents", C::Array(vec![doc])), ("status", 0.into())])))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    // Test signers (tests/x509/mdoc, made with OpenSSL 3): under a P-256 CA an mDL document signer (id-mdl-kp-mdlDS),
    // a signer without that purpose (as other document types' signers are) and an Ed25519 signer; under a P-384 CA
    // a P-384 signer
    const NOW: u64 = 1_800_000_000;
    const NS: &str = "org.iso.18013.5.1";

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/x509/mdoc/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }
    fn cert(name: &str) -> Certificate {
        Certificate::parse(&fixture(&format!("{name}.pem"))).unwrap()
    }
    fn secret(name: &str, len: usize) -> Vec<u8> {
        let keys = fixture("keys.txt");
        let hex = keys.lines().find_map(|l| l.strip_prefix(&format!("{name} "))).unwrap();
        let hex = &hex[hex.len() - 2 * len..];
        (0..len).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect()
    }
    /// (COSE alg, signature) by a test signer
    fn issuer_sign(name: &str, message: &[u8]) -> (i64, Vec<u8>) {
        match name {
            "p384" => {
                use p384::ecdsa::signature::Signer as _;
                let key = p384::ecdsa::SigningKey::from_slice(&secret(name, 48)).unwrap();
                let signature: p384::ecdsa::Signature = key.sign(message);
                (-35, signature.to_bytes().to_vec())
            }
            "ed25519" => {
                use ed25519_dalek::Signer as _;
                let key = ed25519_dalek::SigningKey::from_bytes(&secret(name, 32).try_into().unwrap());
                (-8, key.sign(message).to_bytes().to_vec())
            }
            _ => {
                use p256::ecdsa::signature::Signer as _;
                let key = p256::ecdsa::SigningKey::from_slice(&secret(name, 32)).unwrap();
                let signature: p256::ecdsa::Signature = key.sign(message);
                (-7, signature.to_bytes().to_vec())
            }
        }
    }
    struct Issue<'a> {
        signer: &'a str,
        chain: &'a [&'a str],
        doc_type: &'a str,
        until: &'a str,
        tamper: bool,
    }
    impl Default for Issue<'_> {
        fn default() -> Self {
            Issue { signer: "pid", chain: &["pid"], doc_type: "eu.europa.ec.eudi.pid.1", until: "2027-12-31T00:00:00Z", tamper: false }
        }
    }
    impl Issue<'_> {
        fn to(&self, device: &PublicKey) -> String {
            let elements = [("given_name", C::from("Ann")), ("family_name", C::from("Hidden")), ("age_over_18", C::Bool(true))];
            let items: Vec<C> = elements
                .iter()
                .enumerate()
                .map(|(id, (name, value))| {
                    tagged(obj([("digestID", (id as u64).into()), ("random", C::Bytes(vec![id as u8; 16])), ("elementIdentifier", (*name).into()), ("elementValue", value.clone())]))
                })
                .collect();
            let digests = items.iter().enumerate().map(|(id, item)| ((id as u64).into(), C::Bytes(Sha256::digest(encode(item)).to_vec()))).collect();
            let mso = obj([
                ("version", "1.0".into()),
                ("digestAlgorithm", "SHA-256".into()),
                ("valueDigests", obj([(NS, C::Map(digests))])),
                ("deviceKeyInfo", obj([("deviceKey", cose_key(device).unwrap())])),
                ("docType", self.doc_type.into()),
                ("validityInfo", obj([("signed", tdate("2026-12-31T00:00:00Z")), ("validFrom", tdate("2026-12-31T00:00:00Z")), ("validUntil", tdate(self.until))])),
            ]);
            let payload = encode(&tagged(mso));
            let (alg, _) = issuer_sign(self.signer, b"");
            let protected = encode(&C::Map(vec![(1.into(), alg.into())]));
            let to_sign = encode(&C::Array(vec!["Signature1".into(), C::Bytes(protected.clone()), C::Bytes(vec![]), C::Bytes(payload.clone())]));
            let (_, signature) = issuer_sign(self.signer, &to_sign);
            let x5chain = match self.chain {
                [one] => C::Bytes(cert(one).der().to_vec()),
                many => C::Array(many.iter().map(|c| C::Bytes(cert(c).der().to_vec())).collect()),
            };
            let auth = C::Array(vec![C::Bytes(protected), C::Map(vec![(33.into(), x5chain)]), C::Bytes(payload), C::Bytes(signature)]);
            let mut items = items;
            if self.tamper {
                items[0] = tagged(obj([("digestID", 0.into()), ("random", C::Bytes(vec![0; 16])), ("elementIdentifier", "given_name".into()), ("elementValue", "Eve".into())]));
            }
            b64url_encode(encode(&obj([("nameSpaces", obj([(NS, C::Array(items))])), ("issuerAuth", auth)])))
        }
    }

    fn holder_p256() -> SigningKey {
        owt_didcomm::P256KeyPair::generate().into()
    }

    #[test]
    fn issues_what_verifies() {
        let holder = holder_p256();
        let claims = json!({ (NS): {
            "given_name": "Ann", "birth_date": "1990-02-03", "portrait": "AQID", "age_over_18": true, "height": 170,
            "driving_privileges": [{ "vehicle_category_code": "B", "issue_date": "2020-01-01" }],
        } });
        let claims = claims.as_object().unwrap();
        let types = ElementTypes::default();
        let device = holder.public();
        let document = Document {
            doc_type: MDL_DOCTYPE,
            claims,
            types: &types,
            device: &device,
            valid_from: NOW - 10,
            valid_until: NOW + 1000,
            status: Some(("https://status.example/1", 77)),
            transaction_types: &[],
        };
        let unsigned = prepare(&document, &[cert("mdl")], "ES256").unwrap();
        let (_, signature) = issuer_sign("mdl", unsigned.bytes());
        let doc = unsigned.finish(&signature);
        let verified = VerifiedMdoc::verify(&doc, MDL_DOCTYPE, &device, &[cert("ca")], NOW).unwrap();
        assert_eq!(&verified.claims, claims);
        assert_eq!(verified.status, Some(StatusReference::Token { uri: "https://status.example/1".into(), index: 77 }));
        assert_eq!((verified.valid_from, verified.valid_until), (NOW - 10, NOW + 1000));
        // As CBOR says it: a full-date, and bytes
        let raw = b64url_decode(&doc).unwrap();
        let has = |bytes: &[u8]| raw.windows(bytes.len()).any(|w| w == bytes);
        assert!(has(b"\xd9\x03\xec\x6a1990-02-03") && has(b"\xd9\x03\xec\x6a2020-01-01") && has(b"\x43\x01\x02\x03"));

        for wrong in [json!({ (NS): { "birth_date": "Tuesday" } }), json!({ (NS): { "height": 1.5 } }), json!({ (NS): {} }), json!({})] {
            assert!(prepare(&Document { claims: wrong.as_object().unwrap(), ..document }, &[cert("mdl")], "ES256").is_err(), "{wrong}");
        }
        assert!(prepare(&document, &[], "ES256").is_err());
    }

    #[test]
    fn document_signer_key_purpose_is_asked_of_mdls_only() {
        let holder = holder_p256();
        let anchors = [cert("ca")];
        let pid = Issue::default();
        let doc = VerifiedMdoc::verify(&pid.to(&holder.public()), pid.doc_type, &holder.public(), &anchors, NOW).unwrap();
        assert_eq!(doc.claims[NS]["given_name"], "Ann");
        assert_eq!(doc.issuer_x5c, vec![cert("pid").to_base64()]);
        // An mDL needs a document signer certificate
        let mdl = Issue { doc_type: MDL_DOCTYPE, ..Issue::default() };
        let refused = VerifiedMdoc::verify(&mdl.to(&holder.public()), MDL_DOCTYPE, &holder.public(), &anchors, NOW).unwrap_err();
        assert!(refused.to_string().contains("mDL document signer"), "{refused}");
        let mdl = Issue { signer: "mdl", chain: &["mdl"], doc_type: MDL_DOCTYPE, ..Issue::default() };
        assert!(VerifiedMdoc::verify(&mdl.to(&holder.public()), MDL_DOCTYPE, &holder.public(), &anchors, NOW).is_ok());
    }

    #[test]
    fn issuer_algorithms_and_device_keys() {
        for holder in [holder_p256(), SigningKey::from(owt_didcomm::Ed25519KeyPair::generate())] {
            let device = holder.public();
            // ES256, EdDSA (an Ed25519 signer under the P-256 CA) and ES384 (a P-384 chain)
            for (issue, anchor) in [
                (Issue::default(), "ca"),
                (Issue { signer: "ed25519", chain: &["ed25519"], ..Issue::default() }, "ca"),
                (Issue { signer: "p384", chain: &["p384", "p384-ca"], ..Issue::default() }, "p384-ca"),
            ] {
                let compact = issue.to(&device);
                let doc = VerifiedMdoc::verify(&compact, issue.doc_type, &device, &[cert(anchor)], NOW);
                assert!(doc.is_ok(), "{} for a {} device: {:?}", issue.signer, device.crv(), doc.err());
            }
        }
        // Bound to another device
        let (holder, other) = (holder_p256(), holder_p256());
        let compact = Issue::default().to(&other.public());
        assert!(VerifiedMdoc::verify(&compact, "eu.europa.ec.eudi.pid.1", &holder.public(), &[cert("ca")], NOW).is_err());
    }

    #[test]
    fn refusals() {
        let holder = holder_p256();
        let device = holder.public();
        let check = |issue: Issue, anchors: &[Certificate]| VerifiedMdoc::verify(&issue.to(&device), "eu.europa.ec.eudi.pid.1", &device, anchors, NOW);
        let ca = [cert("ca")];
        assert!(check(Issue { tamper: true, ..Issue::default() }, &ca).unwrap_err().to_string().contains("digest"));
        assert!(check(Issue { until: "2027-01-01T00:00:00Z", ..Issue::default() }, &ca).is_err(), "expired");
        assert!(check(Issue::default(), &[cert("p384-ca")]).is_err(), "untrusted");
        assert!(check(Issue { doc_type: "org.example.other", ..Issue::default() }, &ca).is_err(), "another doctype");
        // A P-384 signer's certificate presented with the P-256 signer's signature
        assert!(check(Issue { signer: "pid", chain: &["p384", "p384-ca"], ..Issue::default() }, &[cert("p384-ca")]).is_err());
    }

    #[test]
    fn presentations_disclose_the_chosen_elements_and_sign_the_transcript() {
        for holder in [holder_p256(), SigningKey::from(owt_didcomm::Ed25519KeyPair::generate())] {
            let issue = Issue::default();
            let doc = VerifiedMdoc::verify(&issue.to(&holder.public()), issue.doc_type, &holder.public(), &[cert("ca")], NOW).unwrap();
            let chosen = vec![vec![Key(NS.into()), Key("age_over_18".into())]];
            let response = doc.present(&holder, &chosen, &Handover { client_id: "x509_san_dns:verifier.example", nonce: "n-0S6", response_uri: "https://verifier.example/post", encryption_key: None }, &[]).unwrap();
            let response = decode(&b64url_decode(&response).unwrap()).unwrap();
            let document = &get(&response, "documents").unwrap().as_array().unwrap()[0];

            // The issuer's part: only the chosen element, still matching the issuer's digests
            let issuer_signed = get(document, "issuerSigned").unwrap();
            let shown = VerifiedMdoc::verify(&b64url_encode(encode(issuer_signed)), issue.doc_type, &holder.public(), &[cert("ca")], NOW).unwrap();
            assert_eq!(shown.claims, json!({ NS: { "age_over_18": true } }).as_object().unwrap().clone());

            // The device's signature: over DeviceAuthentication with the OpenID4VP handover
            let info = C::Array(vec!["x509_san_dns:verifier.example".into(), "n-0S6".into(), C::Null, "https://verifier.example/post".into()]);
            let transcript = C::Array(vec![C::Null, C::Null, C::Array(vec!["OpenID4VPHandover".into(), C::Bytes(Sha256::digest(encode(&info)).to_vec())])]);
            let authentication = tagged(C::Array(vec!["DeviceAuthentication".into(), transcript, issue.doc_type.into(), tagged(C::Map(vec![]))]));
            let signature = get(get(get(document, "deviceSigned").unwrap(), "deviceAuth").unwrap(), "deviceSignature").unwrap();
            let [C::Bytes(protected), _, C::Null, C::Bytes(signature)] = signature.as_array().unwrap().as_slice() else { panic!("a detached COSE_Sign1") };
            let alg = match get(&decode(protected).unwrap(), 1).unwrap().as_integer().map(i128::from) {
                Some(-7) => "ES256",
                Some(-8) => "EdDSA",
                other => panic!("device alg {other:?}"),
            };
            assert_eq!(alg, holder.alg());
            let signed = encode(&C::Array(vec!["Signature1".into(), C::Bytes(protected.clone()), C::Bytes(vec![]), C::Bytes(encode(&authentication))]));
            holder.public().verify(alg, &signed, signature).unwrap();
        }
    }

    #[test]
    fn a_document_can_be_shown_without_its_elements() {
        let (holder, issue) = (holder_p256(), Issue::default());
        let handover = Handover { client_id: "x509_san_dns:verifier.example", nonce: "n-0S6", response_uri: "https://verifier.example/post", encryption_key: None };
        let doc = VerifiedMdoc::verify(&issue.to(&holder.public()), issue.doc_type, &holder.public(), &[cert("ca")], NOW).unwrap();
        let response = doc.present(&holder, &[], &handover, &[]).unwrap();
        let shown = DeviceResponse::parse(&response).unwrap();
        assert!(get(get(&shown.document, "issuerSigned").unwrap(), "nameSpaces").is_err());
        let (verified, device, _) = shown.verify(&handover, &[cert("ca")], NOW).unwrap();
        assert!(verified.claims.is_empty());
        assert_eq!(device, holder.public());
    }

    #[test]
    fn device_responses_verify_for_their_session_only() {
        let nonce = Handover { client_id: "x509_san_dns:verifier.example", nonce: "n-0S6", response_uri: "https://verifier.example/post", encryption_key: None };
        let jwk = owt_didcomm::P256KeyPair::generate().public().to_jwk();
        for holder in [holder_p256(), SigningKey::from(owt_didcomm::Ed25519KeyPair::generate())] {
            let issue = Issue::default();
            let doc = VerifiedMdoc::verify(&issue.to(&holder.public()), issue.doc_type, &holder.public(), &[cert("ca")], NOW).unwrap();
            let chosen = vec![vec![Key(NS.into()), Key("age_over_18".into())]];
            for session in [nonce, Handover { encryption_key: Some(&jwk), ..nonce }] {
                let compact = doc.present(&holder, &chosen, &session, &[]).unwrap();
                let response = DeviceResponse::parse(&compact).unwrap();
                assert_eq!(response.issuer_chain().unwrap(), vec![cert("pid")]);
                let (shown, device, _) = response.verify(&session, &[cert("ca")], NOW).unwrap();
                assert_eq!(device, holder.public());
                assert_eq!(shown.claims, json!({ NS: { "age_over_18": true } }).as_object().unwrap().clone());
                // Another session, verifier, address or encryption key; another CA; later than the document lasts
                let other = owt_didcomm::P256KeyPair::generate().public().to_jwk();
                for wrong in [
                    Handover { nonce: "other", ..session },
                    Handover { client_id: "x509_san_dns:other.example", ..session },
                    Handover { response_uri: "https://other.example/post", ..session },
                    Handover { encryption_key: Some(&other), ..session },
                ] {
                    assert!(response.verify(&wrong, &[cert("ca")], NOW).unwrap_err().to_string().contains("device"), "{wrong:?}");
                }
                assert!(response.verify(&session, &[cert("p384-ca")], NOW).is_err());
                assert!(response.verify(&session, &[cert("ca")], NOW * 2).is_err());
            }
            // Signed by another device than the one it was issued to
            let thief = doc.present(&holder_p256(), &chosen, &nonce, &[]).unwrap();
            assert!(DeviceResponse::parse(&thief).unwrap().verify(&nonce, &[cert("ca")], NOW).is_err());
        }
    }

    #[test]
    fn a_device_agrees_to_what_its_issuer_lets_it() {
        const PAYMENT: &str = "org.example.payment";
        let holder = holder_p256();
        let device = holder.public();
        let claims = json!({ (NS): { "age_over_18": true } });
        let types = ElementTypes::default();
        let allowed = [PAYMENT.to_string(), "org.example.access".to_string()];
        let document = |transaction_types| Document {
            doc_type: MDL_DOCTYPE,
            claims: claims.as_object().unwrap(),
            types: &types,
            device: &device,
            valid_from: NOW - 10,
            valid_until: NOW + 1000,
            status: None,
            transaction_types,
        };
        let issue = |transaction_types| {
            let unsigned = prepare(&document(transaction_types), &[cert("mdl")], "ES256").unwrap();
            let (_, signature) = issuer_sign("mdl", unsigned.bytes());
            VerifiedMdoc::verify(&unsigned.finish(&signature), MDL_DOCTYPE, &device, &[cert("ca")], NOW).unwrap()
        };
        let (doc, plain) = (issue(&allowed), issue(&[]));
        assert!(prepare(&document(&[NS.to_string()]), &[cert("mdl")], "ES256").is_err(), "a namespace of the issuer's");

        let entry = |r#type: &str, amount: &str| b64url_encode(json!({ "type": r#type, "credential_ids": ["mdl"], "transaction_data_hashes_alg": ["sha-256"], "amount": amount }).to_string());
        let handover = Handover { client_id: "x509_san_dns:verifier.example", nonce: "n-0S6", response_uri: "https://verifier.example/post", encryption_key: None };
        let both = [entry(PAYMENT, "42.00"), entry("org.example.access", "1")];
        let shown = DeviceResponse::parse(&doc.present(&holder, &[], &handover, &both).unwrap()).unwrap();
        let agreed = |entry: &str, r#type: &str| Agreement { r#type: r#type.into(), hash: crate::transaction::hash(entry) };
        assert_eq!(shown.verify(&handover, &[cert("ca")], NOW).unwrap().2, [agreed(&both[0], PAYMENT), agreed(&both[1], "org.example.access")]);

        assert!(plain.present(&holder, &[], &handover, &both[..1]).is_err(), "not allowed any");
        assert!(doc.present(&holder, &[], &handover, &[entry("org.example.other", "1")]).is_err(), "not allowed this type");
        assert!(doc.present(&holder, &[], &handover, &[entry(PAYMENT, "1"), entry(PAYMENT, "2")]).is_err(), "two of a type");

        // By a wallet that signs whatever it likes
        let forged = |doc: &VerifiedMdoc, own: C, signed: C| {
            let issued = decode(&b64url_decode(&doc.compact).unwrap()).unwrap();
            let protected = encode(&C::Map(vec![(1.into(), (-7).into())]));
            let signature = holder.sign(&device_authentication(protected.clone(), handover.transcript(), MDL_DOCTYPE, &tagged(signed)));
            let signature = C::Array(vec![C::Bytes(protected), C::Map(vec![]), C::Null, C::Bytes(signature)]);
            let device = obj([("nameSpaces", tagged(own)), ("deviceAuth", obj([("deviceSignature", signature)]))]);
            let document = obj([("issuerSigned", obj([("issuerAuth", get(&issued, "issuerAuth").unwrap().clone())])), ("deviceSigned", device)]);
            DeviceResponse { document, doc_type: MDL_DOCTYPE.into() }.verify(&handover, &[cert("ca")], NOW).map(|(_, _, agreed)| agreed)
        };
        let own = |r#type: &str, elements: C| obj([(r#type, elements)]);
        let hash = |byte| (TRANSACTION_HASH, C::Bytes(vec![byte; 32]));
        let good = own(PAYMENT, obj([hash(1)]));
        assert_eq!(forged(&doc, good.clone(), good.clone()).unwrap().len(), 1);
        for (what, doc, own, signed) in [
            ("changed after signing", &doc, own(PAYMENT, obj([hash(2)])), good.clone()),
            ("left out after signing", &doc, C::Map(vec![]), good.clone()),
            ("not allowed", &plain, good.clone(), good),
            ("another type", &doc, own("org.example.other", obj([hash(1)])), own("org.example.other", obj([hash(1)]))),
            ("another element", &doc, own(PAYMENT, obj([hash(1), ("age", 21.into())])), own(PAYMENT, obj([hash(1), ("age", 21.into())]))),
            ("an issuer's element", &doc, own(NS, obj([("age_over_18", C::Bool(true))])), own(NS, obj([("age_over_18", C::Bool(true))]))),
            ("another hash", &doc, own(PAYMENT, obj([hash(1), (TRANSACTION_HASH_ALG, "sha-512".into())])), own(PAYMENT, obj([hash(1), (TRANSACTION_HASH_ALG, "sha-512".into())]))),
            ("no hash", &doc, own(PAYMENT, obj([(TRANSACTION_HASH_ALG, SHA_256.into())])), own(PAYMENT, obj([(TRANSACTION_HASH_ALG, SHA_256.into())]))),
        ] {
            assert!(forged(doc, own, signed).is_err(), "{what}");
        }
    }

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
