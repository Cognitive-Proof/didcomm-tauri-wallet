//! Credential status (revocation and suspension), without I/O: where a credential says its status is, and reading
//! that status from the list the issuer publishes.
//!
//! - **Token Status List** (draft-ietf-oauth-status-list), for SD-JWT VCs: the credential's `status.status_list`
//!   names a list (`uri`) and an entry (`idx`). The list is a JWT (`typ: statuslist+jwt`) whose `status_list.lst`
//!   is a zlib-compressed array of `bits`-bit statuses, the first status in the least significant bits of the first
//!   byte. Statuses: 0 valid, 1 invalid (revoked), 2 suspended; others are the issuer's own.
//! - **Bitstring Status List** (W3C), for JSON-LD credentials, and its predecessor **StatusList2021**: the
//!   credential's `credentialStatus` names a status list credential (`statusListCredential`), an entry
//!   (`statusListIndex`) and a purpose (`revocation`, `suspension`, `message`). The list credential's
//!   `credentialSubject.encodedList` is GZIP-compressed bits, multibase base64url (`u…`) for Bitstring and plain
//!   base64url for StatusList2021, the first entry in the most significant bit of the first byte.
//!
//! A list must be signed by the issuer of the credential that points at it: [`verify_token_status_list`] checks
//! the JWT; for a Bitstring list, verify the list credential with [`crate::w3c::verify_credential`] and pass it to
//! [`read_bitstring_status`].

use std::io::Read;

use base64::Engine;
use owt_didcomm::did::{did_of, same_did, DidResolver};
use owt_didcomm::jws::Jwt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{invalid, malformed, Error, Result};
use crate::w3c::{issuer_id, VerifiedLdCredential};

/// The media type and `typ` of a Token Status List JWT.
pub const STATUS_LIST_JWT_TYP: &str = "statuslist+jwt";
/// A decompressed status list may be at most this big (a list of a million 8-bit statuses is 1 MiB).
const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;
const CLOCK_SKEW: u64 = 60;

/// Where a credential's status is kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum StatusReference {
    /// An entry of a Token Status List.
    Token { uri: String, index: u64 },
    /// An entry of a Bitstring Status List (or StatusList2021) credential.
    Bitstring {
        list: String,
        index: u64,
        purpose: String,
        /// Bits per entry (`statusSize`, 1 unless the list says more).
        size: u32,
    },
}

impl StatusReference {
    /// The URL the list is fetched from.
    pub fn list_url(&self) -> &str {
        match self {
            StatusReference::Token { uri, .. } => uri,
            StatusReference::Bitstring { list, .. } => list,
        }
    }
}

/// What a status list says about a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Valid,
    Revoked,
    Suspended,
    /// A status the issuer defines (Token Status List 3 and up, a Bitstring `message` purpose): its value, and the
    /// issuer's message for it, if it gave one.
    Other { value: u8, message: Option<String> },
}

impl Status {
    /// Whether the credential may be used: not revoked or suspended.
    pub fn is_usable(&self) -> bool {
        matches!(self, Status::Valid | Status::Other { .. })
    }
}

/// The status reference of an SD-JWT VC, from its claims: `status.status_list` with `idx` and `uri`. `None` when it
/// has none (or only kinds of status this wallet doesn't know).
pub fn sd_jwt_status(claims: &Map<String, Value>) -> Result<Option<StatusReference>> {
    let Some(status) = claims.get("status") else { return Ok(None) };
    let Some(list) = status.get("status_list") else { return Ok(None) };
    let index = list.get("idx").and_then(Value::as_u64).ok_or_else(|| malformed("status_list without an idx"))?;
    let uri = list.get("uri").and_then(Value::as_str).ok_or_else(|| malformed("status_list without a uri"))?;
    Ok(Some(StatusReference::Token { uri: uri.to_string(), index }))
}

/// The status references of a JSON-LD credential: each `credentialStatus` entry of type `BitstringStatusListEntry`
/// or `StatusList2021Entry` (others are skipped).
pub fn ld_status(credential: &Value) -> Result<Vec<StatusReference>> {
    let entries = match credential.get("credentialStatus") {
        None => return Ok(vec![]),
        Some(Value::Array(a)) => a.iter().collect(),
        Some(e @ Value::Object(_)) => vec![e],
        Some(_) => return Err(malformed("credentialStatus is not an object")),
    };
    let mut out = Vec::new();
    for entry in entries {
        let types = match entry.get("type") {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        if !types.iter().any(|t| matches!(*t, "BitstringStatusListEntry" | "StatusList2021Entry")) {
            continue;
        }
        let list = entry.get("statusListCredential").and_then(Value::as_str).ok_or_else(|| malformed("a status entry without statusListCredential"))?;
        // statusListIndex is a string of digits (StatusList2021 and Bitstring both say so); a number is tolerated
        let index = match entry.get("statusListIndex") {
            Some(Value::String(s)) => s.parse::<u64>().map_err(|_| malformed(format!("statusListIndex {s:?}")))?,
            Some(Value::Number(n)) => n.as_u64().ok_or_else(|| malformed("statusListIndex"))?,
            _ => return Err(malformed("a status entry without statusListIndex")),
        };
        let purpose = entry.get("statusPurpose").and_then(Value::as_str).ok_or_else(|| malformed("a status entry without statusPurpose"))?;
        let size = match entry.get("statusSize") {
            None => 1,
            Some(v) => v.as_u64().filter(|s| (1..=8).contains(s)).ok_or_else(|| Error::Unsupported("statusSize above 8".into()))? as u32,
        };
        out.push(StatusReference::Bitstring { list: list.to_string(), index, purpose: purpose.to_string(), size });
    }
    Ok(out)
}

/// A verified Token Status List.
#[derive(Clone, Debug)]
pub struct TokenStatusList {
    pub bits: u8,
    statuses: Vec<u8>,
    pub issued_at: Option<u64>,
    pub expires_at: Option<u64>,
    /// How long (seconds) the issuer says the list may be cached.
    pub ttl: Option<u64>,
}

/// Verify a Token Status List JWT fetched from `uri` for a credential issued by `issuer` (a DID): its `typ`, that its
/// `sub` is `uri`, that a key of the issuer's DID signed it, and that it hasn't expired at `now`.
pub fn verify_token_status_list(jwt: &str, uri: &str, issuer: &str, resolver: &dyn DidResolver, now: u64) -> Result<TokenStatusList> {
    let jwt = Jwt::parse(jwt.trim())?;
    let typ = jwt.header.get("typ").and_then(Value::as_str);
    if typ != Some(STATUS_LIST_JWT_TYP) {
        return Err(invalid(format!("status list typ {typ:?}, expected '{STATUS_LIST_JWT_TYP}'")));
    }
    if jwt.header.contains_key("x5c") {
        return Err(Error::Unsupported("status lists signed with X.509 certificates".into()));
    }
    if jwt.claim("sub") != Some(uri) {
        return Err(invalid(format!("the status list at {uri} names itself {:?}", jwt.claim("sub"))));
    }
    let kid = jwt.kid().ok_or_else(|| invalid("the status list names no key (kid)"))?;
    let kid = if kid.starts_with('#') { format!("{}{kid}", jwt.claim("iss").unwrap_or(issuer)) } else { kid.to_string() };
    if !same_did(did_of(&kid), issuer) {
        return Err(invalid(format!("the status list is signed by {kid}, not by the credential's issuer {issuer}")));
    }
    let doc = resolver.resolve(issuer)?;
    let key = doc.assertion_key(&kid).ok_or_else(|| invalid(format!("{kid} is not a key the issuer signs with")))?;
    jwt.verify(&key.key)?;

    let expires_at = jwt.claims.get("exp").and_then(Value::as_u64);
    if expires_at.is_some_and(|exp| exp + CLOCK_SKEW < now) {
        return Err(invalid("the status list has expired"));
    }
    let list = jwt.claims.get("status_list").ok_or_else(|| malformed("no status_list in the status list"))?;
    let bits = list.get("bits").and_then(Value::as_u64).ok_or_else(|| malformed("status_list without bits"))?;
    if !matches!(bits, 1 | 2 | 4 | 8) {
        return Err(malformed(format!("status_list bits {bits}")));
    }
    let lst = list.get("lst").and_then(Value::as_str).ok_or_else(|| malformed("status_list without lst"))?;
    let compressed = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(lst).map_err(|_| malformed("status_list lst is not base64url"))?;
    let statuses = inflate(flate2::read::ZlibDecoder::new(compressed.as_slice()))?;
    Ok(TokenStatusList {
        bits: bits as u8,
        statuses,
        issued_at: jwt.claims.get("iat").and_then(Value::as_u64),
        expires_at,
        ttl: jwt.claims.get("ttl").and_then(Value::as_u64),
    })
}

impl TokenStatusList {
    /// The status of entry `index` (least significant bits first).
    pub fn value(&self, index: u64) -> Result<u8> {
        let bit = index.checked_mul(u64::from(self.bits)).ok_or_else(|| invalid("status index out of range"))?;
        let byte = self.statuses.get((bit / 8) as usize).ok_or_else(|| invalid(format!("status index {index} is past the end of the list")))?;
        let mask = ((1u16 << self.bits) - 1) as u8;
        Ok((byte >> (bit % 8)) & mask)
    }

    pub fn status(&self, index: u64) -> Result<Status> {
        Ok(match self.value(index)? {
            0 => Status::Valid,
            1 => Status::Revoked,
            2 => Status::Suspended,
            value => Status::Other { value, message: None },
        })
    }
}

/// Read entry `reference` from a Bitstring Status List (or StatusList2021) credential, already verified, for a
/// credential issued by `issuer`: the list must be of that issuer, at the URL the credential names, and for the same
/// purpose.
pub fn read_bitstring_status(list: &VerifiedLdCredential, reference: &StatusReference, issuer: &str) -> Result<Status> {
    let StatusReference::Bitstring { list: url, index, purpose, size } = reference else {
        return Err(invalid("not a Bitstring status entry"));
    };
    let credential = &list.credential;
    let types = &list.types;
    let modern = types.iter().any(|t| t == "BitstringStatusListCredential");
    if !modern && !types.iter().any(|t| t == "StatusList2021Credential") {
        return Err(invalid("the status list is not a BitstringStatusListCredential"));
    }
    if !same_did(issuer_id(credential).unwrap_or_default(), issuer) {
        return Err(invalid(format!("the status list is issued by {}, not by the credential's issuer {issuer}", list.issuer)));
    }
    if credential.get("id").and_then(Value::as_str).is_some_and(|id| id != url) {
        return Err(invalid(format!("the status list at {url} names itself {}", credential["id"])));
    }
    let subject = credential.get("credentialSubject").ok_or_else(|| malformed("the status list has no credentialSubject"))?;
    let list_purposes: Vec<&str> = match subject.get("statusPurpose") {
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    if !list_purposes.contains(&purpose.as_str()) {
        return Err(invalid(format!("the status list is for {list_purposes:?}, the credential's entry for {purpose}")));
    }
    let encoded = subject.get("encodedList").and_then(Value::as_str).ok_or_else(|| malformed("the status list has no encodedList"))?;
    // Bitstring: multibase base64url ('u'); StatusList2021: plain base64url
    let text = if modern { encoded.strip_prefix('u').ok_or_else(|| malformed("encodedList is not multibase base64url"))? } else { encoded.strip_prefix('u').unwrap_or(encoded) };
    let compressed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| malformed("encodedList is not base64url"))?;
    let bits = inflate(flate2::read::GzDecoder::new(compressed.as_slice()))?;

    let value = read_msb_first(&bits, *index, *size)?;
    Ok(match purpose.as_str() {
        "revocation" if value != 0 => Status::Revoked,
        "suspension" if value != 0 => Status::Suspended,
        "revocation" | "suspension" => Status::Valid,
        "message" => {
            let hex = format!("0x{value:x}");
            let message = subject.get("statusMessage").and_then(Value::as_array).and_then(|messages| {
                messages
                    .iter()
                    .find(|m| m.get("status").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case(&hex)))
                    .and_then(|m| m.get("message").and_then(Value::as_str))
                    .map(str::to_string)
            });
            Status::Other { value, message }
        }
        // refresh and purposes this wallet doesn't know: nothing to act on
        _ => Status::Valid,
    })
}

/// How long (seconds) a Bitstring list may be cached: its `ttl` (milliseconds), if it gives one.
pub fn bitstring_ttl(list: &VerifiedLdCredential) -> Option<u64> {
    list.credential.get("credentialSubject").and_then(|s| s.get("ttl")).and_then(Value::as_u64).map(|ms| ms / 1000)
}

/// Entry `index` of `size` bits, the first entry in the most significant bit of the first byte.
fn read_msb_first(bits: &[u8], index: u64, size: u32) -> Result<u8> {
    let start = index.checked_mul(u64::from(size)).ok_or_else(|| invalid("status index out of range"))?;
    let mut value = 0u8;
    for bit in start..start + u64::from(size) {
        let byte = bits.get((bit / 8) as usize).ok_or_else(|| invalid(format!("status index {index} is past the end of the list")))?;
        value = (value << 1) | ((byte >> (7 - bit % 8)) & 1);
    }
    Ok(value)
}

fn inflate(reader: impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(MAX_LIST_BYTES + 1).read_to_end(&mut out).map_err(|e| malformed(format!("the status list doesn't decompress: {e}")))?;
    if out.len() as u64 > MAX_LIST_BYTES {
        return Err(invalid("the status list is too big"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use owt_didcomm::did::key::{did_key, did_key_url};
    use owt_didcomm::did::LocalResolver;
    use owt_didcomm::encoding::b64url_encode;
    use owt_didcomm::Ed25519KeyPair;
    use serde_json::json;

    use super::*;

    fn zlib(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn token(key: &Ed25519KeyPair, typ: &str, claims: Value) -> String {
        let kid = did_key_url(&key.public());
        let header = json!({ "alg": "EdDSA", "typ": typ, "kid": kid });
        let input = format!("{}.{}", b64url_encode(header.to_string()), b64url_encode(claims.to_string()));
        format!("{input}.{}", b64url_encode(key.sign(input.as_bytes())))
    }

    const URI: &str = "https://issuer.example/status/1";
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn token_status_list() {
        let key = Ed25519KeyPair::generate();
        let issuer = did_key(&key.public());
        // The draft's example: 2-bit statuses [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3] = c9 44 f9
        let lst = b64url_encode(zlib(&[0xc9, 0x44, 0xf9]));
        let claims = json!({ "iss": issuer, "sub": URI, "iat": NOW, "ttl": 300, "status_list": { "bits": 2, "lst": lst } });
        let list = verify_token_status_list(&token(&key, STATUS_LIST_JWT_TYP, claims.clone()), URI, &issuer, &LocalResolver, NOW).unwrap();
        let values: Vec<u8> = (0..12).map(|i| list.value(i).unwrap()).collect();
        assert_eq!(values, [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3]);
        assert_eq!(list.status(0).unwrap(), Status::Revoked);
        assert_eq!(list.status(1).unwrap(), Status::Suspended);
        assert_eq!(list.status(2).unwrap(), Status::Valid);
        assert_eq!(list.status(3).unwrap(), Status::Other { value: 3, message: None });
        assert!(list.value(12).is_err(), "past the end");
        assert_eq!(list.ttl, Some(300));

        // Another list's URI, another signer, another typ, expired: refused
        assert!(verify_token_status_list(&token(&key, STATUS_LIST_JWT_TYP, claims.clone()), "https://issuer.example/status/2", &issuer, &LocalResolver, NOW).is_err());
        let other = Ed25519KeyPair::generate();
        assert!(verify_token_status_list(&token(&other, STATUS_LIST_JWT_TYP, claims.clone()), URI, &issuer, &LocalResolver, NOW).is_err());
        assert!(verify_token_status_list(&token(&key, "JWT", claims.clone()), URI, &issuer, &LocalResolver, NOW).is_err());
        let mut expired = claims;
        expired["exp"] = json!(NOW - 3600);
        assert!(verify_token_status_list(&token(&key, STATUS_LIST_JWT_TYP, expired), URI, &issuer, &LocalResolver, NOW).is_err());
    }

    #[test]
    fn references() {
        let claims = json!({ "vct": "x", "status": { "status_list": { "idx": 7, "uri": URI } } });
        assert_eq!(sd_jwt_status(claims.as_object().unwrap()).unwrap(), Some(StatusReference::Token { uri: URI.into(), index: 7 }));
        assert_eq!(sd_jwt_status(json!({ "vct": "x" }).as_object().unwrap()).unwrap(), None);

        let credential = json!({ "credentialStatus": [
            { "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "94567", "statusListCredential": URI },
            { "type": "StatusList2021Entry", "statusPurpose": "suspension", "statusListIndex": 3, "statusListCredential": URI },
            { "type": "SomethingElse", "id": "urn:x" },
        ] });
        let refs = ld_status(&credential).unwrap();
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0], StatusReference::Bitstring { list: URI.into(), index: 94567, purpose: "revocation".into(), size: 1 });
    }

    fn list_credential(issuer: &str, purpose: &str, kind: &str, encoded: String) -> VerifiedLdCredential {
        VerifiedLdCredential {
            credential: json!({
                "id": URI, "type": ["VerifiableCredential", kind], "issuer": issuer,
                "credentialSubject": { "type": "BitstringStatusList", "statusPurpose": purpose, "encodedList": encoded }
            }),
            issuer: issuer.into(),
            types: vec!["VerifiableCredential".into(), kind.into()],
            subject_ids: vec![],
            proof_type: "Ed25519Signature2018".into(),
            verification_method: format!("{issuer}#k"),
            issued: None,
            expires: None,
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn bitstring_lists() {
        const ISSUER: &str = "did:key:z6MkIssuer";
        let mut bits = vec![0u8; 16 * 1024];
        bits[0] = 0b0100_0000; // entry 1
        let encoded = format!("u{}", b64url_encode(gzip(&bits)));
        let entry = |index, purpose: &str| StatusReference::Bitstring { list: URI.into(), index, purpose: purpose.into(), size: 1 };
        let list = list_credential(ISSUER, "revocation", "BitstringStatusListCredential", encoded.clone());
        assert_eq!(read_bitstring_status(&list, &entry(0, "revocation"), ISSUER).unwrap(), Status::Valid);
        assert_eq!(read_bitstring_status(&list, &entry(1, "revocation"), ISSUER).unwrap(), Status::Revoked);
        // Another issuer's list, another purpose, another list's URL: refused
        assert!(read_bitstring_status(&list, &entry(1, "revocation"), "did:key:z6MkOther").is_err());
        assert!(read_bitstring_status(&list, &entry(1, "suspension"), ISSUER).is_err());
        let elsewhere = StatusReference::Bitstring { list: "https://elsewhere.example/1".into(), index: 1, purpose: "revocation".into(), size: 1 };
        assert!(read_bitstring_status(&list, &elsewhere, ISSUER).is_err());
        // Suspension, and StatusList2021 (plain base64url)
        let list = list_credential(ISSUER, "suspension", "BitstringStatusListCredential", encoded);
        assert_eq!(read_bitstring_status(&list, &entry(1, "suspension"), ISSUER).unwrap(), Status::Suspended);
        let list = list_credential(ISSUER, "revocation", "StatusList2021Credential", b64url_encode(gzip(&bits)));
        assert_eq!(read_bitstring_status(&list, &entry(1, "revocation"), ISSUER).unwrap(), Status::Revoked);
    }

    #[test]
    fn bitstring_bits_are_msb_first() {
        let bits = [0b1000_0000, 0b0000_0001, 0b1011_0000];
        assert_eq!(read_msb_first(&bits, 0, 1).unwrap(), 1);
        assert_eq!(read_msb_first(&bits, 1, 1).unwrap(), 0);
        assert_eq!(read_msb_first(&bits, 15, 1).unwrap(), 1);
        assert_eq!(read_msb_first(&bits, 8, 2).unwrap(), 0b10, "entry 8 of 2 bits: bits 16 and 17");
        assert_eq!(read_msb_first(&bits, 9, 2).unwrap(), 0b11);
        assert!(read_msb_first(&bits, 24, 1).is_err());
    }
}
