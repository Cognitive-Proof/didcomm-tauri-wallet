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
//! Token Status Lists come as a JWT or as a CWT (COSE_Sign1, `application/statuslist+cwt`), signed with a key of the
//! issuer's DID or, for an issuer named by an X.509 certificate, with a certificate (`x5c`, `x5chain`).
//!
//! A list must be signed by the issuer of the credential that points at it: [`verify_token_status_list`] checks
//! that; for a Bitstring list, verify the list credential with [`crate::w3c::verify_credential`] and pass it to
//! [`read_bitstring_status`].

use std::io::Read;

use base64::Engine;
use owt_didcomm::did::{did_of, same_did, DidResolver};
use owt_didcomm::jws::Jwt;
use owt_didcomm::PublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{invalid, malformed, Error, Result};
use crate::sdjwt::{x5c_chain, VerifiedSdJwt};
use crate::w3c::{issuer_id, VerifiedLdCredential};
use crate::x509::{verify_chain, Certificate};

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

/// The media type and `typ` of a Token Status List CWT.
pub const STATUS_LIST_CWT_TYP: &str = "application/statuslist+cwt";

/// The claims of a Token Status List, in either form.
pub(crate) struct ListClaims {
    pub sub: Option<String>,
    iat: Option<u64>,
    exp: Option<u64>,
    ttl: Option<u64>,
    pub bits: u64,
    pub lst: Vec<u8>,
}

/// Who signed a list: a key named by `kid` (a DID URL), or an X.509 chain.
enum ListSigner {
    Kid(String),
    X509(Vec<Certificate>),
}

/// Verify a Token Status List fetched from `uri`, a JWT (`statuslist+jwt`) or a CWT (`application/statuslist+cwt`,
/// COSE_Sign1), for `credential`, at `now`: its `typ`, that its `sub` is `uri`, that it hasn't expired, and that the
/// credential's issuer signed it. A DID issuer signs with a key of its DID. An X.509 issuer's list is signed with a
/// certificate whose chain leads to the same one of `issuer_anchors` as the issuer's own, and which is the issuer's
/// certificate (its key) or one delegated to sign status lists (id-kp-oauthStatusSigning).
pub fn verify_token_status_list(
    body: &[u8],
    uri: &str,
    credential: &VerifiedSdJwt,
    resolver: &dyn DidResolver,
    issuer_anchors: &[Certificate],
    now: u64,
) -> Result<TokenStatusList> {
    verify_list_for(body, uri, &credential.iss, &credential.issuer_x5c, resolver, issuer_anchors, now)
}

/// Verify a list against the issuer and certificate chain of an already verified credential.
pub fn verify_list_for(
    body: &[u8], uri: &str, issuer: &str, certs: &[String], resolver: &dyn DidResolver, issuer_anchors: &[Certificate], now: u64,
) -> Result<TokenStatusList> {
    verify_list(body, uri, issuer, certs, resolver, issuer_anchors, now, false)
}

/// Verify a list for an mdoc whose document signer has these certificates. As for other credentials, but a certificate that
/// says nothing of what it is for may sign it too, if the same CA issued it: ISO/IEC 18013-5 (table B.9) leaves that open.
pub fn verify_mdoc_list(body: &[u8], uri: &str, certs: &[String], issuer_anchors: &[Certificate], now: u64) -> Result<TokenStatusList> {
    verify_list(body, uri, "", certs, &owt_didcomm::LocalResolver, issuer_anchors, now, true)
}

#[allow(clippy::too_many_arguments)]
fn verify_list(
    body: &[u8], uri: &str, issuer: &str, certs: &[String], resolver: &dyn DidResolver, issuer_anchors: &[Certificate], now: u64, mdoc: bool,
) -> Result<TokenStatusList> {
    let text = std::str::from_utf8(body).ok().map(str::trim).filter(|t| t.starts_with("ey"));
    let claims = match text {
        Some(jwt) => {
            let jwt = Jwt::parse(jwt)?;
            let typ = jwt.header.get("typ").and_then(Value::as_str);
            if typ != Some(STATUS_LIST_JWT_TYP) && typ != Some("application/statuslist+jwt") {
                return Err(invalid(format!("status list typ {typ:?}, expected '{STATUS_LIST_JWT_TYP}'")));
            }
            let signer = if jwt.header.contains_key("x5c") {
                ListSigner::X509(x5c_chain(&jwt.header)?)
            } else {
                let kid = jwt.kid().ok_or_else(|| invalid("the status list names no key (kid)"))?;
                ListSigner::Kid(if kid.starts_with('#') { format!("{}{kid}", jwt.claim("iss").unwrap_or(issuer)) } else { kid.to_string() })
            };
            jwt.verify(&signer_key(signer, issuer, certs, resolver, issuer_anchors, now, mdoc)?)?;
            let list = jwt.claims.get("status_list").ok_or_else(|| malformed("no status_list in the status list"))?;
            let lst = list.get("lst").and_then(Value::as_str).ok_or_else(|| malformed("status_list without lst"))?;
            ListClaims {
                sub: jwt.claim("sub").map(str::to_string),
                iat: jwt.claims.get("iat").and_then(Value::as_u64),
                exp: jwt.claims.get("exp").and_then(Value::as_u64),
                ttl: jwt.claims.get("ttl").and_then(Value::as_u64),
                bits: list.get("bits").and_then(Value::as_u64).ok_or_else(|| malformed("status_list without bits"))?,
                lst: base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(lst).map_err(|_| malformed("status_list lst is not base64url"))?,
            }
        }
        None => {
            let cose = cose::Sign1::parse(body)?;
            if let Some(typ) = &cose.typ {
                if typ != STATUS_LIST_CWT_TYP && typ != "statuslist+cwt" {
                    return Err(invalid(format!("status list typ {typ:?}, expected '{STATUS_LIST_CWT_TYP}'")));
                }
            }
            if cose.x5chain.is_empty() {
                return Err(Error::Unsupported("CWT status lists signed without an X.509 certificate (x5chain)".into()));
            }
            let key = signer_key(ListSigner::X509(cose.x5chain.clone()), issuer, certs, resolver, issuer_anchors, now, mdoc)?;
            cose.verify(&key)?;
            cose::status_list_claims(&cose.payload)?
        }
    };

    if claims.sub.as_deref() != Some(uri) {
        return Err(invalid(format!("the status list at {uri} names itself {:?}", claims.sub)));
    }
    if claims.exp.is_some_and(|exp| exp + CLOCK_SKEW < now) {
        return Err(invalid("the status list has expired"));
    }
    if !matches!(claims.bits, 1 | 2 | 4 | 8) {
        return Err(malformed(format!("status_list bits {}", claims.bits)));
    }
    let statuses = inflate(flate2::read::ZlibDecoder::new(claims.lst.as_slice()))?;
    Ok(TokenStatusList { bits: claims.bits as u8, statuses, issued_at: claims.iat, expires_at: claims.exp, ttl: claims.ttl })
}

/// The key a list's signer signs with, if it may sign the list of `credential`.
#[allow(clippy::too_many_arguments)]
fn signer_key(
    signer: ListSigner, issuer: &str, certs: &[String], resolver: &dyn DidResolver, issuer_anchors: &[Certificate], now: u64, mdoc: bool,
) -> Result<PublicKey> {
    match signer {
        ListSigner::Kid(kid) => {
            if !certs.is_empty() {
                return Err(invalid("the credential's issuer signs with an X.509 certificate, its status list with a DID"));
            }
            if !same_did(did_of(&kid), issuer) {
                return Err(invalid(format!("the status list is signed by {kid}, not by the credential's issuer {}", issuer)));
            }
            let doc = resolver.resolve(issuer)?;
            Ok(doc.assertion_key(&kid).ok_or_else(|| invalid(format!("{kid} is not a key the issuer signs with")))?.key.clone())
        }
        ListSigner::X509(chain) => {
            let issuer_chain = certs.iter().map(|c| Certificate::from_base64(c)).collect::<Result<Vec<_>>>()?;
            let Some(issuer_leaf) = issuer_chain.first() else {
                return Err(invalid("the status list is signed with an X.509 certificate, but the credential's issuer is a DID"));
            };
            let list_anchor = verify_chain(&chain, issuer_anchors, now).map_err(|e| invalid(format!("the status list's certificate: {e}")))?;
            let issuer_anchor = verify_chain(&issuer_chain, issuer_anchors, now).map_err(|e| invalid(format!("the issuer's certificate: {e}")))?;
            if list_anchor != issuer_anchor {
                return Err(invalid(format!("the status list is certified by {}, the issuer by {}", list_anchor.subject(), issuer_anchor.subject())));
            }
            let signer = &chain[0];
            let key = signer.public_key()?;
            let delegated = signer.signs_status_lists() || mdoc && !signer.has_extended_key_usage();
            if key != issuer_leaf.public_key()? && !delegated {
                return Err(invalid(format!("{} is not the issuer's certificate, nor delegated to sign its status lists", signer.subject())));
            }
            if !signer.may_sign() {
                return Err(invalid(format!("the certificate of {} may not sign", signer.subject())));
            }
            Ok(key)
        }
    }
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

pub(crate) fn inflate(reader: impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(MAX_LIST_BYTES + 1).read_to_end(&mut out).map_err(|e| malformed(format!("the status list doesn't decompress: {e}")))?;
    if out.len() as u64 > MAX_LIST_BYTES {
        return Err(invalid("the status list is too big"));
    }
    Ok(out)
}

/// The little of COSE (RFC 9052) and CWT (RFC 8392) a status list needs: a COSE_Sign1 with an `x5chain`, and the
/// status list claims.
pub(crate) mod cose {
    use ciborium::Value as Cbor;
    use owt_didcomm::PublicKey;

    use super::ListClaims;
    use crate::error::{invalid, malformed, Error, Result};
    use crate::signing::Unsigned;
    use crate::status_list::Validity;
    use crate::x509::Certificate;

    const ALG: i128 = 1;
    const TYP: i128 = 16;
    const X5CHAIN: i128 = 33;
    const SUB: i128 = 2;
    const EXP: i128 = 4;
    const IAT: i128 = 6;
    const STATUS_LIST: i128 = 65533;
    const TTL: i128 = 65534;

    pub(crate) struct Sign1 {
        alg: &'static str,
        pub typ: Option<String>,
        pub x5chain: Vec<Certificate>,
        /// The bytes signed (the Sig_structure).
        signed: Vec<u8>,
        signature: Vec<u8>,
        pub payload: Cbor,
    }

    fn label(map: &[(Cbor, Cbor)], key: i128) -> Option<&Cbor> {
        map.iter().find(|(k, _)| k.as_integer().is_some_and(|i| i128::from(i) == key)).map(|(_, v)| v)
    }

    fn text_key<'a>(map: &'a [(Cbor, Cbor)], key: &str) -> Option<&'a Cbor> {
        map.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v)
    }

    fn uint(value: Option<&Cbor>) -> Option<u64> {
        value.and_then(Cbor::as_integer).and_then(|i| u64::try_from(i).ok())
    }

    fn decode(bytes: &[u8]) -> Result<Cbor> {
        ciborium::from_reader(bytes).map_err(|e| malformed(format!("not CBOR: {e}")))
    }

    /// A COSE_Sign1 (tagged) of `payload` to be signed with `alg` (ES256 or EdDSA) by the first of `chain`.
    pub(crate) fn prepare(typ: &str, payload: &Cbor, chain: &[Certificate], alg: &str) -> Result<Unsigned<Vec<u8>>> {
        let encode = |value: &Cbor| {
            let mut bytes = Vec::new();
            ciborium::into_writer(value, &mut bytes).expect("writes to memory");
            bytes
        };
        let alg: i64 = match alg {
            "ES256" => -7,
            "EdDSA" => -8,
            other => return Err(Error::Unsupported(format!("a COSE_Sign1 signed with {other}"))),
        };
        let x5chain = match chain {
            [] => return Err(invalid("a COSE_Sign1 without its signer's certificate")),
            [one] => Cbor::Bytes(one.der().to_vec()),
            many => Cbor::Array(many.iter().map(|c| Cbor::Bytes(c.der().to_vec())).collect()),
        };
        let int = |label: i128| Cbor::Integer(label.try_into().expect("a small number"));
        let protected = Cbor::Bytes(encode(&Cbor::Map(vec![(int(ALG), alg.into()), (int(TYP), typ.into()), (int(X5CHAIN), x5chain)])));
        let payload = Cbor::Bytes(encode(payload));
        let signed = encode(&Cbor::Array(vec!["Signature1".into(), protected.clone(), Cbor::Bytes(vec![]), payload.clone()]));
        Ok(Unsigned::new(signed, move |signature| {
            encode(&Cbor::Tag(18, Box::new(Cbor::Array(vec![protected, Cbor::Map(vec![]), payload, Cbor::Bytes(signature.to_vec())]))))
        }))
    }

    /// What [`status_list_claims`] reads. `lst` is compressed.
    pub(crate) fn status_list_payload(uri: &str, validity: Validity, bits: u32, lst: Vec<u8>) -> Cbor {
        let int = |label: i128| Cbor::Integer(label.try_into().expect("a small number"));
        Cbor::Map(vec![
            (int(SUB), uri.into()),
            (int(EXP), validity.until.into()),
            (int(IAT), validity.from.into()),
            (int(TTL), validity.ttl.into()),
            (int(STATUS_LIST), Cbor::Map(vec![("bits".into(), bits.into()), ("lst".into(), Cbor::Bytes(lst))])),
        ])
    }

    impl Sign1 {
        pub fn parse(bytes: &[u8]) -> Result<Self> {
            let value = match decode(bytes)? {
                Cbor::Tag(18, inner) => *inner,
                other => other,
            };
            let Cbor::Array(parts) = value else { return Err(malformed("not a COSE_Sign1")) };
            let [protected, unprotected, payload, signature] = parts.as_slice() else { return Err(malformed("a COSE_Sign1 has four parts")) };
            let protected_bytes = protected.as_bytes().ok_or_else(|| malformed("COSE protected header"))?.clone();
            let protected_map = if protected_bytes.is_empty() { vec![] } else { decode(&protected_bytes)?.into_map().map_err(|_| malformed("COSE protected header"))? };
            let unprotected_map = unprotected.as_map().cloned().unwrap_or_default();
            let alg = match label(&protected_map, ALG).and_then(Cbor::as_integer).map(i128::from) {
                Some(-7) | Some(-9) => "ES256",
                Some(-35) | Some(-51) => "ES384",
                Some(-8) | Some(-19) => "EdDSA",
                Some(other) => return Err(Error::Unsupported(format!("COSE algorithm {other}"))),
                None => return Err(malformed("the COSE_Sign1 names no algorithm")),
            };
            let typ = label(&protected_map, TYP).and_then(Cbor::as_text).map(str::to_string);
            // x5chain: one certificate (bytes) or several (an array), protected or not
            let x5chain = match label(&protected_map, X5CHAIN).or_else(|| label(&unprotected_map, X5CHAIN)) {
                None => vec![],
                Some(Cbor::Bytes(der)) => vec![Certificate::from_der(der)?],
                Some(Cbor::Array(items)) => items
                    .iter()
                    .map(|c| c.as_bytes().ok_or_else(|| malformed("an x5chain entry is not bytes")).and_then(|der| Certificate::from_der(der)))
                    .collect::<Result<_>>()?,
                Some(_) => return Err(malformed("x5chain")),
            };
            let payload_bytes = payload.as_bytes().ok_or_else(|| malformed("a COSE_Sign1 without its payload"))?.clone();
            let mut signed = Vec::new();
            let structure = Cbor::Array(vec![Cbor::Text("Signature1".into()), Cbor::Bytes(protected_bytes), Cbor::Bytes(vec![]), Cbor::Bytes(payload_bytes.clone())]);
            ciborium::into_writer(&structure, &mut signed).map_err(|e| malformed(format!("COSE: {e}")))?;
            Ok(Self {
                alg,
                typ,
                x5chain,
                signed,
                signature: signature.as_bytes().ok_or_else(|| malformed("COSE signature"))?.clone(),
                payload: decode(&payload_bytes)?,
            })
        }

        /// Check the signature with a certificate's key.
        pub fn verify_certificate(&self, certificate: &Certificate) -> Result<()> {
            certificate.key()?.verify(self.alg, &self.signed, &self.signature).map_err(|_| invalid("the signature doesn't verify"))
        }

        pub fn verify(&self, key: &PublicKey) -> Result<()> {
            key.verify(self.alg, &self.signed, &self.signature).map_err(|_| invalid("the status list's signature doesn't verify"))
        }
    }

    /// The claims of a status list CWT.
    pub(crate) fn status_list_claims(payload: &Cbor) -> Result<ListClaims> {
        let claims = payload.as_map().ok_or_else(|| malformed("the CWT claims are not a map"))?;
        let list = label(claims, STATUS_LIST).and_then(Cbor::as_map).ok_or_else(|| malformed("no status_list in the status list"))?;
        Ok(ListClaims {
            sub: label(claims, SUB).and_then(Cbor::as_text).map(str::to_string),
            iat: uint(label(claims, IAT)),
            exp: uint(label(claims, EXP)),
            ttl: uint(label(claims, TTL)),
            bits: uint(text_key(list, "bits")).ok_or_else(|| malformed("status_list without bits"))?,
            lst: text_key(list, "lst").and_then(Cbor::as_bytes).ok_or_else(|| malformed("status_list without lst"))?.clone(),
        })
    }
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

    fn did_credential(issuer: &str) -> VerifiedSdJwt {
        VerifiedSdJwt {
            compact: String::new(),
            vct: "x".into(),
            iss: issuer.into(),
            issuer_kid: format!("{issuer}#k"),
            issuer_x5c: vec![],
            claims: Map::new(),
            disclosure_paths: vec![],
        }
    }

    // A test PKI (tests/x509/status, made with openssl): a CA; under it an issuer (SAN URI https://issuer.example),
    // a certificate delegated to sign status lists (id-kp-oauthStatusSigning), and one that isn't; another CA
    fn pem(name: &str) -> Certificate {
        Certificate::parse(&std::fs::read_to_string(format!("{}/tests/x509/status/{name}.pem", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap()
    }

    fn signer(name: &str) -> p256::ecdsa::SigningKey {
        let (folder, name) = name.rsplit_once('/').unwrap_or((".", name));
        let keys = std::fs::read_to_string(format!("{}/tests/x509/status/{folder}/keys.txt", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let hex = keys.lines().find_map(|l| l.strip_prefix(&format!("{name} "))).unwrap();
        let hex = &hex[hex.len() - 64..];
        let bytes: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        p256::ecdsa::SigningKey::from_bytes(bytes.as_slice().into()).unwrap()
    }

    fn es256(name: &str, input: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer as _;
        let signature: p256::ecdsa::Signature = signer(name).sign(input);
        signature.to_bytes().to_vec()
    }

    fn x5c_jwt(name: &str, typ: &str, chain: &[&str], claims: &Value) -> String {
        let x5c: Vec<String> = chain.iter().map(|c| pem(c).to_base64()).collect();
        let header = json!({ "alg": "ES256", "typ": typ, "x5c": x5c });
        let input = format!("{}.{}", b64url_encode(header.to_string()), b64url_encode(claims.to_string()));
        format!("{input}.{}", b64url_encode(es256(name, input.as_bytes())))
    }

    fn cwt(name: &str, uri: &str, bits: u8, statuses: &[u8]) -> Vec<u8> {
        use ciborium::Value as C;
        let cbor = |v: &C| {
            let mut out = Vec::new();
            ciborium::into_writer(v, &mut out).unwrap();
            out
        };
        let protected = cbor(&C::Map(vec![
            (C::Integer(1.into()), C::Integer((-7).into())),
            (C::Integer(16.into()), C::Text(STATUS_LIST_CWT_TYP.into())),
            (C::Integer(33.into()), C::Bytes(pem(name).der().to_vec())),
        ]));
        let payload = cbor(&C::Map(vec![
            (C::Integer(2.into()), C::Text(uri.into())),
            (C::Integer(6.into()), C::Integer(NOW.into())),
            (C::Integer(65533.into()), C::Map(vec![(C::Text("bits".into()), C::Integer(bits.into())), (C::Text("lst".into()), C::Bytes(zlib(statuses)))])),
        ]));
        let to_sign = cbor(&C::Array(vec![C::Text("Signature1".into()), C::Bytes(protected.clone()), C::Bytes(vec![]), C::Bytes(payload.clone())]));
        let signature = es256(name, &to_sign);
        cbor(&C::Tag(18, Box::new(C::Array(vec![C::Bytes(protected), C::Map(vec![]), C::Bytes(payload), C::Bytes(signature)]))))
    }

    #[test]
    fn x509_issuers_and_their_lists() {
        let anchors = [pem("ca")];
        // An SD-JWT VC from the X.509 issuer: trusted through its CA, and naming its iss
        let issue = |iss: Option<&str>| {
            let mut claims = json!({ "vct": "https://example.org/Membership", "iat": NOW });
            if let Some(iss) = iss {
                claims["iss"] = json!(iss);
            }
            crate::SdJwt::parse(&format!("{}~", x5c_jwt("issuer", crate::sdjwt::TYP, &["issuer"], &claims))).unwrap()
        };
        let credential = issue(Some("https://issuer.example")).verify_with(&LocalResolver, &anchors, NOW).unwrap();
        assert_eq!(credential.iss, "https://issuer.example");
        assert!(credential.issuer_kid.starts_with("x5c:"));
        assert_eq!(credential.issuer_chain().unwrap()[0], pem("issuer"));
        assert_eq!(issue(None).verify_with(&LocalResolver, &anchors, NOW).unwrap().iss, "Test issuer");
        // An iss that isn't in the certificate says nothing: the issuer is whom the certificate names
        let claimed = issue(Some("https://elsewhere.example")).verify_with(&LocalResolver, &anchors, NOW).unwrap();
        assert_eq!((claimed.iss.as_str(), claimed.claims.get("iss")), ("Test issuer", None));
        assert!(issue(Some("did:web:elsewhere.example")).verify_with(&LocalResolver, &anchors, NOW).is_err());
        assert!(issue(Some("https://issuer.example")).verify_with(&LocalResolver, &[pem("other-ca")], NOW).is_err(), "untrusted");
        assert!(issue(Some("https://issuer.example")).verify(&LocalResolver).is_err(), "no anchors");

        // Its lists: as a JWT or a CWT, signed by the issuer's certificate or a delegated one
        let statuses = [0b0000_0010];
        let claims = json!({ "sub": URI, "iat": NOW, "status_list": { "bits": 1, "lst": b64url_encode(zlib(&statuses)) } });
        let read = |body: &[u8], anchors: &[Certificate]| verify_token_status_list(body, URI, &credential, &LocalResolver, anchors, NOW);
        let list = read(x5c_jwt("issuer", STATUS_LIST_JWT_TYP, &["issuer"], &claims).as_bytes(), &anchors).unwrap();
        assert_eq!((list.status(0).unwrap(), list.status(1).unwrap()), (Status::Valid, Status::Revoked));
        assert!(read(x5c_jwt("delegate", STATUS_LIST_JWT_TYP, &["delegate"], &claims).as_bytes(), &anchors).is_ok());
        let list = read(&cwt("delegate", URI, 1, &statuses), &anchors).unwrap();
        assert_eq!(list.status(1).unwrap(), Status::Revoked);
        assert!(read(&cwt("issuer", URI, 1, &statuses), &anchors).is_ok());
        // Not delegated; under another CA; another list's URI; a tampered signature: refused
        let refused = read(&cwt("plain", URI, 1, &statuses), &anchors).unwrap_err();
        assert!(refused.to_string().contains("delegated"), "{refused}");
        assert!(read(x5c_jwt("plain", STATUS_LIST_JWT_TYP, &["plain"], &claims).as_bytes(), &anchors).is_err());
        // Of an mdoc it may be, if its certificate says of nothing else that it is for that, and is by the same CA
        let of_mdoc = |signer: &str, anchors: &[Certificate]| verify_mdoc_list(&cwt(signer, URI, 1, &statuses), URI, &credential.issuer_x5c, anchors, NOW);
        for signer in ["issuer", "delegate", "plain"] {
            assert_eq!(of_mdoc(signer, &anchors).unwrap().status(1).unwrap(), Status::Revoked, "{signer}");
        }
        assert!(of_mdoc("plain", &[pem("other-ca")]).is_err());
        // A document signer's certificate says it is for documents
        let (signer, ca) = ("../mdoc/mdl", [pem("../mdoc/ca")]);
        let refused = verify_mdoc_list(&cwt(signer, URI, 1, &statuses), URI, &[pem("../mdoc/pid").to_base64()], &ca, NOW).unwrap_err();
        assert!(refused.to_string().contains("delegated"), "{refused}");
        assert!(read(&cwt("delegate", URI, 1, &statuses), &[pem("other-ca")]).is_err());
        assert!(read(&cwt("delegate", "https://issuer.example/status/2", 1, &statuses), &anchors).is_err());
        let mut tampered = cwt("delegate", URI, 1, &statuses);
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(read(&tampered, &anchors).is_err());

        // A DID issuer's credential with an X.509 list, and the reverse: refused
        let key = Ed25519KeyPair::generate();
        let did = did_key(&key.public());
        assert!(verify_token_status_list(&cwt("issuer", URI, 1, &statuses), URI, &did_credential(&did), &LocalResolver, &anchors, NOW).is_err());
        let did_list = token(&key, STATUS_LIST_JWT_TYP, json!({ "iss": did, "sub": URI, "status_list": { "bits": 1, "lst": b64url_encode(zlib(&statuses)) } }));
        assert!(read(did_list.as_bytes(), &anchors).is_err());
    }

    #[test]
    fn a_list_for_mdocs_is_a_cwt() {
        use crate::status_list::{ListKind, StatusList, Validity, MIN_LIST_SIZE};
        let mut list = StatusList::new(URI, ListKind::Token, MIN_LIST_SIZE);
        list.set(5, &Status::Revoked).unwrap();
        list.set(6, &Status::Suspended).unwrap();
        let validity = Validity { from: NOW, until: NOW + 600, ttl: 300 };
        let unsigned = list.token_cwt(validity, &[pem("issuer")], "ES256").unwrap();
        let signature = es256("issuer", unsigned.bytes());
        let body = unsigned.finish(&signature);
        assert_eq!(StatusList::read(&body).unwrap(), list);
        let read = |body: &[u8], now: u64| verify_mdoc_list(body, URI, &[pem("issuer").to_base64()], &[pem("ca")], now);
        let verified = read(&body, NOW).unwrap();
        assert_eq!([4, 5, 6].map(|i| verified.status(i).unwrap()), [Status::Valid, Status::Revoked, Status::Suspended]);
        assert_eq!((verified.ttl, verified.issued_at, verified.expires_at), (Some(300), Some(NOW), Some(NOW + 600)));
        assert!(read(&body, NOW + 6000).is_err(), "expired");
        // As ISO/IEC 18013-5 has it: 1 bit
        let mut list = StatusList::new(URI, ListKind::TokenRevocation, MIN_LIST_SIZE);
        assert!(list.set(5, &Status::Suspended).is_err());
        list.set(5, &Status::Revoked).unwrap();
        let unsigned = list.token_cwt(validity, &[pem("issuer")], "ES256").unwrap();
        let signature = es256("issuer", unsigned.bytes());
        let body = unsigned.finish(&signature);
        assert_eq!(StatusList::read(&body).unwrap(), list);
        let verified = read(&body, NOW).unwrap();
        assert_eq!((verified.bits, [4, 5, 6].map(|i| verified.status(i).unwrap())), (1, [Status::Valid, Status::Revoked, Status::Valid]));
        assert!(list.token_cwt(validity, &[], "ES256").is_err() && list.token_cwt(validity, &[pem("issuer")], "ES384").is_err());
    }

    #[test]
    fn token_status_list() {
        let key = Ed25519KeyPair::generate();
        let issuer = did_key(&key.public());
        // The draft's example: 2-bit statuses [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3] = c9 44 f9
        let lst = b64url_encode(zlib(&[0xc9, 0x44, 0xf9]));
        let claims = json!({ "iss": issuer, "sub": URI, "iat": NOW, "ttl": 300, "status_list": { "bits": 2, "lst": lst } });
        let list = verify_token_status_list(token(&key, STATUS_LIST_JWT_TYP, claims.clone()).as_bytes(), URI, &did_credential(&issuer), &LocalResolver, &[], NOW).unwrap();
        let values: Vec<u8> = (0..12).map(|i| list.value(i).unwrap()).collect();
        assert_eq!(values, [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3]);
        assert_eq!(list.status(0).unwrap(), Status::Revoked);
        assert_eq!(list.status(1).unwrap(), Status::Suspended);
        assert_eq!(list.status(2).unwrap(), Status::Valid);
        assert_eq!(list.status(3).unwrap(), Status::Other { value: 3, message: None });
        assert!(list.value(12).is_err(), "past the end");
        assert_eq!(list.ttl, Some(300));

        // Another list's URI, another signer, another typ, expired: refused
        assert!(verify_token_status_list(token(&key, STATUS_LIST_JWT_TYP, claims.clone()).as_bytes(), "https://issuer.example/status/2", &did_credential(&issuer), &LocalResolver, &[], NOW).is_err());
        let other = Ed25519KeyPair::generate();
        assert!(verify_token_status_list(token(&other, STATUS_LIST_JWT_TYP, claims.clone()).as_bytes(), URI, &did_credential(&issuer), &LocalResolver, &[], NOW).is_err());
        assert!(verify_token_status_list(token(&key, "JWT", claims.clone()).as_bytes(), URI, &did_credential(&issuer), &LocalResolver, &[], NOW).is_err());
        let mut expired = claims;
        expired["exp"] = json!(NOW - 3600);
        assert!(verify_token_status_list(token(&key, STATUS_LIST_JWT_TYP, expired).as_bytes(), URI, &did_credential(&issuer), &LocalResolver, &[], NOW).is_err());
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
