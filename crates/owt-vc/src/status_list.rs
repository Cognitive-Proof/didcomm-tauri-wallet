//! Status lists as their issuer keeps and publishes them. Reading the status of a credential is in [`crate::status`].

use std::io::Write;

use base64::Engine;
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::jws::Jwt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::error::{invalid, malformed, Result};
use crate::signing::Unsigned;
use crate::status::{cose, inflate, Status, STATUS_LIST_CWT_TYP};
use crate::time::format_datetime;
use crate::w3c::CREDENTIALS_V2_CONTEXT;
use crate::x509::Certificate;

/// The fewest entries a list may have, so that fetching one says little about whose status is asked for (Bitstring
/// Status List, "Herd privacy").
pub const MIN_LIST_SIZE: u32 = 131_072;

/// The kind of a list, and with it what its entries can say.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ListKind {
    /// A Token Status List, 2 bits an entry: valid, revoked or suspended.
    Token,
    /// A Token Status List, 1 bit an entry: valid or revoked, which is all that ISO/IEC 18013-5 has for mdocs.
    TokenRevocation,
    /// A Bitstring Status List for revocation, 1 bit an entry.
    Revocation,
    /// A Bitstring Status List for suspension, 1 bit an entry.
    Suspension,
}

impl ListKind {
    fn bits(&self) -> u32 {
        match self {
            Self::Token => 2,
            Self::TokenRevocation | Self::Revocation | Self::Suspension => 1,
        }
    }

    /// The `statusPurpose` of a Bitstring list.
    pub fn purpose(&self) -> Option<&'static str> {
        match self {
            Self::Token | Self::TokenRevocation => None,
            Self::Revocation => Some("revocation"),
            Self::Suspension => Some("suspension"),
        }
    }
}

/// How long a list is good for, in seconds since the epoch; and how long, in seconds, it may be cached.
#[derive(Clone, Copy, Debug)]
pub struct Validity {
    pub from: u64,
    pub until: u64,
    pub ttl: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusList {
    /// Where it is published. It names itself so.
    pub uri: String,
    pub kind: ListKind,
    bytes: Vec<u8>,
}

impl StatusList {
    /// A list of at least `size` entries, all valid.
    pub fn new(uri: impl Into<String>, kind: ListKind, size: u32) -> Self {
        let bytes = vec![0; (size as usize * kind.bits() as usize).div_ceil(8)];
        Self { uri: uri.into(), kind, bytes }
    }

    pub fn size(&self) -> u64 {
        self.bytes.len() as u64 * 8 / u64::from(self.kind.bits())
    }

    /// The byte of an entry, and how far its value is shifted in it.
    fn place(&self, index: u32) -> Option<(usize, u32)> {
        let bit = index as usize * self.kind.bits() as usize;
        // Token lists count from the least significant bit, Bitstring lists from the most
        let shift = if self.kind.purpose().is_none() { bit % 8 } else { 7 - bit % 8 };
        (bit / 8 < self.bytes.len()).then_some((bit / 8, shift as u32))
    }

    fn mask(&self) -> u8 {
        (1 << self.kind.bits()) - 1
    }

    pub fn set(&mut self, index: u32, status: &Status) -> Result<()> {
        let value = match (&self.kind, status) {
            (_, Status::Valid) => 0,
            (ListKind::Token | ListKind::TokenRevocation | ListKind::Revocation, Status::Revoked) | (ListKind::Suspension, Status::Suspended) => 1,
            (ListKind::Token, Status::Suspended) => 2,
            (kind, status) => return Err(invalid(format!("a {kind:?} list can't say {status:?}"))),
        };
        let (byte, shift) = self.place(index).ok_or_else(|| invalid(format!("status index {index} is past the end of the list")))?;
        self.bytes[byte] = self.bytes[byte] & !(self.mask() << shift) | value << shift;
        Ok(())
    }

    fn is_revoked(&self, index: u32) -> bool {
        self.kind != ListKind::Suspension && self.place(index).is_some_and(|(byte, shift)| self.bytes[byte] >> shift & self.mask() == 1)
    }

    /// Whether this may be published in place of `published`: the same list, that takes no revocation back.
    pub fn may_replace(&self, published: &Self) -> Result<()> {
        if (&self.uri, &self.kind, self.bytes.len()) != (&published.uri, &published.kind, published.bytes.len()) {
            return Err(invalid(format!("the list published as {} is another one", published.uri)));
        }
        let size = self.size() as u32;
        match (0..size).find(|index| published.is_revoked(*index) && !self.is_revoked(*index)) {
            Some(index) => Err(invalid(format!("entry {index} of {} is published as revoked: that can't be taken back", self.uri))),
            None => Ok(()),
        }
    }

    fn zlib(&self) -> Vec<u8> {
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        zlib.write_all(&self.bytes).expect("writes to memory");
        zlib.finish().expect("writes to memory")
    }

    /// A Token Status List CWT, as ISO/IEC 18013-5 has it for mdocs: to be signed with `alg` by the first of `chain`, whose
    /// certificates it carries in its protected header.
    pub fn token_cwt(&self, validity: Validity, chain: &[Certificate], alg: &str) -> Result<Unsigned<Vec<u8>>> {
        cose::prepare(STATUS_LIST_CWT_TYP, &cose::status_list_payload(&self.uri, validity, self.kind.bits(), self.zlib()), chain, alg)
    }

    /// The claims of a Token Status List JWT.
    pub fn token_claims(&self, issuer: Option<&str>, validity: Validity) -> Value {
        let lst = b64url_encode(self.zlib());
        let mut claims = json!({
            "sub": self.uri, "iat": validity.from, "exp": validity.until, "ttl": validity.ttl,
            "status_list": { "bits": self.kind.bits(), "lst": lst },
        });
        if let Some(issuer) = issuer {
            claims["iss"] = json!(issuer);
        }
        claims
    }

    /// The Bitstring Status List credential, unsigned.
    pub fn credential(&self, issuer: &str, validity: Validity) -> Value {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gzip.write_all(&self.bytes).expect("writes to memory");
        json!({
            "@context": [CREDENTIALS_V2_CONTEXT],
            "id": self.uri,
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "issuer": issuer,
            "validFrom": format_datetime(validity.from as i64),
            "validUntil": format_datetime(validity.until as i64),
            "credentialSubject": {
                "id": format!("{}#list", self.uri),
                "type": "BitstringStatusList",
                "statusPurpose": self.kind.purpose(),
                "encodedList": format!("u{}", b64url_encode(gzip.finish().expect("writes to memory"))),
                "ttl": validity.ttl * 1000,
            },
        })
    }

    /// A list as [`Self::token_claims`], [`Self::token_cwt`] and [`Self::credential`] have it, once signed: a JWT, a CWT, or
    /// a JSON-LD credential.
    /// Its signature is not checked: this is for its issuer, who has it from where they put it.
    pub fn read(published: &[u8]) -> Result<Self> {
        let document: Map<String, Value> = match std::str::from_utf8(published).ok().filter(|text| text.starts_with("ey")) {
            Some(jwt) => Jwt::parse(jwt.trim())?.claims,
            None if !published.starts_with(b"{") => {
                let list = cose::status_list_claims(&cose::Sign1::parse(published)?.payload)?;
                let kind = token_kind(list.bits)?;
                let bytes = inflate(flate2::read::ZlibDecoder::new(list.lst.as_slice()))?;
                return Ok(Self { uri: list.sub.ok_or_else(|| malformed("not a status list"))?, kind, bytes });
            }
            None => serde_json::from_slice(published)?,
        };
        let text = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_string).ok_or_else(|| malformed("not a status list"));
        let decode = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).map_err(|_| malformed("the list is not base64url"));
        if let Some(list) = document.get("status_list") {
            let kind = token_kind(list.get("bits").and_then(Value::as_u64).unwrap_or_default())?;
            let bytes = inflate(flate2::read::ZlibDecoder::new(decode(&text(list.get("lst"))?)?.as_slice()))?;
            return Ok(Self { uri: text(document.get("sub"))?, kind, bytes });
        }
        let subject = document.get("credentialSubject").ok_or_else(|| malformed("not a status list"))?;
        let kind = match text(subject.get("statusPurpose"))?.as_str() {
            "revocation" => ListKind::Revocation,
            "suspension" => ListKind::Suspension,
            other => return Err(malformed(format!("a list for {other}"))),
        };
        let encoded = text(subject.get("encodedList"))?;
        let bytes = inflate(flate2::read::GzDecoder::new(decode(encoded.strip_prefix('u').unwrap_or_default())?.as_slice()))?;
        Ok(Self { uri: text(document.get("id"))?, kind, bytes })
    }
}

fn token_kind(bits: u64) -> Result<ListKind> {
    match bits {
        1 => Ok(ListKind::TokenRevocation),
        2 => Ok(ListKind::Token),
        _ => Err(malformed("a status list of neither 1 nor 2 bits an entry")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{read_bitstring_status, verify_list_for, StatusReference};
    use crate::{signing, w3c};
    use owt_didcomm::did::key::{did_key, did_key_url};
    use owt_didcomm::{LocalResolver, P256KeyPair, SigningKey};

    const URI: &str = "https://status.example/lists/1";
    const VALIDITY: Validity = Validity { from: 1_800_000_000, until: 1_800_600_000, ttl: 300 };

    fn list(kind: ListKind, set: &[(u32, Status)]) -> StatusList {
        let mut list = StatusList::new(URI, kind, MIN_LIST_SIZE);
        for (index, status) in set {
            list.set(*index, status).unwrap();
        }
        list
    }

    #[test]
    fn what_is_written_is_what_verifiers_read() {
        let key: SigningKey = P256KeyPair::generate().into();
        let (did, kid) = (did_key(&key.public()), did_key_url(&key.public()));
        let last = MIN_LIST_SIZE - 1;

        let ours = list(ListKind::Token, &[(0, Status::Revoked), (1, Status::Suspended), (last, Status::Revoked)]);
        let header = json!({ "typ": "statuslist+jwt", "kid": kid });
        let jwt = signing::jwt(header.as_object().unwrap(), &ours.token_claims(Some(&did), VALIDITY), "ES256").unwrap().sign(&key);
        let read = verify_list_for(jwt.as_bytes(), URI, &did, &[], &LocalResolver, &[], VALIDITY.from).unwrap();
        for (index, expected) in [(0, Status::Revoked), (1, Status::Suspended), (2, Status::Valid), (last, Status::Revoked)] {
            assert_eq!(read.status(index.into()).unwrap(), expected, "{index}");
        }
        assert!(read.status(MIN_LIST_SIZE.into()).is_err());
        assert_eq!((read.ttl, read.expires_at), (Some(300), Some(VALIDITY.until)));
        assert_eq!(StatusList::read(jwt.as_bytes()).unwrap(), ours);

        for (kind, bad) in [(ListKind::Revocation, Status::Revoked), (ListKind::Suspension, Status::Suspended)] {
            let ours = list(kind.clone(), &[(0, bad.clone()), (9, bad.clone()), (last, bad.clone())]);
            let jwt = w3c::prepare_jwt(&ours.credential(&did, VALIDITY), &kid, "ES256").unwrap().sign(&key);
            let read = w3c::verify_jwt_credential(&jwt, &LocalResolver, VALIDITY.from).unwrap();
            for (index, expected) in [(0, &bad), (1, &Status::Valid), (9, &bad), (last, &bad)] {
                let reference = StatusReference::Bitstring { list: URI.into(), index: index.into(), purpose: kind.purpose().unwrap().into(), size: 1 };
                assert_eq!(read_bitstring_status(&read, &reference, &did).unwrap(), *expected, "{index}");
            }
            assert_eq!(StatusList::read(jwt.as_bytes()).unwrap(), ours);
        }
    }

    #[test]
    fn no_revocation_is_taken_back() {
        for kind in [ListKind::Token, ListKind::TokenRevocation, ListKind::Revocation] {
            let published = list(kind.clone(), &[(5, Status::Revoked)]);
            list(kind.clone(), &[(5, Status::Revoked), (6, Status::Revoked)]).may_replace(&published).unwrap();
            assert!(list(kind.clone(), &[(6, Status::Revoked)]).may_replace(&published).is_err());
            let mut elsewhere = published.clone();
            elsewhere.uri.push('0');
            assert!(elsewhere.may_replace(&published).is_err());
            assert!(StatusList::new(URI, kind, 2 * MIN_LIST_SIZE).may_replace(&published).is_err());
        }
        // Revoked can't become suspended, but a suspension ends
        assert!(list(ListKind::Token, &[(5, Status::Suspended)]).may_replace(&list(ListKind::Token, &[(5, Status::Revoked)])).is_err());
        for kind in [ListKind::Token, ListKind::Suspension] {
            list(kind.clone(), &[]).may_replace(&list(kind, &[(5, Status::Suspended)])).unwrap();
        }
        assert!(StatusList::new(URI, ListKind::Suspension, 8).set(1, &Status::Revoked).is_err());
    }
}
