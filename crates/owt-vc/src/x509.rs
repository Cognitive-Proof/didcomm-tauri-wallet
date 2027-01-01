//! X.509 certificates, as OpenID4VP verifiers and SD-JWT VC issuers present them (`x5c`), and as status lists are
//! signed with them: parsing, the names, key and key purposes they carry, and validating a chain up to a
//! certificate the wallet trusts.
//!
//! Signatures: ECDSA P-256 with SHA-256 and Ed25519, the algorithms of HAIP and the EUDI registrars. Revocation is
//! read from complete CRLs ([`Certificate::is_revoked`]), which so far only CAWG chains are checked against; no OCSP.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::PublicKey;
use sha2::{Digest, Sha256};
use x509_cert::der::asn1::{Ia5StringRef, ObjectIdentifier, PrintableStringRef, Utf8StringRef};
use x509_cert::der::{Decode, DecodePem, Encode};
use x509_cert::crl::CertificateList;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{BasicConstraints, CrlDistributionPoints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName};

use crate::error::{malformed, Error, Result};

const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const CERTIFICATE_POLICIES: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32");
const CRL_DISTRIBUTION_POINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.31");
/// A CRL older than this says nothing, whatever its next update.
const MAX_CRL_AGE: u64 = 24 * 60 * 60;
const EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
/// The subject attributes that have a name here, as CAWG's enrollment protocol calls them.
const SUBJECT_ATTRIBUTES: [(&str, &str); 7] = [
    ("2.5.4.3", "commonName"),
    ("2.5.4.42", "givenName"),
    ("2.5.4.4", "surname"),
    ("2.5.4.65", "pseudonym"),
    ("2.5.4.10", "organizationName"),
    ("2.5.4.97", "organizationIdentifier"),
    ("2.5.4.12", "title"),
];
/// id-kp-oauthStatusSigning: a certificate delegated to sign status lists (draft-ietf-oauth-status-list).
pub const OAUTH_STATUS_SIGNING: &str = "1.3.6.1.5.5.7.3.45";

fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

/// The policies in a certificatePolicies extension: SEQUENCE OF SEQUENCE { OID, … }. `x509_cert` reads no OID with a part
/// over 32 bits, which those made from a UUID (2.25.…) have.
fn read_policies(der: &[u8]) -> Option<Vec<String>> {
    /// The contents of the first element, which must have this tag, and what follows it.
    fn element(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&[found, first], rest) = der.split_first_chunk::<2>()?;
        let (len, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81 => (usize::from(*rest.first()?), &rest[1..]),
            0x82 => (usize::from(u16::from_be_bytes(*rest.first_chunk()?)), &rest[2..]),
            _ => return None,
        };
        (found == tag).then_some(())?;
        rest.split_at_checked(len)
    }
    let (mut list, []) = element(der, 0x30)? else { return None };
    let mut policies = vec![];
    while !list.is_empty() {
        let (policy, rest) = element(list, 0x30)?;
        policies.push(dotted(element(policy, 0x06)?.0)?);
        list = rest;
    }
    Some(policies)
}

/// An OID's contents as dotted text, with parts of up to 128 bits.
fn dotted(oid: &[u8]) -> Option<String> {
    let mut parts: Vec<u128> = vec![];
    let mut part: Option<u128> = None;
    for byte in oid {
        let high = part.unwrap_or_default();
        // A part has no leading zeros
        if (part.is_none() && *byte == 0x80) || high >> 121 != 0 {
            return None;
        }
        let value = high << 7 | u128::from(byte & 0x7f);
        part = (byte & 0x80 != 0).then_some(value);
        if part.is_none() {
            parts.push(value);
        }
    }
    let (first, rest) = parts.split_first().filter(|_| part.is_none())?;
    let top = (*first / 40).min(2);
    Some([top, first - top * 40].iter().chain(rest).map(u128::to_string).collect::<Vec<_>>().join("."))
}

/// A parsed certificate and its DER encoding.
#[derive(Clone, Debug)]
pub struct Certificate {
    der: Vec<u8>,
    cert: x509_cert::Certificate,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Certificate {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let cert = x509_cert::Certificate::from_der(der).map_err(|e| malformed(format!("certificate: {e}")))?;
        Ok(Self { der: der.to_vec(), cert })
    }

    /// From an `x5c` entry: standard base64 of the DER.
    pub fn from_base64(text: &str) -> Result<Self> {
        let der = STANDARD.decode(text.trim()).map_err(|_| malformed("certificate: not base64"))?;
        Self::from_der(&der)
    }

    /// From PEM (`-----BEGIN CERTIFICATE-----`) or base64 DER, as a user pastes it.
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.starts_with("-----BEGIN") {
            let cert = x509_cert::Certificate::from_pem(text.as_bytes()).map_err(|e| malformed(format!("certificate: {e}")))?;
            let der = cert.to_der().map_err(|e| malformed(format!("certificate: {e}")))?;
            return Ok(Self { der, cert });
        }
        Self::from_base64(text)
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(&self.der)
    }

    /// The SHA-256 of the DER, base64url: what an `x509_hash` client identifier names.
    pub fn sha256(&self) -> String {
        b64url_encode(Sha256::digest(&self.der))
    }

    pub fn subject(&self) -> String {
        self.cert.tbs_certificate.subject.to_string()
    }

    /// The subject's attributes in order, as `(type, value)`. A type that has no name here is its OID.
    pub fn subject_attributes(&self) -> Result<Vec<(String, String)>> {
        let attributes = self.cert.tbs_certificate.subject.0.iter().flat_map(|part| part.0.iter());
        attributes
            .map(|a| {
                let oid = a.oid.to_string();
                let kind = SUBJECT_ATTRIBUTES.iter().find(|(known, _)| *known == oid).map_or(oid.as_str(), |(_, name)| name).to_string();
                let text = |v: &x509_cert::attr::AttributeValue| {
                    let utf8 = v.decode_as::<Utf8StringRef>().ok().map(|s| s.as_str().to_string());
                    let printable = || v.decode_as::<PrintableStringRef>().ok().map(|s| s.as_str().to_string());
                    utf8.or_else(printable).or_else(|| v.decode_as::<Ia5StringRef>().ok().map(|s| s.as_str().to_string()))
                };
                let value = text(&a.value).ok_or_else(|| malformed(format!("certificate: the subject's {kind} is not text")))?;
                Ok((kind, value))
            })
            .collect()
    }

    /// Whether its Subject Alternative Name has its subject, and nothing else.
    pub fn alternative_name_is_subject(&self) -> bool {
        let names = self.extension(SUBJECT_ALT_NAME).and_then(|der| SubjectAltName::from_der(der).ok()).map(|san| san.0).unwrap_or_default();
        matches!(names.as_slice(), [GeneralName::DirectoryName(name)] if *name == self.cert.tbs_certificate.subject)
    }

    /// The OIDs of its extensions, in order.
    pub fn extensions(&self) -> Vec<String> {
        self.cert.tbs_certificate.extensions.iter().flatten().map(|e| e.extn_id.to_string()).collect()
    }

    pub fn issuer(&self) -> String {
        self.cert.tbs_certificate.issuer.to_string()
    }

    /// The subject's common name, if it has one.
    pub fn common_name(&self) -> Option<String> {
        self.subject().split(',').find_map(|part| part.trim().strip_prefix("CN=").map(str::to_string))
    }

    fn validity(&self) -> (u64, u64) {
        let validity = &self.cert.tbs_certificate.validity;
        (validity.not_before.to_unix_duration().as_secs(), validity.not_after.to_unix_duration().as_secs())
    }

    /// When it begins, as Unix seconds.
    pub fn not_before(&self) -> u64 {
        self.validity().0
    }

    /// When it ends, as Unix seconds.
    pub fn not_after(&self) -> u64 {
        self.validity().1
    }

    /// Its key, if it is one a DID can hold too (P-256 or Ed25519).
    pub fn public_key(&self) -> Result<PublicKey> {
        match self.key()? {
            CertificateKey::Key(key) => Ok(key),
            CertificateKey::P384(_) => Err(Error::Unsupported("a P-384 certificate key here".into())),
        }
    }

    /// Its key, for checking signatures: P-256, P-384 or Ed25519.
    pub fn key(&self) -> Result<CertificateKey> {
        let spki = &self.cert.tbs_certificate.subject_public_key_info;
        let bits = spki.subject_public_key.as_bytes().ok_or_else(|| malformed("certificate key"))?;
        match spki.algorithm.oid {
            EC_PUBLIC_KEY => match spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as::<ObjectIdentifier>().ok()) {
                Some(PRIME256V1) => Ok(CertificateKey::Key(PublicKey::p256_from_sec1(bits)?)),
                Some(SECP384R1) => Ok(CertificateKey::P384(p384::ecdsa::VerifyingKey::from_sec1_bytes(bits).map_err(|_| malformed("P-384 certificate key"))?)),
                _ => Err(Error::Unsupported("a certificate EC key on a curve other than P-256 or P-384".into())),
            },
            ED25519 => Ok(CertificateKey::Key(PublicKey::Ed25519(bits.try_into().map_err(|_| malformed("Ed25519 certificate key"))?))),
            other => Err(Error::Unsupported(format!("certificate key algorithm {other}"))),
        }
    }

    fn extension(&self, oid: ObjectIdentifier) -> Option<&[u8]> {
        self.cert.tbs_certificate.extensions.as_ref()?.iter().find(|e| e.extn_id == oid).map(|e| e.extn_value.as_bytes())
    }

    /// The DNS names in its Subject Alternative Name.
    pub fn dns_names(&self) -> Vec<String> {
        let Some(san) = self.extension(SUBJECT_ALT_NAME).and_then(|der| SubjectAltName::from_der(der).ok()) else { return Vec::new() };
        san.0
            .into_iter()
            .filter_map(|name| match name {
                GeneralName::DnsName(dns) => Some(dns.to_string()),
                _ => None,
            })
            .collect()
    }

    /// The URIs in its Subject Alternative Name.
    pub fn uris(&self) -> Vec<String> {
        let Some(san) = self.extension(SUBJECT_ALT_NAME).and_then(|der| SubjectAltName::from_der(der).ok()) else { return Vec::new() };
        san.0
            .into_iter()
            .filter_map(|name| match name {
                GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
                _ => None,
            })
            .collect()
    }

    /// The email addresses (rfc822Name) in its Subject Alternative Name.
    pub fn emails(&self) -> Vec<String> {
        let Some(san) = self.extension(SUBJECT_ALT_NAME).and_then(|der| SubjectAltName::from_der(der).ok()) else { return Vec::new() };
        san.0
            .into_iter()
            .filter_map(|name| match name {
                GeneralName::Rfc822Name(email) => Some(email.to_string()),
                _ => None,
            })
            .collect()
    }

    /// Its serial number, as lowercase hex without leading zero bytes.
    pub fn serial_hex(&self) -> String {
        let bytes = self.cert.tbs_certificate.serial_number.as_bytes();
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len().saturating_sub(1));
        bytes[start..].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Its extended key usages (OIDs, dotted).
    pub fn extended_key_usages(&self) -> Vec<String> {
        self.extension(EXTENDED_KEY_USAGE)
            .and_then(|der| ExtendedKeyUsage::from_der(der).ok())
            .map(|eku| eku.0.iter().map(ToString::to_string).collect())
            .unwrap_or_default()
    }

    /// Its certificate policies (OIDs, dotted): among them how a CA checked who it is for.
    pub fn policies(&self) -> Vec<String> {
        self.extension(CERTIFICATE_POLICIES).and_then(read_policies).unwrap_or_default()
    }

    /// Whether it says what it is for (extended key usage), be it something we can't read.
    pub fn has_extended_key_usage(&self) -> bool {
        self.extension(EXTENDED_KEY_USAGE).is_some()
    }

    /// Whether its key may make signatures (keyUsage digitalSignature, or no keyUsage at all).
    pub fn may_sign(&self) -> bool {
        match self.extension(KEY_USAGE) {
            None => true,
            Some(der) => KeyUsage::from_der(der).is_ok_and(|ku| ku.0.contains(KeyUsages::DigitalSignature)),
        }
    }

    /// Whether it is delegated to sign status lists for its CA's issuers: id-kp-oauthStatusSigning, and a key that
    /// may sign.
    pub fn signs_status_lists(&self) -> bool {
        self.may_sign() && self.extended_key_usages().iter().any(|u| u == OAUTH_STATUS_SIGNING)
    }

    /// Whether it may sign certificates (basicConstraints cA).
    pub fn is_ca(&self) -> bool {
        self.extension(BASIC_CONSTRAINTS).and_then(|der| BasicConstraints::from_der(der).ok()).is_some_and(|b| b.ca)
    }

    /// Where its issuer publishes the complete list of what it revoked (cRLDistributionPoints).
    pub fn crl_urls(&self) -> Vec<String> {
        let Some(points) = self.extension(CRL_DISTRIBUTION_POINTS).and_then(|der| CrlDistributionPoints::from_der(der).ok()) else { return Vec::new() };
        let names = points.0.into_iter().filter(|p| p.reasons.is_none() && p.crl_issuer.is_none()).filter_map(|p| match p.distribution_point {
            Some(DistributionPointName::FullName(names)) => Some(names),
            _ => None,
        });
        names
            .flatten()
            .filter_map(|name| match name {
                GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
                _ => None,
            })
            .collect()
    }

    /// Whether `crl` (DER) lists it. An error if that can't be told: the list must be complete, signed by `issuer`
    /// itself, and made in the day before `now`.
    pub fn is_revoked(&self, issuer: &Certificate, crl: &[u8], now: u64) -> Result<bool> {
        let list = CertificateList::from_der(crl).map_err(|e| malformed(format!("CRL: {e}")))?;
        let tbs = &list.tbs_cert_list;
        if self.cert.tbs_certificate.issuer != tbs.issuer || issuer.cert.tbs_certificate.subject != tbs.issuer {
            return Err(invalid("the CRL is another issuer's"));
        }
        if !issuer.extension(KEY_USAGE).is_none_or(|der| KeyUsage::from_der(der).is_ok_and(|ku| ku.0.contains(KeyUsages::CRLSign))) {
            return Err(invalid(format!("{} may not sign CRLs", issuer.subject())));
        }
        let signed = tbs.to_der().map_err(|e| malformed(format!("CRL: {e}")))?;
        issuer.check_signature(list.signature_algorithm.oid, &signed, list.signature.as_bytes().ok_or_else(|| malformed("CRL signature"))?)?;
        let made = tbs.this_update.to_unix_duration().as_secs();
        if made > now || now - made >= MAX_CRL_AGE || tbs.next_update.is_none_or(|t| t.to_unix_duration().as_secs() <= now) {
            return Err(invalid("the CRL is not current"));
        }
        // A list for some certificates or reasons only, of changes, or for other issuers says so in a critical extension
        let entries = || tbs.revoked_certificates.iter().flatten();
        if tbs.crl_extensions.iter().chain(entries().filter_map(|e| e.crl_entry_extensions.as_ref())).flatten().any(|e| e.critical) {
            return Err(Error::Unsupported("a CRL that is not a complete list of its issuer's".into()));
        }
        Ok(entries().any(|e| e.serial_number == self.cert.tbs_certificate.serial_number))
    }

    fn check_validity(&self, now: u64) -> Result<()> {
        let (not_before, not_after) = self.validity();
        if now < not_before {
            return Err(invalid(format!("the certificate {} is not valid yet", self.subject())));
        }
        if now > not_after {
            return Err(invalid(format!("the certificate {} has expired", self.subject())));
        }
        Ok(())
    }

    /// Whether `issuer` names this certificate's issuer and signed it.
    fn check_signed_by(&self, issuer: &Certificate) -> Result<()> {
        if self.cert.tbs_certificate.issuer != issuer.cert.tbs_certificate.subject {
            return Err(invalid(format!("{} is not issued by {}", self.subject(), issuer.subject())));
        }
        let tbs = self.cert.tbs_certificate.to_der().map_err(|e| malformed(format!("certificate: {e}")))?;
        let signature = self.cert.signature.as_bytes().ok_or_else(|| malformed("certificate signature"))?;
        issuer.check_signature(self.cert.signature_algorithm.oid, &tbs, signature)
    }

    /// Check a signature that its key made, on a certificate or a CRL.
    fn check_signature(&self, algorithm: ObjectIdentifier, tbs: &[u8], signature: &[u8]) -> Result<()> {
        let key = self.key()?;
        match (algorithm, &key) {
            (ECDSA_WITH_SHA256, CertificateKey::Key(PublicKey::P256(_))) => {
                let raw = p256::ecdsa::Signature::from_der(signature).map_err(|_| malformed("ECDSA certificate signature"))?;
                key.verify("ES256", tbs, &raw.to_bytes())
            }
            (ECDSA_WITH_SHA384, CertificateKey::P384(_)) => {
                let raw = p384::ecdsa::Signature::from_der(signature).map_err(|_| malformed("ECDSA certificate signature"))?;
                key.verify("ES384", tbs, &raw.to_bytes())
            }
            (ED25519, CertificateKey::Key(PublicKey::Ed25519(_))) => key.verify("EdDSA", tbs, signature),
            (alg, _) => Err(Error::Unsupported(format!("certificate signature {alg} with a {} key", key.crv()))),
        }
    }
}

/// A certificate's key: one a DID can hold, or P-384 (which only X.509 certificates bring here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateKey {
    Key(PublicKey),
    P384(p384::ecdsa::VerifyingKey),
}

impl CertificateKey {
    pub fn crv(&self) -> &'static str {
        match self {
            CertificateKey::Key(key) => key.crv(),
            CertificateKey::P384(_) => "P-384",
        }
    }

    /// Check a JOSE-style signature (`alg` ES256, ES384 or EdDSA; ECDSA as r‖s).
    pub fn verify(&self, alg: &str, message: &[u8], signature: &[u8]) -> Result<()> {
        match (alg, self) {
            ("ES384", CertificateKey::P384(key)) => {
                use p384::ecdsa::signature::Verifier as _;
                let signature = p384::ecdsa::Signature::from_slice(signature).map_err(|_| invalid("not an ES384 signature"))?;
                key.verify(message, &signature).map_err(|_| invalid("invalid ES384 signature"))
            }
            (alg, CertificateKey::Key(key)) => Ok(key.verify(alg, message, signature)?),
            (alg, key) => Err(Error::Unsupported(format!("alg {alg} with a {} key", key.crv()))),
        }
    }
}

/// The certificates of a PEM chain (`application/pem-certificate-chain`), in order.
pub fn parse_pem_chain(text: &str) -> Result<Vec<Certificate>> {
    const END: &str = "-----END CERTIFICATE-----";
    let mut chain = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let end = rest[start..].find(END).ok_or_else(|| malformed("certificate chain: an unterminated PEM block"))? + start + END.len();
        chain.push(Certificate::parse(&rest[start..end])?);
        rest = &rest[end..];
    }
    if chain.is_empty() {
        return Err(malformed("certificate chain: no certificates"));
    }
    Ok(chain)
}

fn der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes: Vec<u8> = len.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend(bytes);
    out
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_length(content.len()));
    out.extend_from_slice(content);
    out
}

/// A PKCS#10 certificate request for an Ed25519 key, subject `CN=<common_name>`, signed by `sign` (the key's own
/// signature over the request info).
pub fn ed25519_csr(public: &[u8; 32], common_name: &str, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
    const ED25519_OID: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
    const COMMON_NAME_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let algorithm = der(0x30, &ED25519_OID);
    let attribute = der(0x30, &[COMMON_NAME_OID.as_slice(), &der(0x0c, common_name.as_bytes())].concat());
    let subject = der(0x30, &der(0x31, &attribute));
    let key = der(0x03, &[&[0u8][..], public].concat());
    let spki = der(0x30, &[algorithm.as_slice(), &key].concat());
    let info = der(0x30, &[&[0x02, 0x01, 0x00][..], &subject, &spki, &[0xa0, 0x00]].concat());
    let signature = der(0x03, &[vec![0u8], sign(&info)].concat());
    der(0x30, &[info, algorithm, signature].concat())
}

/// Validate `chain` (leaf first, as `x5c` has it) at `now`: each certificate in its validity period and signed by
/// the next, which must be a CA, and the last one a trust anchor or signed by one. Returns the anchor.
pub fn verify_chain<'a>(chain: &[Certificate], anchors: &'a [Certificate], now: u64) -> Result<&'a Certificate> {
    let leaf = chain.first().ok_or_else(|| malformed("an empty certificate chain"))?;
    leaf.check_validity(now)?;
    for pair in chain.windows(2) {
        let (child, parent) = (&pair[0], &pair[1]);
        if let Some(anchor) = anchors.iter().find(|a| *a == child) {
            return Ok(anchor);
        }
        parent.check_validity(now)?;
        if !parent.is_ca() {
            return Err(invalid(format!("{} signs certificates but is not a CA", parent.subject())));
        }
        child.check_signed_by(parent)?;
    }
    let last = chain.last().unwrap();
    if let Some(anchor) = anchors.iter().find(|a| *a == last) {
        return Ok(anchor);
    }
    for anchor in anchors {
        if anchor.is_ca() && anchor.check_validity(now).is_ok() && last.check_signed_by(anchor).is_ok() {
            return Ok(anchor);
        }
    }
    Err(invalid(format!("the certificate of {} (issued by {}) does not chain to a certificate this wallet trusts", leaf.subject(), last.issuer())))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made with openssl, valid 2026 to 2126: a P-256 CA, a leaf it issued (SAN dNSName verifier.example), and a
    // CA that issued nothing here
    const ROOT: &str = include_str!("../tests/x509/root.pem");
    const LEAF: &str = include_str!("../tests/x509/leaf.pem");
    const OTHER: &str = include_str!("../tests/x509/other-root.pem");
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn policies_of_any_size() {
        assert_eq!(dotted(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24]).as_deref(), Some("1.3.6.1.5.5.7.3.36"));
        // 2.25 and the largest UUID
        let mut uuid = vec![0x69, 0x83];
        uuid.extend([0xff; 17]);
        uuid.push(0x7f);
        assert_eq!(dotted(&uuid).unwrap(), format!("2.25.{}", u128::MAX));
        uuid[1] = 0x87;
        assert_eq!(dotted(&uuid), None, "over 128 bits");
        assert_eq!(dotted(&[0x2b, 0x86]), None, "not finished");
        let one = [0x30, 0x06, 0x30, 0x04, 0x06, 0x02, 0x2b, 0x05];
        assert_eq!(read_policies(&one), Some(vec!["1.3.5".to_string()]));
        assert_eq!(read_policies(&one[..7]), None);
    }

    #[test]
    fn revoked_certificates() {
        // Made with openssl: a CA with a P-256 key, two certificates it issued, and its CRL of 2027-01-15 08:00 UTC,
        // good until the 22nd, with the second one
        let read = |text: &str| Certificate::parse(text).unwrap();
        let ca = read(include_str!("../tests/x509/crl/ca.pem"));
        let (good, revoked) = (read(include_str!("../tests/x509/crl/good.pem")), read(include_str!("../tests/x509/crl/revoked.pem")));
        let crl = include_bytes!("../tests/x509/crl/ca.crl");
        assert_eq!(good.crl_urls(), ["https://ca.example/crl"]);
        assert!(read(ROOT).crl_urls().is_empty());
        assert!(!good.is_revoked(&ca, crl, NOW + 60).unwrap());
        assert!(revoked.is_revoked(&ca, crl, NOW + 60).unwrap());
        assert!(good.is_revoked(&ca, crl, NOW - 60).is_err(), "from the future");
        assert!(good.is_revoked(&ca, crl, NOW + MAX_CRL_AGE).is_err(), "a day old");
        assert!(good.is_revoked(&read(OTHER), crl, NOW + 60).is_err(), "another issuer");
        assert!(read(LEAF).is_revoked(&read(ROOT), crl, NOW + 60).is_err(), "another issuer's list");
        let mut changed = crl.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert!(good.is_revoked(&ca, &changed, NOW + 60).is_err(), "not what the CA signed");
        let partial = include_bytes!("../tests/x509/crl/partial.crl");
        assert!(good.is_revoked(&ca, partial, NOW + 60).is_err(), "a list of CA certificates only");
    }

    #[test]
    fn ed25519_certificate_requests() {
        use x509_cert::request::CertReq;
        let key = owt_didcomm::Ed25519KeyPair::generate();
        let public: [u8; 32] = key.public().bytes().try_into().unwrap();
        let long = "x".repeat(200);
        for cn in ["mailto:pat@example.com", long.as_str()] {
            let der = ed25519_csr(&public, cn, |info| key.sign(info).to_vec());
            let request = CertReq::from_der(&der).unwrap();
            assert_eq!(request.info.public_key.algorithm.oid, ED25519);
            assert_eq!(request.info.public_key.subject_public_key.raw_bytes(), public);
            assert_eq!(request.info.subject.to_string(), format!("CN={cn}"));
            let info = request.info.to_der().unwrap();
            key.public().verify_ed25519(&info, request.signature.raw_bytes()).unwrap();
        }
    }

    #[test]
    fn chains_to_a_trusted_root() {
        let (root, leaf, other) = (Certificate::parse(ROOT).unwrap(), Certificate::parse(LEAF).unwrap(), Certificate::parse(OTHER).unwrap());
        assert!(root.is_ca() && !leaf.is_ca());
        assert_eq!(leaf.dns_names(), vec!["verifier.example"]);
        assert_eq!(leaf.common_name().as_deref(), Some("Test Verifier"));
        assert_eq!(leaf.subject_attributes().unwrap(), [("commonName", "Test Verifier"), ("2.5.4.6", "NL")].map(|(kind, value)| (kind.to_string(), value.to_string())));
        assert!(!leaf.alternative_name_is_subject() && leaf.extensions().contains(&"2.5.29.17".to_string()));
        assert!(matches!(leaf.public_key().unwrap(), PublicKey::P256(_)));
        assert_eq!(Certificate::from_base64(&leaf.to_base64()).unwrap(), leaf);
        assert_eq!(parse_pem_chain(&format!("{LEAF}\n{ROOT}")).unwrap(), vec![leaf.clone(), root.clone()]);
        assert!(parse_pem_chain("nothing").is_err());

        assert_eq!(verify_chain(std::slice::from_ref(&leaf), &[other.clone(), root.clone()], NOW).unwrap(), &root);
        assert_eq!(verify_chain(&[leaf.clone(), root.clone()], std::slice::from_ref(&root), NOW).unwrap(), &root);
        // Trusting the leaf itself
        assert!(verify_chain(std::slice::from_ref(&leaf), std::slice::from_ref(&leaf), NOW).is_ok());

        assert!(verify_chain(std::slice::from_ref(&leaf), std::slice::from_ref(&other), NOW).is_err(), "another CA");
        assert!(verify_chain(std::slice::from_ref(&leaf), &[], NOW).is_err(), "nothing trusted");
        assert!(verify_chain(&[leaf.clone(), other.clone()], std::slice::from_ref(&other), NOW).is_err(), "a chain that lies");
        assert!(verify_chain(std::slice::from_ref(&leaf), std::slice::from_ref(&root), 5_000_000_000).is_err(), "expired");
        // A leaf can't vouch for another certificate
        assert!(verify_chain(&[root.clone(), leaf.clone()], std::slice::from_ref(&leaf), NOW).is_err());
    }
}
