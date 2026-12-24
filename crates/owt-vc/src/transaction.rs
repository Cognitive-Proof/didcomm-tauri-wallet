//! Transaction data (OpenID4VP 1.0, 8.4 and B.3.3.1): what a verifier asks the holder to agree to with a credential, a
//! payment for one. The holder signs a hash of it, as the verifier wrote it: in the Key Binding JWT, or with an mdoc in what
//! its device signs, if the mdoc's issuer allows that ([`crate::mdoc::VerifiedMdoc::may_agree_to`]).
//!
//! A wallet must know a type of transaction to ask about it: [`Transaction::read`] takes only the types it is given, and of
//! those only what they define. So nothing is agreed to that the person wasn't shown.

use std::fmt;

use owt_didcomm::encoding::{b64url_decode, b64url_encode};
use owt_didcomm::jws::Jwt;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::dcql::{DcqlQuery, MDOC_FORMAT, SD_JWT_VC_FORMAT};
use crate::error::{invalid, Error, Result};
use crate::sdjwt::{sha256_b64url, SdJwt};

/// The one way we hash transaction data: every wallet and verifier has to know it.
pub const SHA_256: &str = "sha-256";
/// Longer values than this are not for a person to read.
const MAX_TEXT: usize = 300;
pub const CONSENT_TRANSACTION: &str = "urn:consent-o-tron:transaction:consent:1";
pub const WITHDRAWAL_TRANSACTION: &str = "urn:consent-o-tron:transaction:withdrawal:1";
const HASHES_ALG: &str = "transaction_data_hashes_alg";

/// A type of transaction: what it is to a person, and all that one of them may say.
#[derive(Clone, Debug, PartialEq)]
pub struct TransactionType {
    /// Its `type`.
    pub name: String,
    /// What it is, for the person: "Payment".
    pub title: String,
    pub fields: Vec<TransactionField>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TransactionField {
    pub name: String,
    pub label: String,
    pub kind: FieldKind,
    pub required: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    /// A decimal number, as a string: `42.00`.
    Amount,
    /// Three capital letters, as ISO 4217 has them.
    Currency,
}

impl TransactionType {
    pub fn new(name: &str, title: &str) -> Self {
        Self { name: name.into(), title: title.into(), fields: vec![] }
    }

    /// With a field that each transaction of this type has.
    pub fn with(mut self, name: &str, label: &str, kind: FieldKind) -> Self {
        self.fields.push(TransactionField { name: name.into(), label: label.into(), kind, required: true });
        self
    }

    /// With a field that a transaction of this type may have.
    pub fn with_optional(mut self, name: &str, label: &str, kind: FieldKind) -> Self {
        self.fields.push(TransactionField { name: name.into(), label: label.into(), kind, required: false });
        self
    }

    /// The types we know of: walt.id's payment and account access, and the Consent Registry's consent and withdrawal.
    ///
    /// Not the EU's payments (`urn:eudi:sca:payment:1`): with those the wallet also signs by which two means it made sure of
    /// the person, for that payment.
    pub fn known() -> Vec<Self> {
        vec![
            Self::new("org.waltid.transaction-data.payment-authorization", "Payment")
                .with("merchant_name", "Pay to", FieldKind::Text)
                .with("amount", "Amount", FieldKind::Amount)
                .with("currency", "Currency", FieldKind::Currency)
                .with_optional("reference", "Reference", FieldKind::Text),
            Self::new("org.waltid.transaction-data.account-access", "Access to an account")
                .with("account_identifier", "Account", FieldKind::Text)
                .with("access_scope", "Access to", FieldKind::Text),
            // The Consent Registry's: a consent given with an mdoc, which the registry keeps, and its withdrawal
            Self::new(CONSENT_TRANSACTION, "Consent")
                .with("statement", "You say", FieldKind::Text)
                .with("media", "File", FieldKind::Text)
                .with("media_sha256", "File's SHA-256", FieldKind::Text)
                .with("asked_by", "Asked by", FieldKind::Text)
                .with_optional("terms", "Terms", FieldKind::Text)
                .with("credential", "Consent credential", FieldKind::Text)
                .with("credential_sha256", "Its SHA-256", FieldKind::Text),
            Self::new(WITHDRAWAL_TRANSACTION, "Withdrawal of a consent")
                .with("statement", "You no longer say", FieldKind::Text)
                .with("media", "File", FieldKind::Text)
                .with("credential", "Consent credential", FieldKind::Text),
        ]
    }
}

/// A transaction that a verifier asks the holder to agree to, checked, for the person to read.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Transaction {
    pub r#type: String,
    pub title: String,
    /// All that it says: label and value.
    pub details: Vec<(String, String)>,
    /// The Credential Queries that ask for a credential to agree with. One of them does.
    pub credential_ids: Vec<String>,
    /// As it came: what is signed is a hash of this.
    pub encoded: String,
}

impl Transaction {
    /// Read an entry of a request's `transaction_data`, for a wallet that can show `types`.
    pub fn read(encoded: &str, types: &[TransactionType], query: &DcqlQuery) -> Result<Self> {
        let (fields, credential_ids) = open(encoded, query)?;
        let name = fields.get("type").and_then(Value::as_str).ok_or_else(|| invalid("transaction data without a type"))?;
        let r#type = types.iter().find(|t| t.name == name).ok_or_else(|| Error::Unsupported(format!("transaction data of type '{}'", name.escape_debug())))?;
        let common = ["type", "credential_ids", HASHES_ALG];
        if let Some(unknown) = fields.keys().find(|k| !common.contains(&k.as_str()) && !r#type.fields.iter().any(|f| &f.name == *k)) {
            return Err(invalid(format!("'{}' in the transaction data, which a {name} doesn't have", unknown.escape_debug())));
        }
        let mut details = vec![];
        for field in &r#type.fields {
            match fields.get(&field.name) {
                Some(value) => details.push((field.label.clone(), field.read(value)?)),
                None if field.required => return Err(invalid(format!("transaction data without '{}'", field.name))),
                None => {}
            }
        }
        Ok(Self { r#type: name.to_string(), title: r#type.title.clone(), details, credential_ids, encoded: encoded.to_string() })
    }
}

impl TransactionField {
    fn read(&self, value: &Value) -> Result<String> {
        let wrong = || invalid(format!("the transaction data's '{}'", self.name));
        let text = value.as_str().ok_or_else(wrong)?;
        let good = match self.kind {
            FieldKind::Text => !text.trim().is_empty() && text.chars().count() <= MAX_TEXT && !text.chars().any(misleading),
            FieldKind::Amount => {
                let digits = |part: &str| !part.is_empty() && part.len() <= 18 && part.bytes().all(|b| b.is_ascii_digit());
                match text.split_once('.') {
                    Some((whole, fraction)) => digits(whole) && digits(fraction),
                    None => digits(text),
                }
            }
            FieldKind::Currency => text.len() == 3 && text.bytes().all(|b| b.is_ascii_uppercase()),
        };
        if good { Ok(text.to_string()) } else { Err(wrong()) }
    }
}

/// Characters that make a text look like another: that move, hide or reorder what is around them.
fn misleading(c: char) -> bool {
    c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// A verifier's transaction data, as an entry of the request's `transaction_data`.
pub fn encode(transaction: &Value, query: &DcqlQuery) -> Result<String> {
    let encoded = b64url_encode(serde_json::to_vec(transaction)?);
    let (fields, _) = open(&encoded, query)?;
    if fields.get("type").and_then(Value::as_str).is_none_or(str::is_empty) {
        return Err(invalid("transaction data without a type"));
    }
    Ok(encoded)
}

/// What a verifier wrote in an entry it encoded.
pub fn decode(encoded: &str) -> Result<Value> {
    Ok(Value::Object(object(encoded)?))
}

/// Whether an entry says how to hash it: then the answer says so too.
pub(crate) fn names_hash_alg(encoded: &str) -> Result<bool> {
    Ok(object(encoded)?.contains_key(HASHES_ALG))
}

/// The hash of an entry, as a Key Binding JWT has it.
pub fn hash(encoded: &str) -> String {
    sha256_b64url(encoded.as_bytes())
}

/// The claims by which a Key Binding JWT agrees to these entries.
pub(crate) fn claims(entries: &[String]) -> Map<String, Value> {
    if entries.is_empty() {
        return Map::new();
    }
    let hashes: Vec<String> = entries.iter().map(|e| hash(e)).collect();
    Map::from_iter([("transaction_data_hashes".to_string(), json!(hashes)), (HASHES_ALG.to_string(), json!(SHA_256))])
}

/// The hashes of the entries that a presentation's Key Binding JWT agrees to. This doesn't verify it: see
/// [`crate::sdjwt::verify_presentation`].
pub fn agreed_hashes(presentation: &str) -> Result<Vec<String>> {
    let Some(kb_jwt) = SdJwt::parse(presentation)?.kb_jwt else { return Ok(vec![]) };
    let claims = Jwt::parse(&kb_jwt)?.claims;
    let Some(hashes) = claims.get("transaction_data_hashes") else { return Ok(vec![]) };
    if claims.get(HASHES_ALG).is_some_and(|alg| alg != SHA_256) {
        return Err(Error::Unsupported("transaction data hashed by another algorithm than sha-256".into()));
    }
    serde_json::from_value(hashes.clone()).map_err(|_| invalid("KB-JWT transaction_data_hashes"))
}

/// An entry's parameters, and the Credential Queries it names, checked as far as that goes for every type.
fn open(encoded: &str, query: &DcqlQuery) -> Result<(Map<String, Value>, Vec<String>)> {
    let fields = object(encoded)?;
    let ids: Vec<String> = fields.get("credential_ids").and_then(|ids| serde_json::from_value(ids.clone()).ok()).unwrap_or_default();
    if ids.is_empty() {
        return Err(invalid("transaction data that names no credential to agree with"));
    }
    let mut able = vec![];
    for id in ids {
        let asked = query.credentials.iter().find(|q| q.id == id).ok_or_else(|| invalid("transaction data for a credential that is not asked for"))?;
        if !asked.require_cryptographic_holder_binding {
            return Err(invalid(format!("transaction data to agree to with '{id}', but asked for without a signature of its holder")));
        }
        if [SD_JWT_VC_FORMAT, MDOC_FORMAT].contains(&asked.format.as_str()) {
            able.push(id);
        }
    }
    if able.is_empty() {
        return Err(Error::Unsupported("transaction data to agree to with credentials of other formats than SD-JWT VC and mdoc".into()));
    }
    if let Some(algs) = fields.get(HASHES_ALG) {
        if !algs.as_array().is_some_and(|algs| algs.iter().any(|alg| alg == SHA_256)) {
            return Err(Error::Unsupported("transaction data to hash by another algorithm than sha-256".into()));
        }
    }
    Ok((fields, able))
}

fn object(encoded: &str) -> Result<Map<String, Value>> {
    let bytes = b64url_decode(encoded).map_err(|_| invalid("transaction data that is not base64url"))?;
    let Once(fields) = serde_json::from_slice(&bytes).map_err(|e| invalid(format!("transaction data: {e}")))?;
    Ok(fields)
}

/// A JSON object that says each thing once: of two amounts, the one shown might not be the one that counts.
struct Once(Map<String, Value>);

impl<'de> Deserialize<'de> for Once {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Once;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> std::result::Result<Once, A::Error> {
                let mut fields = Map::new();
                while let Some((name, value)) = entries.next_entry::<String, Value>()? {
                    if fields.contains_key(&name) {
                        return Err(serde::de::Error::custom("something is in it twice"));
                    }
                    fields.insert(name, value);
                }
                Ok(Once(fields))
            }
        }
        deserializer.deserialize_map(Reader)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> DcqlQuery {
        DcqlQuery::parse(&json!({ "credentials": [
            { "id": "card", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://bank.example/card"] } },
            { "id": "loose", "format": "dc+sd-jwt", "require_cryptographic_holder_binding": false },
            { "id": "mdl", "format": "mso_mdoc", "meta": { "doctype_value": "org.iso.18013.5.1.mDL" } },
            { "id": "diploma", "format": "ldp_vc", "meta": { "type_values": [["Diploma"]] } },
        ] }))
        .unwrap()
    }

    fn payment() -> Value {
        json!({ "type": "org.waltid.transaction-data.payment-authorization", "credential_ids": ["card"], "merchant_name": "Shop", "amount": "42.00", "currency": "EUR" })
    }

    fn read(json: &str) -> Result<Transaction> {
        Transaction::read(&b64url_encode(json), &TransactionType::known(), &query())
    }

    #[test]
    fn a_payment_is_read_for_the_person() {
        let read = read(&payment().to_string()).unwrap();
        assert_eq!(read.title, "Payment");
        let details: Vec<_> = read.details.iter().map(|(label, value)| (label.as_str(), value.as_str())).collect();
        assert_eq!(details, [("Pay to", "Shop"), ("Amount", "42.00"), ("Currency", "EUR")]);
        assert_eq!(read.encoded, encode(&payment(), &query()).unwrap());
        // The example of the hash's input in OpenID4VP: the text as it came, not what it decodes to
        assert_eq!(hash(&read.encoded), sha256_b64url(read.encoded.as_bytes()));
    }

    #[test]
    fn what_cannot_be_shown_is_refused() {
        let with = |name: &str, value: Value| {
            let mut payment = payment();
            payment[name] = value;
            payment.to_string()
        };
        let without = |name: &str| {
            let mut payment = payment();
            payment.as_object_mut().unwrap().remove(name);
            payment.to_string()
        };
        read(&with("reference", json!("Order 7"))).unwrap();
        read(&with("transaction_data_hashes_alg", json!(["sha-512", "sha-256"]))).unwrap();
        assert_eq!(read(&with("credential_ids", json!(["mdl", "card"]))).unwrap().credential_ids, ["mdl", "card"]);
        // The diploma can't agree to it, but the card can
        assert_eq!(read(&with("credential_ids", json!(["diploma", "card"]))).unwrap().credential_ids, ["card"]);
        let twice = payment().to_string().replacen('{', r#"{"amount":"1.00","#, 1);
        for (what, json) in [
            ("an unknown type", with("type", json!("urn:example:payment"))),
            ("no type", without("type")),
            ("an unknown field", with("fee", json!("10.00"))),
            ("no payee", without("merchant_name")),
            ("a blank payee", with("merchant_name", json!(" "))),
            ("a payee with a reversed part", with("merchant_name", json!("Shop \u{202e}knab"))),
            ("a payee on two lines", with("merchant_name", json!("Shop\nAmount: 1.00"))),
            ("an amount that is a number", with("amount", json!(42))),
            ("an amount that isn't", with("amount", json!("42.00 or so"))),
            ("an amount without cents", with("amount", json!("42."))),
            ("a currency that isn't", with("currency", json!("euro"))),
            ("no credential", with("credential_ids", json!([]))),
            ("credential ids that aren't a list", with("credential_ids", json!("card"))),
            ("a credential not asked for", with("credential_ids", json!(["card", "other"]))),
            ("a credential without its holder", with("credential_ids", json!(["card", "loose"]))),
            ("a W3C credential", with("credential_ids", json!(["diploma"]))),
            ("another hash", with("transaction_data_hashes_alg", json!(["sha-512"]))),
            ("two amounts", twice),
            ("not an object", "[]".into()),
        ] {
            assert!(read(&json).is_err(), "{what}");
        }
        assert!(Transaction::read("not base64url!", &TransactionType::known(), &query()).is_err());
        assert!(Transaction::read(&b64url_encode(payment().to_string()), &[], &query()).is_err(), "a wallet that shows none");
    }
}
