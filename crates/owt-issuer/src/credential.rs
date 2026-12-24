//! Making a credential, and the record of it.

use owt_agent::error::problem;
use owt_agent::storage::{Entity, Stored, Tags, Write, MAX_ATTEMPTS};
use owt_agent::{Agent, AgentError, Result};
use owt_didcomm::did::key::{did_key, did_key_url};
use owt_didcomm::did::{did_of, resolve_local, same_did};
use owt_didcomm::message::now_seconds;
use owt_didcomm::PublicKey;
use owt_vc::ldp::{self, ProofOptions, ASSERTION_METHOD};
use owt_vc::status_list::ListKind;
use owt_vc::time::{format_datetime, parse_datetime};
use owt_vc::w3c::{self, CREDENTIALS_V1_CONTEXT, CREDENTIALS_V2_CONTEXT};
use owt_vc::{mdoc, sdjwt, ClaimPath, PathElement, Unsigned};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::keys::Named;
use crate::kinds::{all_types, CredentialKind, Disclosable, Format, StatusPolicy};
use crate::lists::{Entry, Place};
use crate::{invalid, Inner, Issuer};

/// An mdoc can't do without an end to its validity.
const HOUR: u64 = 60 * 60;
const MDOC_VALIDITY: u64 = 90 * 24 * HOUR;

/// Whom a credential is for: who holds this key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Holder {
    #[serde(with = "as_jwk")]
    key: PublicKey,
    /// Its DID URL, if that is how the holder named it.
    kid: Option<String>,
}

mod as_jwk {
    use super::PublicKey;
    use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(key: &PublicKey, serializer: S) -> Result<S::Ok, S::Error> {
        key.to_jwk().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PublicKey, D::Error> {
        PublicKey::from_jwk(&serde_json::Value::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

impl Holder {
    /// The holder of a bare key.
    pub fn key(key: PublicKey) -> Self {
        Self { key, kid: None }
    }

    /// The holder of the key with this DID URL, of a did:key: others would need a lookup.
    pub fn did(kid: &str) -> Result<Self> {
        if !kid.starts_with("did:key:") {
            return Err(problem(format!("{kid} is not a key of a did:key")));
        }
        let doc = resolve_local(did_of(kid))?;
        let method = doc.authentication_key(kid).ok_or_else(|| problem(format!("{kid} is not a key to authenticate with")))?;
        Ok(Self { key: method.key.clone(), kid: Some(kid.to_string()) })
    }

    pub fn public(&self) -> &PublicKey {
        &self.key
    }

    /// The holder's DID: a did:key.
    pub fn as_did(&self) -> String {
        self.kid.as_ref().map_or_else(|| did_key(&self.key), |kid| did_of(kid).to_string())
    }

    fn cnf(&self) -> Value {
        match &self.kid {
            Some(kid) => json!({ "kid": kid }),
            None => json!({ "jwk": self.key.to_jwk() }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Valid,
    Suspended,
    /// For good.
    Revoked,
}

/// The record of a credential: what it takes to revoke it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Issuance {
    pub id: String,
    /// The [`CredentialKind`]'s id.
    pub kind: String,
    /// None: it was offered, and has its entries, but wasn't issued.
    pub issued_at: Option<u64>,
    /// Of the credential as issued, in base64url: of its text, or for JSON-LD of its JSON in RFC 8785 form.
    pub sha256: Option<String>,
    /// None: it can't be revoked.
    pub state: Option<State>,
    pub(crate) suspendable: bool,
    pub(crate) entries: Vec<Entry>,
}

impl Entity for Issuance {
    const KIND: &'static str = "issuance";
    fn id(&self) -> String {
        self.id.clone()
    }
    /// The lists that say something of it.
    fn tags(&self) -> Tags {
        match self.state {
            None | Some(State::Valid) => vec![],
            Some(_) => self.entries.iter().map(|entry| ("listed", entry.list.clone())).collect(),
        }
    }
}

impl Issuance {
    pub(crate) fn new(kind: &CredentialKind, entries: Vec<Entry>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            kind: kind.id.clone(),
            issued_at: None,
            sha256: None,
            state: (kind.status != StatusPolicy::None).then_some(State::Valid),
            suspendable: kind.status == StatusPolicy::Suspendable,
            entries,
        }
    }

    pub(crate) fn issued(&mut self, credential: &Value) {
        let bytes = match credential {
            Value::String(text) => text.clone().into_bytes(),
            json => owt_vc::jsonld::jcs(json).into_bytes(),
        };
        self.sha256 = Some(owt_didcomm::encoding::b64url_encode(Sha256::digest(bytes)));
        self.issued_at = Some(now_seconds());
    }
}

/// A credential, and the record of it.
#[derive(Clone, Debug)]
pub struct Issued {
    /// A string, but for JSON-LD.
    pub credential: Value,
    pub issuance: Issuance,
}

impl Issuer {
    /// Issue a credential, to whom the caller gives it. An SD-JWT VC without a holder is good for whoever has it; an mdoc
    /// needs one; a W3C credential names the holder as its subject, if there is one and it names none.
    pub async fn issue(&self, kind: &str, claims: &Value, holder: Option<&Holder>) -> Result<Issued> {
        Ok(self.inner.issue(&self.agent, self.inner.kind(kind)?, claims, &[holder]).await?.remove(0))
    }

    pub async fn issuance(&self, id: &str) -> Result<Issuance> {
        let stored: Option<Stored<Issuance>> = self.agent.storage().load(id).await?;
        stored.map(|s| s.value).ok_or_else(|| AgentError::NotFound(format!("issuance {id}")))
    }
}

impl Inner {
    /// Issue a copy of a credential to each of `holders`: all, or if anything fails, none.
    pub(crate) async fn issue(&self, agent: &Agent, kind: &CredentialKind, claims: &Value, holders: &[Option<&Holder>]) -> Result<Vec<Issued>> {
        let make = |copies: Vec<Vec<Place>>| async move {
            let mut all = vec![];
            for (holder, places) in holders.iter().zip(copies) {
                let unsigned = self.prepare(kind, claims, *holder, &places, now_seconds())?;
                let credential = self.sign(agent, &kind.signer, unsigned).await?;
                let mut issuance = Issuance::new(kind, places.into_iter().map(|place| place.entry).collect());
                issuance.issued(&credential);
                all.push(Issued { credential, issuance });
            }
            Ok(all)
        };
        let record = |all: &Vec<Issued>| all.iter().map(|issued| Stored::new(issued.issuance.clone()).put()).collect();
        self.with_entries(agent, kind, holders.len(), make, record).await
    }

    /// Do `make` with status list entries for each of so many `copies` of a credential of `kind`, and store what `record` makes
    /// of it along with the entries' being taken. If either fails, they are still free.
    pub(crate) async fn with_entries<T, F: std::future::Future<Output = Result<T>>>(
        &self,
        agent: &Agent,
        kind: &CredentialKind,
        copies: usize,
        make: impl Fn(Vec<Vec<Place>>) -> F,
        record: impl Fn(&T) -> Result<Vec<Write>>,
    ) -> Result<T> {
        let uses = kind.lists(self.public(&kind.signer));
        let lists = match &self.lists {
            Some(lists) if !uses.is_empty() => lists,
            _ => {
                let made = make(vec![vec![]; copies]).await?;
                agent.storage().commit(record(&made)?).await?;
                return Ok(made);
            }
        };
        // One at a time here, so that only another process can take the entry meanwhile
        let _turn = lists.turn().await;
        for _ in 0..MAX_ATTEMPTS {
            let (places, mut writes) = self.next_entries(agent, lists, &uses, copies).await?;
            let made = make(places).await?;
            writes.extend(record(&made)?);
            match agent.storage().commit(writes).await {
                Err(AgentError::Conflict) => continue,
                done => return done.map(|()| made),
            }
        }
        Err(AgentError::Conflict)
    }

    /// The credential, for its signer to sign.
    pub(crate) fn prepare(&self, kind: &CredentialKind, claims: &Value, holder: Option<&Holder>, places: &[Place], now: u64) -> Result<Unsigned<Value>> {
        let alg = self.alg(&kind.signer);
        match &kind.format {
            Format::SdJwt { disclosable, .. } => {
                let mut claims = self.sd_jwt_claims(kind, claims, now)?;
                let hidden = hidden(disclosable, &claims)?;
                if let Some(place) = places.first() {
                    claims.insert("status".into(), json!({ "status_list": { "idx": place.entry.index, "uri": place.uri } }));
                }
                let unsigned = sdjwt::prepare(&claims, &hidden, &kind.signer.header(), alg, holder.map(Holder::cnf));
                Ok(unsigned.map_err(invalid)?.map(Value::String))
            }
            Format::Mdoc { doc_type, types, transaction_types } => {
                let Named::Certificate { chain, .. } = &kind.signer.named else { unreachable!("checked at the start") };
                let holder = holder.ok_or_else(|| problem("an mdoc is issued to a holder's key"))?;
                let validity = kind.validity.map_or(MDOC_VALIDITY, |validity| validity.as_secs());
                let (from, counted_from) = rounded(now, Some(validity), chain[0].not_before());
                let until = counted_from + validity;
                let document = mdoc::Document {
                    doc_type,
                    claims: claims.as_object().ok_or_else(|| problem("the elements of an mdoc are not an object"))?,
                    types,
                    device: &holder.key,
                    valid_from: from,
                    // No longer than its signer's certificate
                    valid_until: until.min(chain[0].not_after()),
                    status: places.first().map(|place| (place.uri.as_str(), place.entry.index)),
                    transaction_types,
                };
                Ok(mdoc::prepare(&document, chain, alg).map_err(invalid)?.map(Value::String))
            }
            Format::JsonLd { .. } => self.prepare_ld(kind, &self.complete(kind, claims, holder, places, now)?, now),
            Format::Jwt { .. } => {
                let Named::Did(kid) = &kind.signer.named else { unreachable!("checked at the start") };
                let credential = self.complete(kind, claims, holder, places, now)?;
                Ok(w3c::prepare_jwt(&credential, kid, alg).map_err(invalid)?.map(Value::String))
            }
        }
    }

    /// A JSON-LD credential that [`Self::complete`] made.
    pub(crate) fn prepare_ld(&self, kind: &CredentialKind, credential: &Value, now: u64) -> Result<Unsigned<Value>> {
        let (Format::JsonLd { proof_type, .. }, Named::Did(kid)) = (&kind.format, &kind.signer.named) else { unreachable!("a JSON-LD credential, by a DID") };
        let options = ProofOptions {
            proof_type: proof_type.clone(),
            verification_method: kid.clone(),
            proof_purpose: ASSERTION_METHOD.into(),
            created: format_datetime(now as i64),
            challenge: None,
            domain: None,
        };
        ldp::prepare(credential, &options, &self.config.contexts).map_err(invalid)
    }

    /// The claims of an SD-JWT VC, but for `status` and `cnf`.
    pub(crate) fn sd_jwt_claims(&self, kind: &CredentialKind, claims: &Value, now: u64) -> Result<Map<String, Value>> {
        let Format::SdJwt { vct, .. } = &kind.format else { unreachable!("an SD-JWT VC") };
        let given = claims.as_object().ok_or_else(|| problem("the claims are not an object"))?;
        for ours in ["iss", "vct", "iat", "cnf", "status", "_sd_alg"] {
            if given.contains_key(ours) {
                return Err(problem(format!("the claim '{ours}' is for us to set")));
            }
        }
        if let Some(name) = reserved(claims) {
            return Err(problem(format!("'{name}' is not the name of a claim: it is SD-JWT's own")));
        }
        for time in ["nbf", "exp"] {
            if given.get(time).is_some_and(|t| !t.is_u64()) {
                return Err(problem(format!("the claim '{time}' is not a time in seconds")));
            }
        }
        let mut all = Map::new();
        let iss = match &kind.signer.named {
            Named::Did(kid) => Some(did_of(kid).to_string()),
            Named::Certificate { iss, .. } => iss.clone(),
        };
        if let Some(iss) = iss {
            all.insert("iss".into(), json!(iss));
        }
        all.insert("vct".into(), json!(vct));
        let validity = kind.validity.map(|validity| validity.as_secs());
        let earliest = match &kind.signer.named {
            Named::Did(_) => 0,
            Named::Certificate { chain, .. } => chain[0].not_before(),
        };
        let (from, counted_from) = rounded(now, validity, earliest);
        all.insert("iat".into(), json!(from));
        if let Some(validity) = validity {
            all.insert("exp".into(), json!(counted_from + validity));
        }
        all.extend(given.clone());
        Ok(all)
    }

    /// A W3C credential with what its order left out, and its status. Nothing that was given is changed.
    pub(crate) fn complete(&self, kind: &CredentialKind, claims: &Value, holder: Option<&Holder>, places: &[Place], now: u64) -> Result<Value> {
        let (contexts, types) = match &kind.format {
            Format::JsonLd { contexts, types, .. } | Format::Jwt { contexts, types } => (contexts, types),
            _ => unreachable!("a W3C credential"),
        };
        let did = kind.signer.issuer_did().expect("checked at the start");
        let mut credential = claims.as_object().cloned().ok_or_else(|| problem("the credential is not an object"))?;
        for ours in ["proof", "credentialStatus"] {
            if credential.contains_key(ours) {
                return Err(problem(format!("the credential already has a {ours}")));
            }
        }
        credential.entry("@context").or_insert_with(|| json!(contexts));
        let first = credential["@context"].get(0).and_then(Value::as_str);
        let (from, until) = match first {
            Some(CREDENTIALS_V1_CONTEXT) => ("issuanceDate", "expirationDate"),
            Some(CREDENTIALS_V2_CONTEXT) => ("validFrom", "validUntil"),
            _ => return Err(problem(format!("the credential's first @context is neither {CREDENTIALS_V1_CONTEXT} nor {CREDENTIALS_V2_CONTEXT}"))),
        };
        credential.entry("type").or_insert_with(|| json!(all_types(types)));
        let has = |r#type: &str| credential["type"].as_array().is_some_and(|all| all.iter().any(|t| t == r#type));
        if let Some(missing) = std::iter::once("VerifiableCredential").chain(types.iter().map(String::as_str)).find(|t| !has(t)) {
            return Err(problem(format!("the credential's type is not a list with {missing}")));
        }
        credential.entry("issuer").or_insert_with(|| json!(did));
        if !w3c::issuer_id(&Value::Object(credential.clone())).is_some_and(|issuer| same_did(issuer, did)) {
            return Err(problem(format!("the credential has another issuer than {did}")));
        }
        credential.entry("id").or_insert_with(|| json!(format!("urn:uuid:{}", uuid::Uuid::new_v4())));

        credential.entry(from).or_insert_with(|| json!(format_datetime(now as i64)));
        let time = |credential: &Map<String, Value>, name: &str| {
            let given = credential.get(name).map(|t| t.as_str().and_then(parse_datetime).ok_or_else(|| problem(format!("the credential's {name} is not a date and time"))));
            given.transpose()
        };
        let begins = time(&credential, from)?.unwrap_or(now as i64);
        if let (Some(validity), None) = (kind.validity, credential.get(until)) {
            credential.insert(until.into(), json!(format_datetime(begins.max(now as i64) + validity.as_secs() as i64)));
        }
        if time(&credential, until)?.is_some_and(|ends| ends <= begins) {
            return Err(problem("the credential ends before it begins"));
        }

        let subject = credential.get_mut("credentialSubject").ok_or_else(|| problem("the credential has no credentialSubject"))?;
        if let Some(holder) = holder {
            let did = holder.as_did();
            // Several subjects say for themselves who they are
            let subject = subject.as_object_mut().ok_or_else(|| problem("the credentialSubject is not one object, for the holder to be"))?;
            if subject.entry("id").or_insert_with(|| json!(did)).as_str().is_none_or(|id| !same_did(id, &did)) {
                return Err(problem("the credential is about someone else than its holder"));
            }
        }
        let mut entries: Vec<Value> = places
            .iter()
            .map(|Place { uri, entry, kind }| {
                json!({
                    "id": format!("{uri}#{}", entry.index),
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": kind.purpose(),
                    "statusListIndex": entry.index.to_string(),
                    "statusListCredential": uri,
                })
            })
            .collect();
        match entries.len() {
            0 => {}
            1 => drop(credential.insert("credentialStatus".into(), entries.remove(0))),
            _ => drop(credential.insert("credentialStatus".into(), json!(entries))),
        }
        Ok(Value::Object(credential))
    }

    /// Refuse claims that no credential of this kind could be made of, before a holder asks for it.
    pub(crate) fn check_claims(&self, kind: &CredentialKind, claims: &Value) -> Result<()> {
        let subject = claims.pointer("/credentialSubject/id").and_then(Value::as_str);
        let holder = match (&kind.format, subject) {
            // A stand-in, but for the subject, which is given
            (Format::JsonLd { .. } | Format::Jwt { .. }, Some(_)) => None,
            _ => Some(Holder { key: self.public(&kind.signer).clone(), kid: Some(did_key_url(self.public(&kind.signer))) }),
        };
        self.check_claims_for(kind, claims, holder.as_ref())
    }

    /// Refuse claims that no credential of this kind could be made of for `holder`.
    pub(crate) fn check_claims_for(&self, kind: &CredentialKind, claims: &Value, holder: Option<&Holder>) -> Result<()> {
        let place = |kind: ListKind| Place { uri: "https://status.example/list".into(), entry: Entry { list: String::new(), index: 0 }, kind };
        let places: Vec<Place> = kind.lists(self.public(&kind.signer)).into_iter().map(|used| place(used.kind)).collect();
        self.prepare(kind, claims, holder, &places, now_seconds()).map(drop)
    }
}

/// The times to put into a credential issued `now`: from when, and what its validity counts from. To the second they would
/// tell verifiers which credentials were issued together (RFC 9901, section 10.1), so they are those of the last full hour;
/// but one that is valid for less than a day ends when it was meant to. `earliest`: when its signer's certificate begins.
fn rounded(now: u64, validity: Option<u64>, earliest: u64) -> (u64, u64) {
    let from = (now - now % HOUR).max(earliest).min(now);
    (from, if validity.is_some_and(|validity| validity < 24 * HOUR) { now } else { from })
}

/// SD-JWT's own names, in claims at any depth.
fn reserved(claims: &Value) -> Option<&'static str> {
    match claims {
        Value::Object(map) => map.iter().find_map(|(name, value)| ["_sd", "..."].into_iter().find(|own| name == own).or_else(|| reserved(value))),
        Value::Array(items) => items.iter().find_map(reserved),
        _ => None,
    }
}

/// The paths of the claims, among these, that the holder may withhold.
pub(crate) fn hidden(disclosable: &Disclosable, claims: &Map<String, Value>) -> Result<Vec<ClaimPath>> {
    let always = |name: &str| sdjwt::ALWAYS_DISCLOSED.contains(&name);
    match disclosable {
        Disclosable::All => Ok(claims.keys().filter(|name| !always(name) && *name != "iat").map(|name| vec![PathElement::Key(name.clone())]).collect()),
        Disclosable::Paths(paths) => {
            let claims = Value::Object(claims.clone());
            let mut found = vec![];
            for path in paths {
                if matches!(path.first(), Some(PathElement::Key(name)) if always(name)) {
                    return Err(problem(format!("the claim at {path:?} is always disclosed")));
                }
                let mut at = Some(&claims);
                for step in path {
                    at = match step {
                        PathElement::Key(name) => at.and_then(|v| v.get(name)),
                        PathElement::Index(index) => at.and_then(|v| v.get(index)),
                        PathElement::Wildcard => return Err(problem(format!("{path:?} is not the path of one claim"))),
                    };
                }
                if at.is_some() && !path.is_empty() {
                    found.push(path.clone());
                }
            }
            Ok(found)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{rounded, HOUR};

    #[test]
    fn times_are_those_of_the_last_full_hour() {
        let now = 1000 * HOUR + 1234;
        assert_eq!(rounded(now, Some(24 * HOUR), 0), (1000 * HOUR, 1000 * HOUR));
        assert_eq!(rounded(now, None, 0), (1000 * HOUR, 1000 * HOUR));
        // Credentials that end soon don't end sooner
        assert_eq!(rounded(now, Some(HOUR), 0), (1000 * HOUR, now));
        // Not before the certificate, nor after now if that isn't valid yet
        assert_eq!(rounded(now, None, now - 10), (now - 10, now - 10));
        assert_eq!(rounded(now, None, now + 10), (now, now));
    }
}
