//! The credential and COSE pieces of CAWG Sign-off 1.0 (did-com-o-tron's protocol) a wallet needs, without I/O:
//!
//! - Data Integrity proofs with the `eddsa-jcs-2022` cryptosuite, as proof sets (consent and delegation credentials
//!   are signed by their issuer, then cosigned), keys named by `did:key`
//! - CAWG delegation credentials (`CawgDelegationCredential`): the one a principal issues, scopes, and the checks an
//!   agent makes on one it holds
//! - consent credentials: the uses they allow, the delegation they name as evidence, the salted private terms digest
//! - the COSE `Sig_structure` a wallet is asked to sign for a `cawg.x509.cose` identity assertion: decoding it,
//!   checking it covers what was announced, and confirming the finished `cawg.identity` assertion against it

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ciborium::Value as Cbor;
use owt_didcomm::did::key::{did_key, did_key_url};
use owt_didcomm::encoding::{base58_decode, base58_encode};
use owt_didcomm::{Ed25519KeyPair, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{invalid, malformed, Error, Result};

pub const CONSENT_LABEL: &str = "cawg.consent";
pub const DELEGATION_LABEL: &str = "cawg.delegation";
pub const DELEGATION_TYPE: &str = "CawgDelegationCredential";
pub const DELEGATION_CONTEXT: &str = "https://cawg.io/delegation/v1";
/// For `statusListIssuer` in a status entry: who may sign the list.
pub const STATUS_CONTEXT: &str = "https://cawg.io/delegation/status/v3";
pub const DELEGATION_EVIDENCE: &str = "DelegationEvidence";
/// The longest delegation window, in days.
pub const MAX_DELEGATION_DAYS: i64 = 31;
pub const CAWG_X509_SIG_TYPE: &str = "cawg.x509.cose";

fn jcs(value: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| malformed(format!("JCS: {e}")))
}

// ---- eddsa-jcs-2022

/// The DID of a verification method (`did:key:z…#z…` → `did:key:z…`).
pub fn did_of_vm(vm: &str) -> &str {
    vm.split('#').next().unwrap_or_default()
}

fn unsecured(doc: &Value) -> Result<Value> {
    let mut doc = doc.as_object().ok_or_else(|| malformed("a credential must be a JSON object"))?.clone();
    doc.remove("proof");
    Ok(Value::Object(doc))
}

/// SHA-256(JCS(proof config, with the document's `@context`)) ‖ SHA-256(JCS(document without proofs)). Each proof of
/// a set signs the document, not the other proofs.
fn hash_data(unsecured: &Value, proof: &Map<String, Value>) -> Result<Vec<u8>> {
    let mut config = proof.clone();
    config.remove("proofValue");
    if let Some(context) = unsecured.get("@context") {
        config.insert("@context".into(), context.clone());
    }
    let mut out = Sha256::digest(jcs(&Value::Object(config))?).to_vec();
    out.extend_from_slice(&Sha256::digest(jcs(unsecured)?));
    Ok(out)
}

/// Add an `eddsa-jcs-2022` proof by `key` (named by its did:key) to the document's proof set.
pub fn add_proof(doc: &mut Value, key: &Ed25519KeyPair, created: &str) -> Result<()> {
    add_proof_as(doc, key, created, None)
}

/// [`add_proof`], saying who signs: `signerIdentity`, the certificate chain or identity card of the proof's key. The
/// proof covers it.
pub fn add_proof_as(doc: &mut Value, key: &Ed25519KeyPair, created: &str, signer_identity: Option<Value>) -> Result<()> {
    let unsecured = unsecured(doc)?;
    let mut proof = Map::new();
    proof.insert("type".into(), json!("DataIntegrityProof"));
    proof.insert("cryptosuite".into(), json!("eddsa-jcs-2022"));
    proof.insert("created".into(), json!(created));
    proof.insert("verificationMethod".into(), json!(did_key_url(&key.public())));
    proof.insert("proofPurpose".into(), json!("assertionMethod"));
    if let Some(identity) = signer_identity {
        proof.insert("signerIdentity".into(), identity);
    }
    let signature = key.sign(&hash_data(&unsecured, &proof)?);
    proof.insert("proofValue".into(), json!(format!("z{}", base58_encode(signature))));
    let object = doc.as_object_mut().expect("checked above");
    let proofs = object.entry("proof").or_insert_with(|| json!([]));
    if proofs.is_object() {
        *proofs = json!([proofs.clone()]);
    }
    proofs.as_array_mut().ok_or_else(|| malformed("proof must be an array"))?.push(Value::Object(proof));
    Ok(())
}

/// Sign a capability (ZCAP) as its principal: an `eddsa-jcs-2022` proof for `capabilityDelegation`, below `root`. It is
/// the document's only proof, and has its `@context`.
pub fn add_capability_proof(zcap: &mut Value, principal: &Ed25519KeyPair, created: &str, root: &str) -> Result<()> {
    let unsecured = unsecured(zcap)?;
    let mut proof = Map::new();
    proof.insert("@context".into(), unsecured["@context"].clone());
    proof.insert("type".into(), json!("DataIntegrityProof"));
    proof.insert("cryptosuite".into(), json!("eddsa-jcs-2022"));
    proof.insert("created".into(), json!(created));
    proof.insert("verificationMethod".into(), json!(did_key_url(&principal.public())));
    proof.insert("proofPurpose".into(), json!("capabilityDelegation"));
    proof.insert("capabilityChain".into(), json!([root]));
    let signature = principal.sign(&hash_data(&unsecured, &proof)?);
    proof.insert("proofValue".into(), json!(format!("z{}", base58_encode(signature))));
    zcap["proof"] = Value::Object(proof);
    Ok(())
}

/// Whether a capability has the proof of [`add_capability_proof`], by the key it is about.
pub fn capability_proof_holds(zcap: &Value) -> bool {
    let check = || -> Result<bool> {
        let unsecured = unsecured(zcap)?;
        let proof = zcap["proof"].as_object().ok_or_else(|| malformed("proof"))?;
        let vm = proof.get("verificationMethod").and_then(Value::as_str).unwrap_or_default();
        let purpose = proof.get("proofPurpose").and_then(Value::as_str);
        if purpose != Some("capabilityDelegation") || zcap["invocationTarget"] != did_of_vm(vm) || proof.get("@context") != unsecured.get("@context") {
            return Ok(false);
        }
        let value = proof.get("proofValue").and_then(Value::as_str).and_then(|v| v.strip_prefix('z')).ok_or_else(|| malformed("proofValue"))?;
        Ok(ed25519_of_did_key(did_of_vm(vm))?.verify_ed25519(&hash_data(&unsecured, proof)?, &base58_decode(value)?).is_ok())
    };
    check().unwrap_or(false)
}

/// One proof of a set: who made it, and whether it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofCheck {
    pub verification_method: String,
    pub valid: bool,
}

impl ProofCheck {
    pub fn signer(&self) -> &str {
        did_of_vm(&self.verification_method)
    }
}

/// Check every proof of the document's proof set, in order. Proofs other than `eddsa-jcs-2022` by a did:key for
/// assertion are reported invalid.
pub fn verify_proofs(doc: &Value) -> Result<Vec<ProofCheck>> {
    verify_proofs_by(doc, |vm| ed25519_of_did_key(did_of_vm(vm)).ok())
}

/// [`verify_proofs`] with the keys of verification methods from elsewhere, for signers that have another DID than a
/// did:key.
pub fn verify_proofs_by(doc: &Value, key_of: impl Fn(&str) -> Option<PublicKey>) -> Result<Vec<ProofCheck>> {
    let unsecured = unsecured(doc)?;
    let proofs = match doc.get("proof") {
        Some(Value::Array(p)) => p.clone(),
        Some(p @ Value::Object(_)) => vec![p.clone()],
        None => vec![],
        Some(_) => return Err(malformed("proof must be an object or an array")),
    };
    proofs
        .iter()
        .map(|p| {
            let p = p.as_object().ok_or_else(|| malformed("a proof must be an object"))?;
            let vm = p.get("verificationMethod").and_then(Value::as_str).unwrap_or_default().to_string();
            let valid = verify_one(&unsecured, p, key_of(&vm)).unwrap_or(false);
            Ok(ProofCheck { verification_method: vm, valid })
        })
        .collect()
}

fn verify_one(unsecured: &Value, proof: &Map<String, Value>, key: Option<PublicKey>) -> Result<bool> {
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof")
        || proof.get("cryptosuite").and_then(Value::as_str) != Some("eddsa-jcs-2022")
        || proof.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod")
    {
        return Ok(false);
    }
    let value = proof.get("proofValue").and_then(Value::as_str).and_then(|v| v.strip_prefix('z')).ok_or_else(|| malformed("proofValue"))?;
    let signature = base58_decode(value)?;
    let Some(key) = key else { return Ok(false) };
    Ok(key.verify_ed25519(&hash_data(unsecured, proof)?, &signature).is_ok())
}

/// The Ed25519 key of a did:key.
pub fn ed25519_of_did_key(did: &str) -> Result<PublicKey> {
    let multibase = did.strip_prefix("did:key:").ok_or_else(|| invalid(format!("{did} is not a did:key")))?;
    match PublicKey::from_multibase(multibase)? {
        key @ PublicKey::Ed25519(_) => Ok(key),
        _ => Err(invalid(format!("{did} is not an Ed25519 did:key"))),
    }
}

// ---- consent and delegation credentials

/// SHA-256(salt ‖ JCS(agreement)), standard base64: a consent credential's `privateTermsDigest.digest`.
pub fn private_terms_digest(salt: &[u8], agreement: &Value) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(salt);
    hash.update(jcs(agreement)?);
    Ok(STANDARD.encode(hash.finalize()))
}

/// Check the private agreement behind a consent credential (`{ "salt", "agreement" }`) against its digest.
pub fn check_private_terms(credential: &Value, revealed: &Value) -> Result<()> {
    let named = &credential["credentialSubject"]["privateTermsDigest"];
    if named["alg"] != "sha256" {
        return Err(invalid("privateTermsDigest is not SHA-256"));
    }
    // The standard engine takes canonical, padded base64 only
    let salt = revealed["salt"].as_str().and_then(|s| STANDARD.decode(s).ok()).filter(|s| s.len() == 32);
    let salt = salt.ok_or_else(|| invalid("the agreement's salt is not 32 bytes of base64"))?;
    if revealed["agreement"].is_null() || named["digest"] != private_terms_digest(&salt, &revealed["agreement"])?.as_str() {
        return Err(invalid("the private agreement does not match the credential's privateTermsDigest"));
    }
    Ok(())
}

/// Whether two `assetBinding`s name the same hash of the same kind.
pub fn same_binding(a: &Value, b: &Value) -> bool {
    let hash = |v: &Value| v["hash"].as_str().and_then(|h| STANDARD.decode(h).ok());
    let named = |v: &Value| v["bindingType"].is_string() && v["alg"].is_string();
    named(a) && a["bindingType"] == b["bindingType"] && a["alg"] == b["alg"] && hash(a).is_some() && hash(a) == hash(b)
}

/// The uses a consent credential allows: its `permittedUses`, plus `aiTraining` and `digitalReplica` when allowed.
pub fn consent_uses(credential: &Value) -> Vec<String> {
    let terms = &credential["credentialSubject"]["consent"];
    let mut uses: Vec<String> = terms["permittedUses"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    for extra in ["aiTraining", "digitalReplica"] {
        if terms[extra] == "allowed" {
            uses.push(extra.to_string());
        }
    }
    uses
}

/// The delegation a consent credential names as its `evidence`, if any.
pub fn consent_evidence(credential: &Value) -> Option<&Value> {
    credential["evidence"].as_array()?.iter().find(|e| e["type"] == DELEGATION_EVIDENCE).map(|e| &e["delegationCredential"])
}

/// Whether `after` is `before` with only proofs appended (the same credential, cosigned).
pub fn only_proofs_added(before: &Value, after: &Value) -> bool {
    let proofs = |v: &Value| match v.get("proof") {
        Some(Value::Array(p)) => p.clone(),
        Some(p @ Value::Object(_)) => vec![p.clone()],
        _ => vec![],
    };
    let (old, new) = (proofs(before), proofs(after));
    unsecured(before).ok() == unsecured(after).ok() && new.len() >= old.len() && new[..old.len()] == old[..]
}

/// What a delegation allows: one domain and production, and a set of uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// `identity` or `asset`.
    pub domain: String,
    /// A URI naming the production.
    pub production: String,
    pub uses: Vec<String>,
}

impl Scope {
    pub fn validate(&self) -> Result<()> {
        if !["identity", "asset"].contains(&self.domain.as_str()) {
            return Err(invalid("a delegation's domain must be `identity` or `asset`"));
        }
        if self.production.trim() != self.production || !self.production.contains(':') || self.production.len() > 512 {
            return Err(invalid("a delegation's production must be a URI"));
        }
        if self.uses.is_empty() || self.uses.len() > 50 {
            return Err(invalid("a delegation names 1 to 50 uses"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for u in &self.uses {
            if u.is_empty() || u.trim() != u || u.len() > 128 || !seen.insert(u) {
                return Err(invalid(format!("invalid or repeated use `{u}`")));
            }
        }
        Ok(())
    }

    /// Whether this granted scope covers `requested`: the same domain and production, and every use granted.
    pub fn permits(&self, requested: &Scope) -> bool {
        self.domain == requested.domain && self.production == requested.production && requested.uses.iter().all(|u| self.uses.contains(u))
    }
}

/// A Bitstring Status List entry the requester assigns to a grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusEntry {
    #[serde(rename = "statusListCredential")]
    pub list: String,
    /// The did:web that signs the list, and does nothing else.
    #[serde(rename = "statusListIssuer")]
    pub issuer: String,
    #[serde(rename = "statusListIndex")]
    pub index: String,
}

/// What a `delegate` request asks the principal to grant, or (`delegated`) what the agent must hold.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DelegationRequest {
    /// The agent certificate's did:key.
    pub agent: String,
    /// `accept` and `delegated`: whose grant (`mailto:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub scope: Scope,
    #[serde(default)]
    pub valid_from: String,
    #[serde(default)]
    pub valid_until: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusEntry>,
}

impl DelegationRequest {
    /// What a principal checks before granting: a valid scope, a window of at most 31 days that hasn't ended, an
    /// Ed25519 did:key agent, and a status entry.
    pub fn check_grantable(&self, now: i64) -> Result<()> {
        self.scope.validate()?;
        let parse = |t: &str| crate::time::parse_datetime(t).ok_or_else(|| invalid(format!("bad time {t:?}")));
        let (from, until) = (parse(&self.valid_from)?, parse(&self.valid_until)?);
        if until <= from || until - from > MAX_DELEGATION_DAYS * 86_400 {
            return Err(invalid(format!("a delegation lasts at most {MAX_DELEGATION_DAYS} days")));
        }
        if until < now {
            return Err(invalid("the delegation's window has already ended"));
        }
        ed25519_of_did_key(&self.agent)?;
        let status = self.status.as_ref().ok_or_else(|| invalid("a delegation needs a status entry"))?;
        if !(status.list.starts_with("https://") || status.list.starts_with("http://")) || status.index.parse::<u64>().is_err() {
            return Err(invalid("the status entry needs a list URL and a numeric index"));
        }
        Ok(())
    }

    /// The delegation credential a principal issues for this request, before its proof.
    pub fn credential(&self, id: &str, principal_did_key: &str, principal: &str, request_id: &str, challenge: &str) -> Value {
        let status = self.status.clone().unwrap_or(StatusEntry { list: String::new(), issuer: String::new(), index: String::new() });
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", DELEGATION_CONTEXT, STATUS_CONTEXT],
            "type": ["VerifiableCredential", DELEGATION_TYPE],
            "id": id,
            "issuer": principal_did_key,
            "validFrom": self.valid_from,
            "validUntil": self.valid_until,
            "credentialSubject": { "id": self.agent, "principal": principal, "scope": self.scope, "onwardDelegation": false },
            "credentialStatus": {
                "id": format!("{}#{}", status.list, status.index),
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListIndex": status.index,
                "statusListCredential": status.list,
                "statusListIssuer": status.issuer,
            },
            "evidence": [{ "type": "CawgSignoffRequest", "request": request_id, "challenge": challenge }],
        })
    }
}

/// What an agent checks of a delegation it is asked to accept: that `principal_key` (a did:key), and nobody else, signed
/// exactly what `request` says, and that it may still be granted at `now`.
pub fn check_offered_delegation(credential: &Value, request: &DelegationRequest, principal_key: &str, now: i64) -> Result<()> {
    request.check_grantable(now)?;
    let principal = request.principal.as_deref().ok_or_else(|| invalid("the request doesn't say whose delegation it is"))?;
    // The principal chose the id, and the request and challenge are those of its own exchange
    let text = |v: &Value| v.as_str().filter(|t| !t.is_empty()).map(str::to_string).ok_or_else(|| invalid("the delegation has no id or evidence"));
    let evidence = &credential["evidence"][0];
    let expected = request.credential(&text(&credential["id"])?, principal_key, principal, &text(&evidence["request"])?, &text(&evidence["challenge"])?);
    if unsecured(credential)? != expected {
        return Err(invalid("the delegation is not what the request says, or not by the principal's key"));
    }
    match verify_proofs(credential)?.as_slice() {
        [proof] if proof.valid && proof.signer() == principal_key => Ok(()),
        _ => Err(invalid("the delegation must be signed by its principal alone")),
    }
}

/// What an agent checks of a delegation it is asked to sign under: it is a CAWG delegation without onward
/// delegation, to `agent` from `principal`, signed by its issuer and then accepted by the agent, valid at `now`,
/// and its scope covers `requested`.
pub fn check_held_delegation(credential: &Value, agent: &str, principal: Option<&str>, requested: &Scope, now: i64) -> Result<(), DelegationProblem> {
    let bad = |m: &str| DelegationProblem::Invalid(m.to_string());
    let subject = &credential["credentialSubject"];
    if subject["id"] != agent {
        return Err(bad("the delegation is not to this wallet's key"));
    }
    if principal.is_some() && principal != subject["principal"].as_str() {
        return Err(bad("the delegation is from another principal"));
    }
    let types = credential["type"].as_array().cloned().unwrap_or_default();
    if !types.iter().any(|t| t == DELEGATION_TYPE) || subject["onwardDelegation"] != false {
        return Err(bad("not a CAWG delegation credential without onward delegation"));
    }
    let issuer = credential["issuer"].as_str().unwrap_or_default();
    let proofs = verify_proofs(credential).map_err(|e| DelegationProblem::Invalid(e.to_string()))?;
    let signers: Vec<&str> = proofs.iter().map(ProofCheck::signer).collect();
    if !proofs.iter().all(|p| p.valid) || signers != [issuer, agent] {
        return Err(bad("the delegation must be signed by its issuer, and then accepted by this wallet"));
    }
    let at = |k: &str| credential[k].as_str().and_then(crate::time::parse_datetime);
    if at("validFrom").is_none_or(|t| t > now) || at("validUntil").is_none_or(|t| t < now) {
        return Err(bad("the delegation is not valid now"));
    }
    let held: Scope = serde_json::from_value(subject["scope"].clone()).map_err(|e| DelegationProblem::Invalid(format!("scope: {e}")))?;
    if !held.permits(requested) {
        return Err(DelegationProblem::OutOfScope(format!(
            "the delegation covers {} for {}, not {} for {}",
            held.production,
            held.uses.join(", "),
            requested.production,
            requested.uses.join(", ")
        )));
    }
    Ok(())
}

/// Why a delegation doesn't let an agent sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelegationProblem {
    Invalid(String),
    OutOfScope(String),
}

impl std::fmt::Display for DelegationProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) | Self::OutOfScope(m) => f.write_str(m),
        }
    }
}

// ---- the COSE Sig_structure of a cawg.x509.cose identity assertion

const COSE_ALG: i64 = 1;
const COSE_X5CHAIN: i64 = 33;
const COSE_EDDSA: i64 = -8;
const SIGNER_PAYLOAD_FIELDS: &[&str] = &["referenced_assertions", "sig_type", "role"];
const UNPROTECTED_ALLOWED: &[&str] = &["sigTst", "sigTst2"];

/// What a `Sig_structure` over a CAWG signer payload says.
#[derive(Clone, Debug, PartialEq)]
pub struct SignerPayload {
    pub sig_type: String,
    /// The labels of the referenced assertions (`c2pa.actions.v2`, `c2pa.hash.data`, …), in order.
    pub referenced: Vec<String>,
    pub roles: Vec<String>,
    /// `signer_payload` fields beyond the three this profile writes.
    pub extra_fields: Vec<String>,
    pub alg: Option<i64>,
    /// The protected header's `x5chain` (DER, leaf first), if it has one.
    pub x5chain: Option<Vec<Vec<u8>>>,
    /// The protected header as signed.
    pub protected: Vec<u8>,
    /// `signer_payload`, to compare with the finished assertion.
    pub payload: Cbor,
}

/// A hard-binding assertion (`c2pa.hash.*`), always referenced, announced or not.
pub fn is_hard_binding(label: &str) -> bool {
    label.starts_with("c2pa.hash.")
}

fn cbor_field<'a>(map: &'a [(Cbor, Cbor)], name: &str) -> Option<&'a Cbor> {
    map.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v)
}

fn chain_of(value: &Cbor) -> Result<Vec<Vec<u8>>> {
    match value {
        Cbor::Bytes(b) => Ok(vec![b.clone()]),
        Cbor::Array(a) => a.iter().map(|c| c.as_bytes().cloned().ok_or_else(|| malformed("x5chain entry"))).collect(),
        _ => Err(malformed("x5chain")),
    }
}

/// Decode `["Signature1", protected, external_aad, CBOR(signer_payload)]`.
pub fn decode_sig_structure(to_be_signed: &[u8]) -> Result<SignerPayload> {
    let parts = ciborium::from_reader::<Cbor, _>(to_be_signed)
        .map_err(|_| malformed("the Sig_structure is not CBOR"))?
        .into_array()
        .map_err(|_| malformed("the Sig_structure is not an array"))?;
    if parts.len() != 4 || parts[0].as_text() != Some("Signature1") {
        return Err(malformed("not a COSE Signature1 Sig_structure"));
    }
    let protected = parts[1].as_bytes().ok_or_else(|| malformed("the protected header is not a byte string"))?.clone();
    let header: Vec<(Cbor, Cbor)> = if protected.is_empty() {
        vec![]
    } else {
        ciborium::from_reader::<Cbor, _>(protected.as_slice())
            .map_err(|_| malformed("protected header"))?
            .into_map()
            .map_err(|_| malformed("the protected header is not a map"))?
    };
    let label = |n: i64| header.iter().find(|(k, _)| k.as_integer() == Some(n.into())).map(|(_, v)| v);
    let alg = label(COSE_ALG).and_then(Cbor::as_integer).and_then(|i| i64::try_from(i).ok());
    let x5chain = label(COSE_X5CHAIN).map(chain_of).transpose()?;

    if parts[2].as_bytes().is_none_or(|aad| !aad.is_empty()) {
        return Err(invalid("the Sig_structure has external_aad"));
    }
    let payload_bytes = parts[3].as_bytes().ok_or_else(|| malformed("the payload is not a byte string"))?;
    let payload: Cbor = ciborium::from_reader(payload_bytes.as_slice()).map_err(|_| malformed("signer_payload is not CBOR"))?;
    let map = payload.as_map().ok_or_else(|| malformed("signer_payload is not a map"))?;
    let sig_type = cbor_field(map, "sig_type").and_then(Cbor::as_text).ok_or_else(|| malformed("signer_payload has no sig_type"))?.to_string();
    let refs = cbor_field(map, "referenced_assertions").and_then(Cbor::as_array).ok_or_else(|| malformed("signer_payload has no referenced_assertions"))?;
    let mut referenced = Vec::new();
    for r in refs {
        let m = r.as_map().ok_or_else(|| malformed("a referenced assertion is not a map"))?;
        let url = cbor_field(m, "url").and_then(Cbor::as_text).ok_or_else(|| malformed("a referenced assertion has no url"))?;
        let label = url.rsplit_once("c2pa.assertions/").map(|(_, l)| l).ok_or_else(|| malformed(format!("unexpected assertion url {url}")))?;
        referenced.push(label.to_string());
    }
    let roles = match cbor_field(map, "role") {
        None => vec![],
        Some(r) => r
            .as_array()
            .ok_or_else(|| malformed("role is not an array"))?
            .iter()
            .map(|v| v.as_text().map(str::to_string).ok_or_else(|| malformed("a role is not text")))
            .collect::<Result<_>>()?,
    };
    let extra_fields = map
        .iter()
        .map(|(k, _)| k.as_text().map(str::to_string).unwrap_or_else(|| format!("{k:?}")))
        .filter(|k| !SIGNER_PAYLOAD_FIELDS.contains(&k.as_str()))
        .collect();
    Ok(SignerPayload { sig_type, referenced, roles, extra_fields, alg, x5chain, protected, payload })
}

impl SignerPayload {
    /// What a wallet checks before signing: `cawg.x509.cose` with EdDSA; exactly the announced labels plus a hard
    /// binding, each once; exactly the requested roles; no other `signer_payload` fields (no `expected_*`); and its
    /// own leaf certificate in `x5chain`.
    pub fn check(&self, announced: &[String], roles: &[String], own_leaf: &[u8]) -> Result<()> {
        if self.sig_type != CAWG_X509_SIG_TYPE {
            return Err(invalid(format!("unexpected sig_type {}", self.sig_type)));
        }
        if self.alg != Some(COSE_EDDSA) {
            return Err(invalid(format!("the protected header's alg is {:?}, not EdDSA (-8)", self.alg)));
        }
        if !self.extra_fields.is_empty() {
            return Err(invalid(format!("signer_payload has fields the wallet can't show: {}", self.extra_fields.join(", "))));
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(dup) = self.referenced.iter().find(|l| !seen.insert(l.as_str())) {
            return Err(invalid(format!("{dup} is referenced more than once")));
        }
        let (mut want, mut got) = (roles.to_vec(), self.roles.clone());
        want.sort();
        got.sort();
        if want != got {
            return Err(invalid(format!("the roles {:?} are not the requested {roles:?}", self.roles)));
        }
        let referenced: std::collections::BTreeSet<&str> = self.referenced.iter().map(String::as_str).filter(|l| !is_hard_binding(l)).collect();
        let announced: std::collections::BTreeSet<&str> = announced.iter().map(String::as_str).filter(|l| !is_hard_binding(l)).collect();
        if referenced != announced {
            return Err(invalid(format!("the referenced assertions {referenced:?} are not the announced {announced:?}")));
        }
        if self.referenced.iter().filter(|l| is_hard_binding(l)).count() != 1 {
            return Err(invalid("not exactly one hard-binding assertion is referenced"));
        }
        if self.x5chain.as_ref().and_then(|chain| chain.first()).map(Vec::as_slice) != Some(own_leaf) {
            return Err(invalid("the x5chain in the protected header is not this wallet's certificate"));
        }
        Ok(())
    }

    /// Check the finished `cawg.identity` assertion (CBOR) against what was signed: only `signer_payload`,
    /// `signature`, `pad1` and `pad2`; the same `signer_payload` (map order aside); a tagged COSE_Sign1 with the
    /// signed protected header, a detached payload, at most time-stamps unprotected, and our signature; zero pads.
    pub fn confirm(&self, assertion: &[u8], signature: &[u8]) -> Result<()> {
        let value: Cbor = ciborium::from_reader(assertion).map_err(|_| malformed("the identity assertion is not CBOR"))?;
        let map = value.as_map().ok_or_else(|| malformed("the identity assertion is not a map"))?;
        if let Some((k, _)) = map.iter().find(|(k, _)| !matches!(k.as_text(), Some("signer_payload" | "signature" | "pad1" | "pad2"))) {
            return Err(invalid(format!("unexpected identity assertion field {k:?}")));
        }
        if cbor_field(map, "signer_payload").map(sorted) != Some(sorted(&self.payload)) {
            return Err(invalid("the signer_payload in the manifest is not the one this wallet signed"));
        }
        let cose = cbor_field(map, "signature").and_then(Cbor::as_bytes).ok_or_else(|| invalid("the identity assertion has no signature"))?;
        let parts = match ciborium::from_reader::<Cbor, _>(cose.as_slice()).map_err(|_| malformed("the signature is not CBOR"))? {
            Cbor::Tag(18, inner) => *inner,
            _ => return Err(invalid("the signature is not a tagged COSE_Sign1")),
        }
        .into_array()
        .map_err(|_| malformed("the COSE_Sign1 is not an array"))?;
        let [protected, unprotected, payload, sig] = <[Cbor; 4]>::try_from(parts).map_err(|_| malformed("the COSE_Sign1 does not have 4 parts"))?;
        if protected.as_bytes() != Some(&self.protected) {
            return Err(invalid("the COSE protected header is not the one this wallet signed"));
        }
        let unprotected = unprotected.as_map().ok_or_else(|| malformed("the COSE unprotected header is not a map"))?;
        if let Some((k, _)) = unprotected.iter().find(|(k, _)| !k.as_text().is_some_and(|k| UNPROTECTED_ALLOWED.contains(&k))) {
            return Err(invalid(format!("unexpected unprotected COSE header {k:?}")));
        }
        if !payload.is_null() {
            return Err(invalid("the COSE payload is not detached"));
        }
        if sig.as_bytes().map(Vec::as_slice) != Some(signature) {
            return Err(invalid("the COSE signature is not the one this wallet returned"));
        }
        for pad in ["pad1", "pad2"] {
            match cbor_field(map, pad) {
                None if pad == "pad2" => {}
                Some(Cbor::Bytes(b)) if b.iter().all(|&x| x == 0) => {}
                _ => return Err(invalid(format!("{pad} is missing or not all zeros"))),
            }
        }
        Ok(())
    }
}

/// The JUMBF content type of a CBOR assertion.
const CBOR_BOX: [u8; 16] = [0x63, 0x62, 0x6f, 0x72, 0, 0x11, 0, 0x10, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71];

/// One JUMBF box at the start of `bytes`: its type, its content, and what follows it.
fn read_box(bytes: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    let head = bytes.get(..8).ok_or_else(|| malformed("the assertion ends inside a box"))?;
    let size = u32::from_be_bytes(head[..4].try_into().expect("4 bytes")) as usize;
    if size < 8 || size > bytes.len() {
        return Err(malformed("the assertion has a box of the wrong size"));
    }
    Ok((&head[4..], &bytes[8..size], &bytes[size..]))
}

/// The label and CBOR of an assertion's superbox payload: a `jumd` box (CBOR type, label, at most a salt), then one
/// `cbor` box and nothing after it.
fn read_cbor_assertion(payload: &[u8]) -> Result<(&str, &[u8])> {
    let (kind, d, rest) = read_box(payload)?;
    if kind != b"jumd" || d.len() < 18 || d[..16] != CBOR_BOX {
        return Err(invalid("not a CBOR assertion"));
    }
    // Requestable (0x01), label (0x02) and private data (0x10, the salt); an id or a signature isn't used
    let toggles = d[16];
    if toggles & 0x02 == 0 || toggles & !0x13 != 0 {
        return Err(invalid("an assertion description this wallet doesn't read"));
    }
    let end = d[17..].iter().position(|b| *b == 0).ok_or_else(|| malformed("the assertion's label does not end"))? + 17;
    let label = std::str::from_utf8(&d[17..end]).map_err(|_| malformed("the assertion's label"))?;
    let after = &d[end + 1..];
    let only_salt = if toggles & 0x10 != 0 { matches!(read_box(after)?, (b"c2sh", _, [])) } else { after.is_empty() };
    if !only_salt {
        return Err(invalid("the assertion's description holds more than a label and a salt"));
    }
    match read_box(rest)? {
        (b"cbor", cbor, []) => Ok((label, cbor)),
        _ => Err(invalid("the assertion is not one CBOR box")),
    }
}

/// CBOR that is JSON, and could not be read another way: keys are text and not repeated, and the encoding is the
/// shortest.
fn json_of_cbor(bytes: &[u8]) -> Result<Value> {
    fn json(v: &Cbor) -> Option<Value> {
        Some(match v {
            Cbor::Null => Value::Null,
            Cbor::Bool(b) => json!(b),
            Cbor::Text(t) => json!(t),
            Cbor::Float(f) => json!(f),
            Cbor::Integer(i) => json!(i64::try_from(*i).ok()?),
            Cbor::Array(a) => Value::Array(a.iter().map(json).collect::<Option<_>>()?),
            Cbor::Map(m) => {
                let mut out = Map::new();
                for (k, v) in m {
                    if out.insert(k.as_text()?.to_string(), json(v)?).is_some() {
                        return None;
                    }
                }
                Value::Object(out)
            }
            _ => return None,
        })
    }
    let value: Cbor = ciborium::from_reader(bytes).map_err(|_| malformed("the assertion's CBOR"))?;
    let mut again = Vec::new();
    ciborium::into_writer(&value, &mut again).map_err(|_| malformed("the assertion's CBOR"))?;
    if again != bytes {
        return Err(invalid("the assertion's CBOR is not in its shortest form, or has bytes after it"));
    }
    json(&value).ok_or_else(|| invalid("the assertion's CBOR is not JSON"))
}

impl SignerPayload {
    /// Checks an assertion that was announced with its content: `payload`, as the requester sent it, is what the
    /// reference to `label` hashes, is that assertion, and says `content`.
    pub fn check_assertion(&self, label: &str, content: &Value, payload: &[u8]) -> Result<()> {
        let refs = self.payload.as_map().and_then(|m| cbor_field(m, "referenced_assertions")).and_then(Cbor::as_array);
        let named = |r: &&Vec<(Cbor, Cbor)>| cbor_field(r, "url").and_then(Cbor::as_text).and_then(|u| u.rsplit_once("c2pa.assertions/")).is_some_and(|(_, l)| l == label);
        let reference = refs.into_iter().flatten().filter_map(Cbor::as_map).find(named).ok_or_else(|| invalid(format!("{label} is not referenced")))?;
        if cbor_field(reference, "alg").is_some_and(|a| a.as_text() != Some("sha256")) {
            return Err(invalid(format!("{label} is referenced with a hash other than sha256")));
        }
        let hash = Sha256::digest(payload);
        if cbor_field(reference, "hash").and_then(Cbor::as_bytes).map(Vec::as_slice) != Some(hash.as_slice()) {
            return Err(invalid(format!("the bytes of {label} are not what is being signed")));
        }
        let (own, cbor) = read_cbor_assertion(payload)?;
        if own != label {
            return Err(invalid(format!("the bytes sent for {label} are {own}")));
        }
        if json_of_cbor(cbor)? != *content {
            return Err(invalid(format!("{label} does not say what the request said")));
        }
        Ok(())
    }
}

/// Every map's entries in key order, so two encodings of one map compare equal.
fn sorted(v: &Cbor) -> Cbor {
    match v {
        Cbor::Map(m) => {
            let mut m: Vec<(Cbor, Cbor)> = m.iter().map(|(k, v)| (sorted(k), sorted(v))).collect();
            m.sort_by(|(a, _), (b, _)| format!("{a:?}").cmp(&format!("{b:?}")));
            Cbor::Map(m)
        }
        Cbor::Array(a) => Cbor::Array(a.iter().map(sorted).collect()),
        Cbor::Tag(t, inner) => Cbor::Tag(*t, Box::new(sorted(inner))),
        other => other.clone(),
    }
}

/// The did:key of an Ed25519 key pair.
pub fn did_key_of(key: &Ed25519KeyPair) -> String {
    did_key(&key.public())
}

impl From<DelegationProblem> for Error {
    fn from(p: DelegationProblem) -> Self {
        invalid(p.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cbor(v: &Cbor) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    }

    fn text(s: &str) -> Cbor {
        Cbor::Text(s.into())
    }

    fn reference(label: &str) -> Cbor {
        Cbor::Map(vec![(text("url"), text(&format!("self#jumbf=c2pa.assertions/{label}"))), (text("hash"), Cbor::Bytes(vec![1; 32]))])
    }

    fn payload(labels: &[&str], roles: &[&str]) -> Cbor {
        let mut map = vec![
            (text("referenced_assertions"), Cbor::Array(labels.iter().map(|l| reference(l)).collect())),
            (text("sig_type"), text(CAWG_X509_SIG_TYPE)),
        ];
        if !roles.is_empty() {
            map.push((text("role"), Cbor::Array(roles.iter().map(|r| text(r)).collect())));
        }
        Cbor::Map(map)
    }

    fn sig_structure(alg: i64, leaf: &[u8], payload: &Cbor) -> (Vec<u8>, Vec<u8>) {
        let protected = cbor(&Cbor::Map(vec![(Cbor::Integer(1.into()), Cbor::Integer(alg.into())), (Cbor::Integer(33.into()), Cbor::Array(vec![Cbor::Bytes(leaf.to_vec())]))]));
        let tbs = cbor(&Cbor::Array(vec![text("Signature1"), Cbor::Bytes(protected.clone()), Cbor::Bytes(vec![]), Cbor::Bytes(cbor(payload))]));
        (tbs, protected)
    }

    #[test]
    fn sig_structures_are_checked_against_what_was_announced() {
        let leaf = b"leaf".to_vec();
        let announced = vec!["c2pa.actions.v2".to_string(), CONSENT_LABEL.to_string()];
        let roles = vec!["cawg.creator".to_string()];
        let good = payload(&["c2pa.actions.v2", "c2pa.hash.data", CONSENT_LABEL], &["cawg.creator"]);
        let (tbs, protected) = sig_structure(-8, &leaf, &good);
        let decoded = decode_sig_structure(&tbs).unwrap();
        decoded.check(&announced, &roles, &leaf).unwrap();

        let refuse = |p: Cbor, alg: i64, leaf_in_header: &[u8]| decode_sig_structure(&sig_structure(alg, leaf_in_header, &p).0).unwrap().check(&announced, &roles, &leaf).is_err();
        assert!(refuse(good.clone(), -7, &leaf), "ES256");
        assert!(refuse(good.clone(), -8, b"another"), "someone else's chain");
        assert!(refuse(payload(&["c2pa.actions.v2", CONSENT_LABEL], &["cawg.creator"]), -8, &leaf), "no hard binding");
        assert!(refuse(payload(&["c2pa.actions.v2", "c2pa.hash.data"], &["cawg.creator"]), -8, &leaf), "consent left out");
        assert!(refuse(payload(&["c2pa.actions.v2", "c2pa.hash.data", CONSENT_LABEL, "c2pa.ingredient.v3"], &["cawg.creator"]), -8, &leaf), "more");
        assert!(refuse(payload(&["c2pa.actions.v2", "c2pa.hash.data", CONSENT_LABEL, CONSENT_LABEL], &["cawg.creator"]), -8, &leaf), "twice");
        assert!(refuse(payload(&["c2pa.actions.v2", "c2pa.hash.data", CONSENT_LABEL], &["cawg.editor"]), -8, &leaf), "roles");
        let mut extra = good.clone();
        if let Cbor::Map(m) = &mut extra {
            m.push((text("expected_partial_claim"), Cbor::Bytes(vec![])));
        }
        assert!(refuse(extra, -8, &leaf), "expected_*");

        // The finished assertion
        let signature = vec![7u8; 64];
        let cose = |protected: &[u8], unprotected: Vec<(Cbor, Cbor)>, payload: Cbor, sig: &[u8]| {
            cbor(&Cbor::Tag(18, Box::new(Cbor::Array(vec![Cbor::Bytes(protected.to_vec()), Cbor::Map(unprotected), payload, Cbor::Bytes(sig.to_vec())]))))
        };
        let assertion = |sp: Cbor, cose: Vec<u8>, pad: Vec<u8>| {
            cbor(&Cbor::Map(vec![(text("signature"), Cbor::Bytes(cose)), (text("signer_payload"), sp), (text("pad1"), Cbor::Bytes(pad))]))
        };
        // Map order differs from what was signed: still the same payload
        let reordered = match &good {
            Cbor::Map(m) => Cbor::Map(m.iter().rev().cloned().collect()),
            _ => unreachable!(),
        };
        decoded.confirm(&assertion(reordered, cose(&protected, vec![], Cbor::Null, &signature), vec![0; 10]), &signature).unwrap();
        decoded.confirm(&assertion(good.clone(), cose(&protected, vec![(text("sigTst2"), Cbor::Bytes(vec![1]))], Cbor::Null, &signature), vec![]), &signature).unwrap();
        let bad = [
            assertion(good.clone(), cose(&protected, vec![], Cbor::Null, &[8; 64]), vec![]),
            assertion(good.clone(), cose(&protected, vec![], Cbor::Bytes(vec![1]), &signature), vec![]),
            assertion(good.clone(), cose(&protected, vec![(text("x5chain"), Cbor::Bytes(vec![]))], Cbor::Null, &signature), vec![]),
            assertion(good.clone(), cose(b"other", vec![], Cbor::Null, &signature), vec![]),
            assertion(good.clone(), cose(&protected, vec![], Cbor::Null, &signature), vec![1]),
            assertion(payload(&["c2pa.hash.data"], &[]), cose(&protected, vec![], Cbor::Null, &signature), vec![]),
        ];
        for (n, a) in bad.iter().enumerate() {
            assert!(decoded.confirm(a, &signature).is_err(), "case {n}");
        }
    }

    #[test]
    fn proof_sets() {
        let (issuer, holder) = (Ed25519KeyPair::from_secret([1; 32]), Ed25519KeyPair::from_secret([2; 32]));
        let mut credential = json!({ "@context": ["https://www.w3.org/ns/credentials/v2"], "issuer": did_key_of(&issuer), "credentialSubject": { "id": "mailto:a@example.com" } });
        add_proof(&mut credential, &issuer, "2026-12-18T00:00:00Z").unwrap();
        let issued = credential.clone();
        add_proof(&mut credential, &holder, "2026-12-18T00:00:01Z").unwrap();
        let checks = verify_proofs(&credential).unwrap();
        assert_eq!(checks.iter().map(ProofCheck::signer).collect::<Vec<_>>(), [did_key_of(&issuer), did_key_of(&holder)]);
        assert!(checks.iter().all(|c| c.valid));
        assert!(only_proofs_added(&issued, &credential));
        let mut changed = credential.clone();
        changed["credentialSubject"]["id"] = json!("mailto:b@example.com");
        assert!(verify_proofs(&changed).unwrap().iter().all(|c| !c.valid));
        assert!(!only_proofs_added(&issued, &changed));
    }

    #[test]
    fn a_proof_covers_who_signed() {
        let key = Ed25519KeyPair::from_secret([2; 32]);
        let mut credential = json!({ "@context": ["https://www.w3.org/ns/credentials/v2"], "issuer": "x" });
        add_proof_as(&mut credential, &key, "2026-12-18T00:00:00Z", Some(json!({ "type": "x509", "x5c": ["AA=="] }))).unwrap();
        assert!(verify_proofs(&credential).unwrap()[0].valid);
        credential["proof"][0]["signerIdentity"]["x5c"][0] = json!("AQ==");
        assert!(!verify_proofs(&credential).unwrap()[0].valid);
    }

    #[test]
    fn announced_content() {
        const LABEL: &str = "cawg.registry";
        let boxed = |kind: &[u8], content: &[u8]| [&(content.len() as u32 + 8).to_be_bytes()[..], kind, content].concat();
        let assertion = |label: &str, content: &[u8]| {
            let salt = boxed(b"c2sh", &[9; 16]);
            boxed(b"jumd", &[&CBOR_BOX[..], &[0x13], label.as_bytes(), &[0], &salt].concat()).into_iter().chain(boxed(b"cbor", content)).collect::<Vec<u8>>()
        };
        let payload_of = |bytes: &[u8]| {
            let hash = Sha256::digest(bytes).to_vec();
            let reference = Cbor::Map(vec![(text("url"), text(&format!("self#jumbf=c2pa.assertions/{LABEL}"))), (text("hash"), Cbor::Bytes(hash))]);
            SignerPayload {
                sig_type: String::new(),
                referenced: vec![],
                roles: vec![],
                extra_fields: vec![],
                alg: None,
                x5chain: None,
                protected: vec![],
                payload: Cbor::Map(vec![(text("referenced_assertions"), Cbor::Array(vec![reference]))]),
            }
        };
        let says = json!({ "registries": [{ "url": "https://r.example/m/1" }] });
        let url = |u: &str| Cbor::Map(vec![(text("url"), text(u))]);
        let content = |u: &str| cbor(&Cbor::Map(vec![(text("registries"), Cbor::Array(vec![url(u)]))]));
        let good = assertion(LABEL, &content("https://r.example/m/1"));
        payload_of(&good).check_assertion(LABEL, &says, &good).unwrap();

        let refused = |bytes: &[u8]| payload_of(bytes).check_assertion(LABEL, &says, bytes).is_err();
        assert!(refused(&assertion(LABEL, &content("https://evil.example/m/1"))), "another link");
        assert!(refused(&assertion("cawg.other", &content("https://r.example/m/1"))), "another assertion");
        assert!(refused(&[good.clone(), vec![0]].concat()), "bytes after it");
        assert!(refused(&good[..good.len() - 1]), "cut short");
        let twice = cbor(&Cbor::Map(vec![(text("registries"), Cbor::Null), (text("registries"), Cbor::Array(vec![url("https://r.example/m/1")]))]));
        assert!(refused(&assertion(LABEL, &twice)), "a repeated key");
        assert!(payload_of(b"other").check_assertion(LABEL, &says, &good).is_err(), "not what is signed");
    }

    #[test]
    fn delegations() {
        let (principal, agent) = (Ed25519KeyPair::from_secret([3; 32]), Ed25519KeyPair::from_secret([4; 32]));
        let scope = Scope { domain: "asset".into(), production: "urn:example:production:shoot".into(), uses: vec!["editorial".into(), "social".into()] };
        let request = DelegationRequest {
            agent: did_key_of(&agent),
            principal: None,
            scope: scope.clone(),
            valid_from: "2026-12-01T00:00:00Z".into(),
            valid_until: "2026-12-31T00:00:00Z".into(),
            status: Some(StatusEntry { list: "https://r.example/status/1".into(), issuer: "did:web:r.example:status".into(), index: "7".into() }),
        };
        let now = crate::time::parse_datetime("2026-12-18T00:00:00Z").unwrap();
        request.check_grantable(now).unwrap();
        let too_long = DelegationRequest { valid_until: "2027-01-02T00:00:00Z".into(), ..request.clone() };
        assert!(too_long.check_grantable(now).is_err());
        assert!(request.check_grantable(crate::time::parse_datetime("2027-02-01T00:00:00Z").unwrap()).is_err(), "over");

        let mut vc = request.credential("urn:uuid:1", &did_key_of(&principal), "mailto:p@example.com", "req", "ch");
        add_proof(&mut vc, &principal, "2026-12-18T00:00:00Z").unwrap();
        let editorial = Scope { uses: vec!["editorial".into()], ..scope.clone() };
        let agent_did = did_key_of(&agent);
        let offered = DelegationRequest { principal: Some("mailto:p@example.com".into()), ..request.clone() };
        let principal_did = did_key_of(&principal);
        check_offered_delegation(&vc, &offered, &principal_did, now).unwrap();
        assert!(check_offered_delegation(&vc, &request, &principal_did, now).is_err(), "nobody's");
        assert!(check_offered_delegation(&vc, &offered, &agent_did, now).is_err(), "by another key");
        assert!(check_offered_delegation(&vc, &DelegationRequest { scope: editorial.clone(), ..offered.clone() }, &principal_did, now).is_err(), "more than it says");
        assert!(check_offered_delegation(&vc, &offered, &principal_did, now + 40 * 86_400).is_err(), "over");
        let mut changed = vc.clone();
        changed["credentialSubject"]["onwardDelegation"] = json!(true);
        assert!(check_offered_delegation(&changed, &offered, &principal_did, now).is_err(), "onward");
        assert!(check_held_delegation(&vc, &agent_did, Some("mailto:p@example.com"), &editorial, now).is_err(), "not accepted yet");
        add_proof(&mut vc, &agent, "2026-12-18T00:00:00Z").unwrap();
        assert!(check_offered_delegation(&vc, &offered, &principal_did, now).is_err(), "accepted already");
        check_held_delegation(&vc, &agent_did, Some("mailto:p@example.com"), &editorial, now).unwrap();
        assert!(matches!(check_held_delegation(&vc, &agent_did, None, &Scope { uses: vec!["commercial".into()], ..scope.clone() }, now), Err(DelegationProblem::OutOfScope(_))));
        assert!(check_held_delegation(&vc, &did_key_of(&principal), None, &editorial, now).is_err(), "not to us");
        assert!(check_held_delegation(&vc, &agent_did, Some("mailto:q@example.com"), &editorial, now).is_err(), "another principal");
        assert!(check_held_delegation(&vc, &agent_did, None, &editorial, now + 40 * 86_400).is_err(), "expired");
    }
}
