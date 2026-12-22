//! Linked Data Proofs with Ed25519: `Ed25519Signature2018` (a detached JWS) and `Ed25519Signature2020`
//! (a multibase `proofValue`), signed over
//! `sha256(canonical proof options) ‖ sha256(canonical document)` as jsonld-signatures does. Also the Data Integrity
//! cryptosuites that sign the same bytes: `eddsa-rdfc-2022` (Ed25519) and, to verify, `ecdsa-rdfc-2019` with P-256.

use owt_didcomm::did::{did_of, DidResolver};
use owt_didcomm::encoding::{b64url_decode, b64url_encode, base58_decode, base58_encode};
use owt_didcomm::{Ed25519KeyPair, PublicKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{invalid, malformed, Error, Result};
use crate::jsonld::{canonize, DocumentLoader};

pub const ED25519_SIGNATURE_2018: &str = "Ed25519Signature2018";
pub const ED25519_SIGNATURE_2020: &str = "Ed25519Signature2020";
pub const ED25519_2020_CONTEXT: &str = "https://w3id.org/security/suites/ed25519-2020/v1";
pub const SECURITY_V2_CONTEXT: &str = "https://w3id.org/security/v2";

/// The proof type of every Data Integrity cryptosuite.
pub const DATA_INTEGRITY_PROOF: &str = "DataIntegrityProof";
pub const EDDSA_RDFC_2022: &str = "eddsa-rdfc-2022";
pub const ECDSA_RDFC_2019: &str = "ecdsa-rdfc-2019";

pub const ASSERTION_METHOD: &str = "assertionMethod";
pub const AUTHENTICATION: &str = "authentication";

/// The JWS header of `Ed25519Signature2018`: unencoded payload.
const JWS_HEADER: &str = r#"{"alg":"EdDSA","b64":false,"crit":["b64"]}"#;

pub fn supported_proof_type(t: &str) -> bool {
    matches!(t, ED25519_SIGNATURE_2018 | ED25519_SIGNATURE_2020)
}

#[derive(Clone, Debug)]
pub struct ProofOptions {
    pub proof_type: String,
    pub verification_method: String,
    pub proof_purpose: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub created: String,
    pub challenge: Option<String>,
    pub domain: Option<String>,
}

/// What a verified proof was made with.
#[derive(Clone, Debug)]
pub struct VerifiedProof {
    pub proof_type: String,
    pub verification_method: String,
    /// The DID that controls the verification method.
    pub controller: String,
    pub created: Option<String>,
}

fn contexts(document: &Value) -> Vec<&str> {
    match document.get("@context") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    }
}

/// Adds the suite's context to the document if its proof terms are not otherwise defined, as the suites do when
/// signing.
pub fn with_suite_context(document: &Value, proof_type: &str) -> Value {
    let mut document = document.clone();
    if proof_type == ED25519_SIGNATURE_2020 && !contexts(&document).contains(&ED25519_2020_CONTEXT) {
        match document.get_mut("@context") {
            Some(Value::Array(a)) => a.push(json!(ED25519_2020_CONTEXT)),
            Some(other) => *other = json!([other.take(), ED25519_2020_CONTEXT]),
            None => document["@context"] = json!([SECURITY_V2_CONTEXT, ED25519_2020_CONTEXT]),
        }
    }
    document
}

fn verify_data(document: &Value, proof: &Map<String, Value>, loader: &dyn DocumentLoader) -> Result<Vec<u8>> {
    let mut options = Map::new();
    options.insert("@context".into(), document.get("@context").cloned().unwrap_or(json!(SECURITY_V2_CONTEXT)));
    for (k, v) in proof {
        if !matches!(k.as_str(), "jws" | "proofValue" | "signatureValue" | "@context") {
            options.insert(k.clone(), v.clone());
        }
    }
    let mut unsigned = document.clone();
    if let Some(m) = unsigned.as_object_mut() {
        m.remove("proof");
    }
    let mut data = Sha256::digest(canonize(&Value::Object(options), loader)?.as_bytes()).to_vec();
    data.extend_from_slice(&Sha256::digest(canonize(&unsigned, loader)?.as_bytes()));
    Ok(data)
}

/// Signs a document (any `proof` it has is replaced).
pub fn sign(document: &Value, options: &ProofOptions, key: &Ed25519KeyPair, loader: &dyn DocumentLoader) -> Result<Value> {
    if !supported_proof_type(&options.proof_type) {
        return Err(Error::Unsupported(format!("proof type {}", options.proof_type)));
    }
    let mut document = with_suite_context(document, &options.proof_type);
    let map = document.as_object_mut().ok_or_else(|| malformed("not a JSON-LD object"))?;
    map.remove("proof");
    let mut proof = Map::new();
    proof.insert("type".into(), json!(options.proof_type));
    proof.insert("created".into(), json!(options.created));
    proof.insert("verificationMethod".into(), json!(options.verification_method));
    proof.insert("proofPurpose".into(), json!(options.proof_purpose));
    if let Some(c) = &options.challenge {
        proof.insert("challenge".into(), json!(c));
    }
    if let Some(d) = &options.domain {
        proof.insert("domain".into(), json!(d));
    }
    let data = verify_data(&document, &proof, loader)?;
    if options.proof_type == ED25519_SIGNATURE_2018 {
        let header = b64url_encode(JWS_HEADER);
        let mut input = format!("{header}.").into_bytes();
        input.extend_from_slice(&data);
        let signature = key.sign(&input);
        proof.insert("jws".into(), json!(format!("{header}..{}", b64url_encode(signature))));
    } else {
        proof.insert("proofValue".into(), json!(format!("z{}", base58_encode(key.sign(&data)))));
    }
    document["proof"] = Value::Object(proof);
    Ok(document)
}

/// Signs a document with a `DataIntegrityProof` of cryptosuite `eddsa-rdfc-2022`, for authentication over a
/// verifier's `challenge` and `domain`. The document's own contexts must define the proof's terms, as
/// `https://www.w3.org/ns/credentials/v2` does.
pub fn sign_eddsa_rdfc_2022(
    document: &Value,
    verification_method: &str,
    challenge: &str,
    domain: &str,
    created: &str,
    key: &Ed25519KeyPair,
    loader: &dyn DocumentLoader,
) -> Result<Value> {
    let mut document = document.clone();
    document.as_object_mut().ok_or_else(|| malformed("not a JSON-LD object"))?.remove("proof");
    let proof = json!({
        "type": DATA_INTEGRITY_PROOF,
        "cryptosuite": EDDSA_RDFC_2022,
        "created": created,
        "verificationMethod": verification_method,
        "proofPurpose": AUTHENTICATION,
        "challenge": challenge,
        "domain": domain,
    });
    let Value::Object(mut proof) = proof else { unreachable!() };
    let signature = key.sign(&verify_data(&document, &proof, loader)?);
    proof.insert("proofValue".into(), json!(format!("z{}", base58_encode(signature))));
    document["proof"] = Value::Object(proof);
    Ok(document)
}

/// Verifies a document's proof: its signature, by a key of the DID that the verification method belongs to and
/// that the DID lists for `purpose`, and the challenge and domain when given.
pub fn verify(
    document: &Value,
    purpose: &str,
    challenge: Option<&str>,
    domain: Option<&str>,
    resolver: &dyn DidResolver,
    loader: &dyn DocumentLoader,
) -> Result<VerifiedProof> {
    let proof = match document.get("proof") {
        Some(Value::Object(p)) => p,
        Some(Value::Array(_)) => return Err(Error::Unsupported("more than one proof".into())),
        _ => return Err(invalid("no proof")),
    };
    let proof_type = proof.get("type").and_then(Value::as_str).unwrap_or_default();
    let cryptosuite = proof.get("cryptosuite").and_then(Value::as_str).unwrap_or_default();
    let data_integrity = proof_type == DATA_INTEGRITY_PROOF && matches!(cryptosuite, EDDSA_RDFC_2022 | ECDSA_RDFC_2019);
    if !data_integrity && !supported_proof_type(proof_type) {
        return Err(Error::Unsupported(format!("proof type {proof_type} {cryptosuite}")));
    }
    if proof.get("proofPurpose").and_then(Value::as_str) != Some(purpose) {
        return Err(invalid(format!("proof purpose is not {purpose}")));
    }
    if let Some(expected) = challenge {
        if proof.get("challenge").and_then(Value::as_str) != Some(expected) {
            return Err(invalid("proof challenge does not match"));
        }
    }
    if let Some(expected) = domain {
        let ok = match proof.get("domain") {
            Some(Value::String(d)) => d == expected,
            Some(Value::Array(a)) => a.iter().any(|d| d.as_str() == Some(expected)),
            _ => false,
        };
        if !ok {
            return Err(invalid("proof domain does not match"));
        }
    }
    let vm = match proof.get("verificationMethod") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str).unwrap_or_default().to_string(),
        _ => String::new(),
    };
    if !vm.starts_with("did:") || !vm.contains('#') {
        return Err(Error::Unsupported(format!("verification method {vm}: only DID URLs")));
    }
    let controller = did_of(&vm).to_string();
    let did_doc = resolver.resolve(&controller)?;
    let method = match purpose {
        ASSERTION_METHOD => did_doc.assertion_key(&vm),
        AUTHENTICATION => did_doc.authentication_key(&vm),
        _ => return Err(Error::Unsupported(format!("proof purpose {purpose}"))),
    }
    .ok_or_else(|| invalid(format!("{vm} is not an {purpose} key of {controller}")))?;
    let p256 = data_integrity && cryptosuite == ECDSA_RDFC_2019;
    if !matches!((&method.key, p256), (PublicKey::Ed25519(_), false) | (PublicKey::P256(_), true)) {
        return Err(Error::Unsupported(format!("a {} key for a {proof_type} {cryptosuite} proof", method.key.crv())));
    }

    let data = verify_data(document, proof, loader)?;
    if proof_type == ED25519_SIGNATURE_2018 {
        let jws = proof.get("jws").and_then(Value::as_str).ok_or_else(|| invalid("no jws"))?;
        let (header, signature) = match jws.split('.').collect::<Vec<_>>()[..] {
            [h, "", s] => (h, s),
            _ => return Err(malformed("not a detached JWS")),
        };
        let parsed: Value = serde_json::from_slice(&b64url_decode(header)?)?;
        let expected: Value = serde_json::from_str(JWS_HEADER).expect("the header");
        if parsed != expected {
            return Err(invalid("unexpected JWS header for Ed25519Signature2018"));
        }
        let mut input = format!("{header}.").into_bytes();
        input.extend_from_slice(&data);
        method.key.verify_ed25519(&input, &b64url_decode(signature)?)?;
    } else {
        let value = proof.get("proofValue").and_then(Value::as_str).ok_or_else(|| invalid("no proofValue"))?;
        let encoded = value.strip_prefix('z').ok_or_else(|| malformed("proofValue is not base58btc multibase"))?;
        method.key.verify(if p256 { "ES256" } else { "EdDSA" }, &data, &base58_decode(encoded)?)?;
    }
    Ok(VerifiedProof {
        proof_type: proof_type.to_string(),
        verification_method: vm,
        controller,
        created: proof.get("created").and_then(Value::as_str).map(str::to_string),
    })
}
