//! W3C Verifiable Credentials in JSON-LD with Linked Data Proofs (`ldp_vc`), and presentations of them
//! (`ldp_vp`). Also credentials secured as a JWT (`vc+jwt`, VC-JOSE-COSE).

use owt_didcomm::did::{did_of, same_did, DidResolver};
use owt_didcomm::jws::Jwt;
use owt_didcomm::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::error::{invalid, malformed, Error, Result};
use crate::jsonld::DocumentLoader;
use crate::ldp::{self, ProofOptions, VerifiedProof, ASSERTION_METHOD, AUTHENTICATION, ED25519_SIGNATURE_2018};
use crate::signing::{self, Unsigned};
use crate::time::{format_datetime, parse_datetime};

pub const CREDENTIALS_V1_CONTEXT: &str = "https://www.w3.org/2018/credentials/v1";
pub const CREDENTIALS_V2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
pub const SUBMISSION_CONTEXT: &str = "https://identity.foundation/presentation-exchange/submission/v1";

/// Clock skew allowed on validity dates.
const SKEW: i64 = 300;

/// A credential whose issuer signature checked out.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedLdCredential {
    /// The credential as received, with its proof.
    pub credential: Value,
    pub issuer: String,
    pub types: Vec<String>,
    /// `credentialSubject.id`s: the DIDs a presentation of the credential must be signed by, if any.
    pub subject_ids: Vec<String>,
    pub proof_type: String,
    pub verification_method: String,
    pub issued: Option<String>,
    pub expires: Option<String>,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => vec![],
    }
}

fn first_context(document: &Value) -> Option<&str> {
    match document.get("@context") {
        Some(Value::Array(a)) => a.first().and_then(Value::as_str),
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

/// The issuer's id: `issuer` is a URL or an object with an `id`.
pub fn issuer_id(credential: &Value) -> Option<&str> {
    match credential.get("issuer") {
        Some(Value::String(s)) => Some(s),
        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str),
        _ => None,
    }
}

pub fn subject_ids(credential: &Value) -> Vec<String> {
    let subjects = match credential.get("credentialSubject") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(s @ Value::Object(_)) => vec![s],
        _ => vec![],
    };
    subjects.iter().filter_map(|s| s.get("id").and_then(Value::as_str)).map(str::to_string).collect()
}

/// Checks a credential's shape, its validity period at `now` (seconds) and its issuer's signature.
pub fn verify_credential(
    credential: &Value,
    resolver: &dyn DidResolver,
    loader: &dyn DocumentLoader,
    now: u64,
) -> Result<VerifiedLdCredential> {
    let shape = check_shape(credential, now)?;
    let proof = ldp::verify(credential, ASSERTION_METHOD, None, None, resolver, loader)?;
    if !same_did(&proof.controller, &shape.issuer) {
        return Err(invalid("credential is not signed by its issuer"));
    }
    Ok(shape.verified(credential, proof.proof_type, proof.verification_method))
}

/// The `typ` of a credential as a JWT, and what [`VerifiedLdCredential::proof_type`] says of one.
pub const VC_JWT_TYP: &str = "vc+jwt";

/// A credential as a JWT (VC-JOSE-COSE: a VC 2.0 credential is the claims as it is), to be signed by the key `kid`.
pub fn prepare_jwt(credential: &Value, kid: &str, alg: &str) -> Result<Unsigned<String>> {
    if first_context(credential) != Some(CREDENTIALS_V2_CONTEXT) {
        return Err(malformed(format!("a {VC_JWT_TYP} credential is of VC 2.0: its first @context is {CREDENTIALS_V2_CONTEXT}")));
    }
    let header = json!({ "typ": VC_JWT_TYP, "cty": "vc", "kid": kid });
    signing::jwt(header.as_object().unwrap_or(&Map::new()), credential, alg)
}

/// As [`verify_credential`], for one secured as a JWT ([`VC_JWT_TYP`]) by a key of the issuer's DID.
pub fn verify_jwt_credential(compact: &str, resolver: &dyn DidResolver, now: u64) -> Result<VerifiedLdCredential> {
    let jwt = Jwt::parse(compact)?;
    let typ = jwt.header.get("typ").and_then(Value::as_str);
    if typ != Some(VC_JWT_TYP) && typ != Some("application/vc+jwt") {
        return Err(invalid(format!("credential typ {typ:?}, expected '{VC_JWT_TYP}'")));
    }
    let credential = Value::Object(jwt.claims.clone());
    if first_context(&credential) != Some(CREDENTIALS_V2_CONTEXT) {
        return Err(malformed(format!("a {VC_JWT_TYP} credential is of VC 2.0")));
    }
    let shape = check_shape(&credential, now)?;
    let kid = jwt.kid().ok_or_else(|| invalid("no 'kid' in the header"))?;
    let kid = if kid.starts_with('#') { format!("{}{kid}", shape.issuer) } else { kid.to_string() };
    if !same_did(did_of(&kid), &shape.issuer) || jwt.claim("iss").is_some_and(|iss| !same_did(iss, &shape.issuer)) {
        return Err(invalid("credential is not signed by its issuer"));
    }
    let doc = resolver.resolve(&shape.issuer)?;
    let key = doc.assertion_key(&kid).ok_or_else(|| invalid(format!("{kid} is not a key the issuer signs credentials with")))?;
    jwt.verify(&key.key)?;
    let time = |name: &str| jwt.claims.get(name).and_then(Value::as_i64);
    if time("exp").is_some_and(|exp| exp < now as i64 - SKEW) || time("nbf").is_some_and(|nbf| nbf > now as i64 + SKEW) {
        return Err(invalid("credential is outside the validity period of its JWT"));
    }
    Ok(shape.verified(&credential, VC_JWT_TYP.into(), kid))
}

/// What a credential says of itself, before any signature is checked.
struct Shape {
    issuer: String,
    types: Vec<String>,
    issued: Option<String>,
    expires: Option<String>,
}

impl Shape {
    fn verified(self, credential: &Value, proof_type: String, verification_method: String) -> VerifiedLdCredential {
        VerifiedLdCredential {
            credential: credential.clone(),
            issuer: self.issuer,
            types: self.types,
            subject_ids: subject_ids(credential),
            proof_type,
            verification_method,
            issued: self.issued,
            expires: self.expires,
        }
    }
}

/// A credential's shape, and its validity period at `now` (seconds).
fn check_shape(credential: &Value, now: u64) -> Result<Shape> {
    let version = match first_context(credential) {
        Some(CREDENTIALS_V1_CONTEXT) => 1,
        Some(CREDENTIALS_V2_CONTEXT) => 2,
        _ => return Err(malformed("not a W3C verifiable credential: first @context")),
    };
    let types = strings(credential.get("type"));
    if !types.iter().any(|t| t == "VerifiableCredential") {
        return Err(malformed("not a W3C verifiable credential: type"));
    }
    let issuer = issuer_id(credential).ok_or_else(|| malformed("credential has no issuer"))?.to_string();
    if credential.get("credentialSubject").is_none() {
        return Err(malformed("credential has no credentialSubject"));
    }
    let (from_key, until_key) = if version == 1 { ("issuanceDate", "expirationDate") } else { ("validFrom", "validUntil") };
    let issued = credential.get(from_key).and_then(Value::as_str).map(str::to_string);
    let expires = credential.get(until_key).and_then(Value::as_str).map(str::to_string);
    if version == 1 && issued.is_none() {
        return Err(malformed("credential has no issuanceDate"));
    }
    let now = now as i64;
    if let Some(from) = &issued {
        let from = parse_datetime(from).ok_or_else(|| malformed(format!("invalid {from_key}")))?;
        if from > now + SKEW {
            return Err(invalid("credential is not yet valid"));
        }
    }
    if let Some(until) = &expires {
        let until = parse_datetime(until).ok_or_else(|| malformed(format!("invalid {until_key}")))?;
        if until < now - SKEW {
            return Err(invalid("credential has expired"));
        }
    }
    Ok(Shape { issuer, types, issued, expires })
}

/// An unsigned presentation of `credentials` by `holder`, with a Presentation Exchange submission embedded if
/// given (as Credo expects). With a VC 2.0 credential in it, it is one of VC 2.0: that context lets credentials of either
/// version in.
pub fn presentation(credentials: Vec<Value>, holder: &str, submission: Option<Value>) -> Value {
    let v2 = credentials.iter().any(|c| first_context(c) == Some(CREDENTIALS_V2_CONTEXT));
    let context = if v2 { CREDENTIALS_V2_CONTEXT } else { CREDENTIALS_V1_CONTEXT };
    let mut vp = json!({
        "@context": [context],
        "type": ["VerifiablePresentation"],
        "holder": holder,
        "verifiableCredential": credentials,
    });
    if let Some(submission) = submission {
        vp["@context"] = json!([context, SUBMISSION_CONTEXT]);
        vp["type"] = json!(["VerifiablePresentation", "PresentationSubmission"]);
        vp["presentation_submission"] = submission;
    }
    vp
}

/// Signs a presentation for authentication, bound to the verifier's challenge (and domain): with `Ed25519Signature2018`,
/// or one of VC 2.0, whose context doesn't know that, with the `eddsa-rdfc-2022` cryptosuite.
pub fn sign_presentation(
    presentation: &Value,
    verification_method: &str,
    key: &Ed25519KeyPair,
    challenge: &str,
    domain: Option<&str>,
    now: u64,
    loader: &dyn DocumentLoader,
) -> Result<Value> {
    let v2 = first_context(presentation) == Some(CREDENTIALS_V2_CONTEXT);
    let options = ProofOptions {
        proof_type: if v2 { ldp::EDDSA_RDFC_2022 } else { ED25519_SIGNATURE_2018 }.into(),
        verification_method: verification_method.into(),
        proof_purpose: AUTHENTICATION.into(),
        created: format_datetime(now as i64),
        challenge: Some(challenge.into()),
        domain: domain.map(str::to_string),
    };
    ldp::sign(presentation, &options, key, loader)
}

/// Verifies a presentation: the holder's proof (for the challenge and domain), every credential in it, and that
/// the holder is the subject of each credential that names one.
pub fn verify_presentation(
    presentation: &Value,
    challenge: &str,
    domain: Option<&str>,
    resolver: &dyn DidResolver,
    loader: &dyn DocumentLoader,
    now: u64,
) -> Result<(VerifiedProof, Vec<VerifiedLdCredential>)> {
    if !strings(presentation.get("type")).iter().any(|t| t == "VerifiablePresentation") {
        return Err(malformed("not a verifiable presentation"));
    }
    let proof = ldp::verify(presentation, AUTHENTICATION, Some(challenge), domain, resolver, loader)?;
    if let Some(holder) = presentation.get("holder").and_then(Value::as_str) {
        if !same_did(holder, &proof.controller) {
            return Err(invalid("presentation is not signed by its holder"));
        }
    }
    let credentials = match presentation.get("verifiableCredential") {
        Some(Value::Array(a)) => a.clone(),
        Some(v @ Value::Object(_)) => vec![v.clone()],
        None => vec![],
        _ => return Err(malformed("invalid verifiableCredential")),
    };
    let mut verified = vec![];
    for c in &credentials {
        let vc = verify_credential(c, resolver, loader, now)?;
        if !vc.subject_ids.is_empty() && !vc.subject_ids.iter().any(|s| same_did(s, &proof.controller)) {
            return Err(Error::Invalid("presentation does not authenticate a credential's subject".into()));
        }
        verified.push(vc);
    }
    Ok((proof, verified))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonld::StaticLoader;
    use crate::ldp::ED25519_SIGNATURE_2020;
    use owt_didcomm::did::key::{did_key, did_key_url};
    use owt_didcomm::LocalResolver;

    const NOW: u64 = 1_797_501_600;

    fn issue(issuer: &Ed25519KeyPair, subject: Option<&str>, proof_type: &str) -> Value {
        let mut vc = json!({
            "@context": [CREDENTIALS_V1_CONTEXT, {"@vocab": "https://example.org/vocab#"}],
            "type": ["VerifiableCredential", "ExampleCredential"],
            "issuer": did_key(&issuer.public()),
            "issuanceDate": "2026-01-01T00:00:00Z",
            "credentialSubject": {"name": "Alice", "level": 3},
        });
        if let Some(s) = subject {
            vc["credentialSubject"]["id"] = json!(s);
        }
        let options = ProofOptions {
            proof_type: proof_type.into(),
            verification_method: did_key_url(&issuer.public()),
            proof_purpose: ASSERTION_METHOD.into(),
            created: "2026-01-01T00:00:00Z".into(),
            challenge: None,
            domain: None,
        };
        ldp::sign(&vc, &options, issuer, &StaticLoader::bundled()).unwrap()
    }

    #[test]
    fn credentials_verify_with_either_suite_and_tampering_fails() {
        let loader = StaticLoader::bundled();
        let issuer = Ed25519KeyPair::generate();
        for proof_type in [ED25519_SIGNATURE_2018, ED25519_SIGNATURE_2020] {
            let vc = issue(&issuer, None, proof_type);
            let verified = verify_credential(&vc, &LocalResolver, &loader, NOW).unwrap();
            assert_eq!(verified.issuer, did_key(&issuer.public()));
            assert_eq!(verified.proof_type, proof_type);

            let mut tampered = vc.clone();
            tampered["credentialSubject"]["level"] = json!(4);
            assert!(verify_credential(&tampered, &LocalResolver, &loader, NOW).is_err());

            let mut other_issuer = vc.clone();
            other_issuer["issuer"] = json!(did_key(&Ed25519KeyPair::generate().public()));
            assert!(verify_credential(&other_issuer, &LocalResolver, &loader, NOW).is_err());
        }
    }

    #[test]
    fn presentations_authenticate_the_subject() {
        let loader = StaticLoader::bundled();
        let issuer = Ed25519KeyPair::generate();
        let holder = Ed25519KeyPair::generate();
        let holder_did = did_key(&holder.public());
        let vc = issue(&issuer, Some(&holder_did), ED25519_SIGNATURE_2018);
        let submission = json!({"id": "s", "definition_id": "d", "descriptor_map": [{"id": "i", "format": "ldp_vc", "path": "$.verifiableCredential[0]"}]});
        let vp = presentation(vec![vc.clone()], &holder_did, Some(submission));
        let signed = sign_presentation(&vp, &did_key_url(&holder.public()), &holder, "nonce", Some("verifier"), NOW, &loader).unwrap();
        let (proof, creds) = verify_presentation(&signed, "nonce", Some("verifier"), &LocalResolver, &loader, NOW).unwrap();
        assert_eq!(proof.controller, holder_did);
        assert_eq!(creds.len(), 1);
        assert!(verify_presentation(&signed, "other", Some("verifier"), &LocalResolver, &loader, NOW).is_err());

        // With a VC 2.0 credential beside it
        let v2 = json!({
            "@context": [CREDENTIALS_V2_CONTEXT, { "@vocab": "https://example.org/vocab#" }],
            "type": ["VerifiableCredential"],
            "issuer": did_key(&issuer.public()),
            "credentialSubject": { "id": holder_did, "level": 3 },
        });
        let options = ProofOptions {
            proof_type: ED25519_SIGNATURE_2020.into(),
            verification_method: did_key_url(&issuer.public()),
            proof_purpose: ASSERTION_METHOD.into(),
            created: format_datetime(NOW as i64),
            challenge: None,
            domain: None,
        };
        let v2 = ldp::sign(&v2, &options, &issuer, &loader).unwrap();
        let submission = json!({"id": "s", "definition_id": "d", "descriptor_map": [{"id": "i", "format": "ldp_vc", "path": "$.verifiableCredential[1]"}]});
        let vp = presentation(vec![vc.clone(), v2], &holder_did, Some(submission));
        let signed = sign_presentation(&vp, &did_key_url(&holder.public()), &holder, "nonce", Some("verifier"), NOW, &loader).unwrap();
        assert_eq!(verify_presentation(&signed, "nonce", Some("verifier"), &LocalResolver, &loader, NOW).unwrap().1.len(), 2);
        assert!(verify_presentation(&signed, "other", Some("verifier"), &LocalResolver, &loader, NOW).is_err());

        // Someone else presenting the holder's credential.
        let thief = Ed25519KeyPair::generate();
        let vp = presentation(vec![vc], &did_key(&thief.public()), None);
        let signed = sign_presentation(&vp, &did_key_url(&thief.public()), &thief, "nonce", None, NOW, &loader).unwrap();
        assert!(verify_presentation(&signed, "nonce", None, &LocalResolver, &loader, NOW).is_err());
    }
}
