//! W3C VC 2.0 credentials with selective disclosure: Data Integrity `ecdsa-sd-2023` (P-256), as holder.
//!
//! The issuer signs a *base proof*, which only the holder gets. From it the holder derives a proof that shows the
//! fields the issuer made mandatory and those the holder chose. The profile is Utopia World's
//! (`utopia-world/docs/phase-4-contracts.md`): [`MANDATORY_POINTERS`] are always shown, contexts are the VC 2.0 one and
//! the credential type's own, and a presentation is signed `eddsa-rdfc-2022` by the did:key in `credentialSubject.id`.
//!
//! The cryptosuite itself is SpruceID's `ssi`. What is here is what a wallet must decide: which credentials to take
//! ([`check_offer`], [`check_issued`], [`verify_base`]), and that a derived one shows what was chosen and nothing else
//! ([`derive`] checks its own result, by verifying it and comparing every field, before returning it).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};

use iref::IriBuf;
use owt_didcomm::did::{did_of, DidDoc};
use owt_didcomm::{Ed25519KeyPair, PublicKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::{AnyDataIntegrity, AnySelectionOptions};
use ssi_json_ld::ContextLoader;
use ssi_verification_methods::AnyMethod;

use crate::error::{invalid, malformed, Error, Result};
use crate::jsonld::DocumentLoader;
use crate::ldp::{self, ASSERTION_METHOD, DATA_INTEGRITY_PROOF};
use crate::path::{ClaimPath, PathElement};
use crate::time::{format_datetime, parse_datetime};
use crate::w3c::CREDENTIALS_V2_CONTEXT;

pub const ECDSA_SD_2023: &str = "ecdsa-sd-2023";

/// Shown by every presentation, whatever the holder chooses.
pub const MANDATORY_POINTERS: [&str; 5] = ["/issuer", "/validFrom", "/validUntil", "/credentialStatus", "/credentialSubject/id"];

/// Clock skew allowed on validity dates.
const SKEW: i64 = 300;
const MAX_CREDENTIAL_BYTES: usize = 1 << 20;
/// Objects nested in a credential. Each is a blank node, and look-alike blank nodes make canonicalization's work grow
/// factorially, so a hostile credential could otherwise hang the wallet.
const MAX_NESTED_OBJECTS: usize = 8;

/// The key an issuer signed with: a `Multikey` its DID document lists under `assertionMethod`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerKey {
    pub id: String,
    pub public_key_multibase: String,
}

/// A credential whose base proof checked out.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedSdCredential {
    /// As issued, with the base proof: for the holder only, never presented.
    pub base_credential: Value,
    pub issuer: String,
    pub issuer_key: IssuerKey,
    /// The id of its type, e.g. `https://citizens.utopia-world.dev/credentials/CitizenCard/v1`.
    pub type_id: String,
    pub types: Vec<String>,
    /// `credentialSubject.id`: the did:key that must sign a presentation.
    pub holder: String,
    pub valid_from: String,
    pub valid_until: String,
}

impl VerifiedSdCredential {
    pub fn is_expired(&self, now: u64) -> bool {
        parse_datetime(&self.valid_until).is_none_or(|until| until < now as i64)
    }

    /// The claims about the subject, without its id.
    pub fn claims(&self) -> Map<String, Value> {
        let mut claims = self.base_credential["credentialSubject"].as_object().cloned().unwrap_or_default();
        claims.shift_remove("id");
        claims
    }

    /// The credential's own id, if it has one.
    pub fn id(&self) -> Option<&str> {
        self.base_credential.get("id").and_then(Value::as_str)
    }

    fn claim_pointers(&self) -> Vec<String> {
        self.claims().keys().map(|k| format!("/credentialSubject/{}", k.replace('~', "~0").replace('/', "~1"))).collect()
    }

    /// The most specific `type`.
    pub fn name(&self) -> &str {
        self.types.iter().rev().find(|t| *t != "VerifiableCredential").map_or("VerifiableCredential", String::as_str)
    }
}

/// One item of a presentation request: a credential type, and the claims of it asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryItem {
    #[serde(rename = "type")]
    pub type_id: String,
    /// JSON pointers into the credential, each below `/credentialSubject/`.
    pub reveal: Vec<String>,
    pub reason: String,
    /// Asks the holder to agree to the terms in the credential `id`, not to show it: the answer is an
    /// `AcceptancePresentation` of all of it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept: bool,
    /// The credential's own `id`: that one and no other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl QueryItem {
    /// The claims to show of `credential`: to agree to terms is to sign all of them.
    pub fn pointers(&self, credential: &VerifiedSdCredential) -> Vec<String> {
        if self.accept { credential.claim_pointers() } else { self.reveal.clone() }
    }
}

/// What a holder states about the one credential in a presentation, beyond holding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Statement {
    /// Agrees to the terms in it.
    Accept,
    /// Takes that agreement back.
    Withdraw,
}

/// The context of [`Statement`]s.
pub const HOLDER_STATEMENT_CONTEXT: &str = "https://utopia-world.dev/contexts/HolderStatement/v1.jsonld";

/// Reads a presentation request's `query`: it must name types, say why, and point only into the credential's subject.
pub fn parse_query(query: &Value) -> Result<Vec<QueryItem>> {
    let items: Vec<QueryItem> = serde_json::from_value(query.clone()).map_err(|e| malformed(format!("the query: {e}")))?;
    if items.is_empty() {
        return Err(malformed("the request asks for nothing"));
    }
    for item in &items {
        if item.type_id.is_empty() || item.reason.trim().is_empty() {
            return Err(malformed("the request must name a credential type and say why"));
        }
        if item.id.as_deref() == Some("") {
            return Err(malformed("the request names a credential without an id"));
        }
        // Otherwise an agreement could hide among credentials that are only shown
        if item.accept && (item.id.is_none() || !item.reveal.is_empty() || items.len() > 1) {
            return Err(malformed("to agree to terms is a request of its own, for one whole credential"));
        }
        for pointer in &item.reveal {
            let below = pointer.strip_prefix("/credentialSubject/").is_some_and(|rest| rest.split('/').all(|p| !p.is_empty()));
            if !below || pointer_parts(pointer).is_none() {
                return Err(malformed(format!("can't ask for {pointer:?}: only for claims in /credentialSubject/")));
            }
        }
    }
    Ok(items)
}

// ---- JSON pointers

/// The unescaped parts of a JSON pointer (RFC 6901).
fn pointer_parts(pointer: &str) -> Option<Vec<String>> {
    let rest = pointer.strip_prefix('/')?;
    rest.split('/')
        .map(|part| {
            let mut out = String::new();
            let mut chars = part.chars();
            while let Some(c) = chars.next() {
                match c {
                    '~' => out.push(match chars.next()? {
                        '0' => '~',
                        '1' => '/',
                        _ => return None,
                    }),
                    c => out.push(c),
                }
            }
            Some(out)
        })
        .collect()
}

/// The path of a pointer in `document`, if there is something there.
pub fn path_at(document: &Value, pointer: &str) -> Option<ClaimPath> {
    let mut at = document;
    let mut path = vec![];
    for part in pointer_parts(pointer)? {
        path.push(match at {
            Value::Object(map) => {
                at = map.get(&part)?;
                PathElement::Key(part)
            }
            Value::Array(items) => {
                let index: usize = part.parse().ok()?;
                at = items.get(index)?;
                PathElement::Index(index)
            }
            _ => return None,
        });
    }
    Some(path)
}

/// Whether `pointer` is `prefix` or below it.
fn covers(prefix: &str, pointer: &str) -> bool {
    pointer.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Every value in a document that isn't an object or array, by pointer.
fn leaves(value: &Value, at: String, out: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(map) => map.iter().for_each(|(k, v)| leaves(v, format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")), out)),
        Value::Array(items) => items.iter().enumerate().for_each(|(i, v)| leaves(v, format!("{at}/{i}"), out)),
        other => out.push((at, other.clone())),
    }
}

// ---- What the wallet takes

/// Checks a credential is plain JSON-LD, and returns the id of its type.
///
/// `@context` must be exactly the VC 2.0 context and the type's own, at `https://…/contexts/<Name>/v<N>.jsonld`. No
/// keywords, IRIs as keys, nested contexts, nulls or empty arrays: they could hide a field from whoever reads the JSON.
pub fn check_plain(credential: &Value) -> Result<String> {
    fn walk(value: &Value, objects: &mut usize) -> Result<()> {
        match value {
            Value::Null => Err(invalid("the credential is not plain JSON-LD: a null value")),
            Value::Array(items) if items.is_empty() => Err(invalid("the credential is not plain JSON-LD: an empty array")),
            Value::Array(items) => items.iter().try_for_each(|v| walk(v, objects)),
            Value::Object(map) => {
                *objects += 1;
                if *objects > MAX_NESTED_OBJECTS {
                    return Err(invalid("the credential has too many nested objects"));
                }
                map.iter().try_for_each(|(key, v)| {
                    if key.starts_with('@') || key.contains(':') {
                        return Err(invalid(format!("the credential is not plain JSON-LD: the key {key:?}")));
                    }
                    walk(v, objects)
                })
            }
            _ => Ok(()),
        }
    }
    let map = credential.as_object().ok_or_else(|| malformed("the credential is not a JSON object"))?;
    if credential.to_string().len() > MAX_CREDENTIAL_BYTES {
        return Err(invalid("the credential is too large"));
    }
    let mut objects = 0;
    for (key, value) in map {
        if key != "@context" && key != "proof" {
            walk(&json!({ key: value }), &mut objects)?;
            objects -= 1; // the wrapper
        }
    }
    let type_id = match map.get("@context").and_then(Value::as_array).map(Vec::as_slice) {
        Some([first, own]) if first == CREDENTIALS_V2_CONTEXT => own.as_str().and_then(type_id_of),
        _ => None,
    };
    type_id.ok_or_else(|| invalid("the credential's @context must be the VC 2.0 context, then its type's own"))
}

/// `https://<host>/contexts/<Name>/v<N>.jsonld` is the context of the type `https://<host>/credentials/<Name>/v<N>`.
fn type_id_of(context: &str) -> Option<String> {
    let (host, rest) = context.strip_prefix("https://")?.split_once('/')?;
    let (name, version) = rest.strip_prefix("contexts/")?.strip_suffix(".jsonld")?.split_once('/')?;
    let digits = version.strip_prefix('v')?;
    let fine = !host.is_empty() && !name.is_empty() && !name.contains(['?', '#']) && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    fine.then(|| format!("https://{host}/credentials/{name}/{version}"))
}

fn text<'a>(credential: &'a Value, key: &str) -> Result<&'a str> {
    credential.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| malformed(format!("the credential has no {key}")))
}

fn types_of(credential: &Value) -> Result<Vec<String>> {
    let types: Vec<String> = serde_json::from_value(credential.get("type").cloned().unwrap_or_default()).map_err(|_| malformed("the credential's type"))?;
    if types.first().map(String::as_str) != Some("VerifiableCredential") || types.len() < 2 {
        return Err(malformed("the credential's type must be VerifiableCredential, then its own"));
    }
    Ok(types)
}

fn check_dates(credential: &Value, now: u64) -> Result<()> {
    let date = |key: &str| parse_datetime(text(credential, key)?).ok_or_else(|| malformed(format!("the credential's {key} is not a date and time")));
    if date("validFrom")? > now as i64 + SKEW {
        return Err(invalid("the credential is not yet valid"));
    }
    if date("validUntil")? < now as i64 - SKEW {
        return Err(invalid("the credential has expired"));
    }
    Ok(())
}

/// Checks an offered credential: unsigned, about nobody yet, and one this wallet could keep. Returns its type's id.
pub fn check_offer(credential: &Value, now: u64) -> Result<String> {
    let type_id = check_plain(credential)?;
    types_of(credential)?;
    if !text(credential, "issuer")?.starts_with("did:web:") {
        return Err(Error::Unsupported("an issuer that is not a did:web".into()));
    }
    check_dates(credential, now)?;
    if !credential.get("credentialStatus").is_some_and(Value::is_object) {
        return Err(malformed("the offered credential has no credentialStatus"));
    }
    let subject = credential.get("credentialSubject").and_then(Value::as_object).ok_or_else(|| malformed("the offered credential has no credentialSubject"))?;
    if subject.contains_key("id") {
        return Err(invalid("the offered credential already names a holder"));
    }
    if credential.get("proof").is_some() {
        return Err(invalid("the offered credential is already signed"));
    }
    Ok(type_id)
}

/// Checks an issued credential is the one offered, bound to `holder`: nothing else may differ.
pub fn check_issued(issued: &Value, offered: &Value, holder: &str) -> Result<()> {
    let mut unsigned = issued.clone();
    unsigned.as_object_mut().ok_or_else(|| malformed("the credential is not a JSON object"))?.shift_remove("proof");
    let subject = unsigned.get_mut("credentialSubject").and_then(Value::as_object_mut).ok_or_else(|| malformed("the credential has no credentialSubject"))?;
    if subject.shift_remove("id") != Some(json!(holder)) {
        return Err(invalid("the credential is bound to another holder"));
    }
    if unsigned != *offered {
        return Err(invalid("the credential is not the one offered"));
    }
    Ok(())
}

/// Verifies a credential as its holder receives it. `issuer_doc` is the DID document of its issuer.
///
/// A base proof can only be checked by deriving from it: once showing everything, which checks every signature, and
/// once showing nothing, which checks that what the issuer made mandatory is what this profile says.
pub fn verify_base(credential: &Value, issuer_doc: &DidDoc, loader: &dyn DocumentLoader, now: u64) -> Result<VerifiedSdCredential> {
    let type_id = check_plain(credential)?;
    let types = types_of(credential)?;
    check_dates(credential, now)?;
    let issuer = text(credential, "issuer")?.to_string();
    let holder = credential.pointer("/credentialSubject/id").and_then(Value::as_str).ok_or_else(|| malformed("the credential has no holder"))?.to_string();

    let proof = credential.get("proof").and_then(Value::as_object).ok_or_else(|| malformed("the credential must have one proof"))?;
    let field = |key: &str| proof.get(key).and_then(Value::as_str).unwrap_or_default();
    if (field("type"), field("cryptosuite")) != (DATA_INTEGRITY_PROOF, ECDSA_SD_2023) {
        return Err(Error::Unsupported(format!("a {} {} proof: this wallet takes {ECDSA_SD_2023}", field("type"), field("cryptosuite"))));
    }
    if field("proofPurpose") != ASSERTION_METHOD {
        return Err(invalid("the credential's proof purpose is not assertionMethod"));
    }
    let method = field("verificationMethod");
    if did_of(method) != issuer || issuer_doc.id != issuer {
        return Err(invalid("the credential is not signed by its issuer"));
    }
    let key = issuer_doc.assertion_key(method).ok_or_else(|| invalid(format!("{method} is not an assertionMethod key of {issuer}")))?;
    if !matches!(key.key, PublicKey::P256(_)) {
        return Err(Error::Unsupported("an ecdsa-sd-2023 key that is not P-256".into()));
    }
    let verified = VerifiedSdCredential {
        base_credential: credential.clone(),
        issuer,
        issuer_key: IssuerKey { id: method.to_string(), public_key_multibase: key.key.to_multibase() },
        type_id,
        types,
        holder,
        valid_from: text(credential, "validFrom")?.to_string(),
        valid_until: text(credential, "validUntil")?.to_string(),
    };
    derive(&verified, &verified.claim_pointers(), loader)?;
    derive(&verified, &[], loader)?;
    Ok(verified)
}

// ---- What a presentation shows

/// What presenting a credential shows, when `reveal` is asked for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Disclosure {
    /// Asked for, and in the credential.
    pub chosen: Vec<(ClaimPath, Value)>,
    /// Shown with every presentation.
    pub always: Vec<(ClaimPath, Value)>,
    /// Asked for, but not in the credential.
    pub missing: Vec<String>,
    /// The pointers of `chosen`.
    pointers: Vec<String>,
}

/// Works out what a request would show, before anything is derived.
pub fn disclosure(credential: &VerifiedSdCredential, reveal: &[String]) -> Disclosure {
    let document = &credential.base_credential;
    let entry = |pointer: &str| path_at(document, pointer).map(|path| (path, document.pointer(pointer).cloned().unwrap_or_default()));
    let mut out = Disclosure { always: MANDATORY_POINTERS.iter().filter_map(|p| entry(p)).collect(), ..Default::default() };
    // An object's id and type come along with anything shown inside it
    let mut always: BTreeSet<String> = MANDATORY_POINTERS.iter().map(|p| p.to_string()).collect();
    for pointer in reveal {
        if MANDATORY_POINTERS.iter().any(|m| covers(m, pointer)) || out.pointers.contains(pointer) {
            continue;
        }
        let Some(found) = entry(pointer) else {
            out.missing.push(pointer.clone());
            continue;
        };
        out.chosen.push(found);
        out.pointers.push(pointer.clone());
        let parents = pointer.match_indices('/').skip(1).map(|(i, _)| &pointer[..i]);
        for beside in parents.flat_map(|parent| [format!("{parent}/id"), format!("{parent}/type")]) {
            if !reveal.contains(&beside) && !always.contains(&beside) {
                if let Some(found) = entry(&beside) {
                    out.always.push(found);
                    always.insert(beside);
                }
            }
        }
    }
    out
}

/// The credential with only the mandatory fields and those of `reveal` it has, still provable.
///
/// The result is checked before it is returned: it verifies with the issuer's key, and shows exactly what
/// [`disclosure`] says, with the values the credential has.
pub fn derive(credential: &VerifiedSdCredential, reveal: &[String], loader: &dyn DocumentLoader) -> Result<Value> {
    let planned = disclosure(credential, reveal);
    let suite = Suite::new(credential, loader)?;
    let derived = suite.derive(&credential.base_credential, &planned.pointers)?;
    suite.verify(&derived)?;
    check_disclosed(&credential.base_credential, &derived, &planned)?;
    Ok(derived)
}

fn check_disclosed(original: &Value, derived: &Value, planned: &Disclosure) -> Result<()> {
    type Leaves = Vec<(String, Value)>;
    fn shown(document: &Value) -> Result<(Leaves, Map<String, Value>)> {
        let mut top = document.as_object().cloned().ok_or_else(|| malformed("not a JSON object"))?;
        top.shift_remove("proof");
        let mut out = vec![];
        leaves(&Value::Object(top.clone()), String::new(), &mut out);
        Ok((out, top))
    }
    let pointer_of = |path: &ClaimPath| {
        path.iter().fold(String::new(), |at, part| match part {
            PathElement::Key(k) => format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")),
            PathElement::Index(i) => format!("{at}/{i}"),
            PathElement::Wildcard => at,
        })
    };
    let mut allowed: Vec<String> = vec!["/@context".into(), "/type".into(), "/id".into()];
    allowed.extend(planned.always.iter().chain(&planned.chosen).map(|(path, _)| pointer_of(path)));
    let planned_leaves: Vec<(String, Value)> = shown(original)?.0.into_iter().filter(|(p, _)| allowed.iter().any(|a| covers(a, p))).collect();
    let (derived_leaves, _) = shown(derived)?;
    // Arrays can be renumbered when only some of their items are shown: a request that does that isn't answered
    if derived_leaves.len() != planned_leaves.len() || derived_leaves.iter().any(|leaf| !planned_leaves.contains(leaf)) {
        return Err(invalid("the credential would show something other than what was chosen"));
    }
    Ok(())
}

/// A VC 2.0 presentation of derived credentials by `key`'s did:key, signed `eddsa-rdfc-2022` over the verifier's
/// challenge and domain. With no credentials it proves only control of the did:key.
pub fn sign_presentation(credentials: Vec<Value>, kid: &str, key: &Ed25519KeyPair, challenge: &str, domain: &str, now: u64, loader: &dyn DocumentLoader) -> Result<Value> {
    let mut presentation = json!({ "@context": [CREDENTIALS_V2_CONTEXT], "type": ["VerifiablePresentation"], "holder": did_of(kid) });
    if !credentials.is_empty() {
        presentation["verifiableCredential"] = Value::Array(credentials);
    }
    ldp::sign_eddsa_rdfc_2022(&presentation, kid, challenge, domain, &format_datetime(now as i64), key, loader)
}

/// A presentation of all of `credential` in which its holder agrees to the terms in it, or takes that back.
#[allow(clippy::too_many_arguments)]
pub fn sign_statement(statement: Statement, credential: &VerifiedSdCredential, kid: &str, key: &Ed25519KeyPair, challenge: &str, domain: &str, now: u64, loader: &dyn DocumentLoader) -> Result<Value> {
    let name = match statement {
        Statement::Accept => "AcceptancePresentation",
        Statement::Withdraw => "WithdrawalPresentation",
    };
    let presentation = json!({
        "@context": [CREDENTIALS_V2_CONTEXT, HOLDER_STATEMENT_CONTEXT],
        "type": ["VerifiablePresentation", name],
        "holder": did_of(kid),
        "verifiableCredential": [derive(credential, &credential.claim_pointers(), loader)?],
    });
    ldp::sign_eddsa_rdfc_2022(&presentation, kid, challenge, domain, &format_datetime(now as i64), key, loader)
}

// ---- SpruceID's ssi

/// `ssi` set up for one credential: its contexts and its issuer's key, both given. No network.
struct Suite {
    keys: HashMap<IriBuf, AnyMethod>,
    contexts: ContextLoader,
}

/// Through text, so that `ssi` reads the numbers as they were written.
fn convert<T: DeserializeOwned>(value: &Value) -> Result<T> {
    use json_syntax::Parse;
    let (parsed, _) = json_syntax::Value::parse_str(&value.to_string()).map_err(|e| malformed(e.to_string()))?;
    json_syntax::from_value(parsed).map_err(|e| malformed(e.to_string()))
}

/// Runs an `ssi` future, which never waits (contexts and keys are in memory). A panic in it is an error here.
fn run<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(|| futures_executor::block_on(work))).unwrap_or_else(|_| Err(invalid("the credential can't be processed")))
}

impl Suite {
    fn new(credential: &VerifiedSdCredential, loader: &dyn DocumentLoader) -> Result<Self> {
        let mut contexts = HashMap::new();
        for url in credential.base_credential["@context"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            contexts.insert(url.to_string(), loader.load(url)?.to_string());
        }
        let contexts = ContextLoader::empty().with_context_map_from(contexts).map_err(|e| malformed(e.to_string()))?;
        let method = json!({
            "id": credential.issuer_key.id,
            "type": "Multikey",
            "controller": credential.issuer,
            "publicKeyMultibase": credential.issuer_key.public_key_multibase,
        });
        let id = IriBuf::new(credential.issuer_key.id.clone()).map_err(|e| malformed(e.to_string()))?;
        Ok(Self { keys: HashMap::from([(id, convert(&method)?)]), contexts })
    }

    fn derive(&self, base: &Value, pointers: &[String]) -> Result<Value> {
        run(async {
            let credential: AnyDataIntegrity = convert(base)?;
            let options: AnySelectionOptions = convert(&json!({ "selectivePointers": pointers }))?;
            let parameters = VerificationParameters::from_resolver(&self.keys).with_json_ld_loader(self.contexts.clone());
            let derived = credential.select(parameters, options).await.map_err(|e| invalid(format!("the credential's proof: {e}")))?;
            let derived = json_syntax::to_value(&derived).map_err(|e| malformed(e.to_string()))?;
            Ok(serde_json::from_str(&derived.to_string())?)
        })
    }

    fn verify(&self, derived: &Value) -> Result<()> {
        run(async {
            let credential: AnyDataIntegrity = convert(derived)?;
            let parameters = VerificationParameters::from_resolver(&self.keys).with_json_ld_loader(self.contexts.clone());
            match credential.verify(parameters).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(invalid(format!("the issuer's signature does not verify: {e}"))),
                Err(e) => Err(invalid(format!("the issuer's signature could not be checked: {e}"))),
            }
        })
    }
}
