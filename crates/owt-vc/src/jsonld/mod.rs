//! JSON-LD as Linked Data Proofs need it: expansion, conversion to RDF and RDFC-1.0 canonical N-Quads.
//!
//! Like jsonld-signatures, this runs in "safe mode" with no base IRI: a term with no definition, a relative IRI or
//! any other value that would be dropped from the RDF is an error, never a silent omission. Features credentials
//! do not use (index, id and type maps, reverse properties) are refused.
//!
//! Contexts come from a [`DocumentLoader`]: no I/O here. [`StaticLoader::bundled`] has the contexts Credo bundles;
//! a caller that fetches others adds them with [`StaticLoader::insert`].

mod canon;
mod context;
mod expand;
mod jcs;
mod rdf;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use serde_json::Value;

use crate::error::{Error, Result};

pub use jcs::canonicalize as jcs;
pub use rdf::{Quad, Term};


const KEYWORDS: &[&str] = &[
    "@base", "@container", "@context", "@direction", "@graph", "@id", "@import", "@included", "@index", "@json",
    "@language", "@list", "@nest", "@none", "@prefix", "@propagate", "@protected", "@reverse", "@set", "@type",
    "@value", "@version", "@vocab",
];

pub(crate) fn is_keyword(s: &str) -> bool {
    KEYWORDS.contains(&s)
}

/// `@` followed by letters only: reserved for keywords.
pub(crate) fn looks_like_keyword(s: &str) -> bool {
    s.len() > 1 && s.starts_with('@') && s[1..].chars().all(|c| c.is_ascii_alphabetic())
}

/// Has a scheme (`scheme:`), as an absolute IRI must.
pub(crate) fn is_absolute_iri(s: &str) -> bool {
    match s.find(':') {
        Some(i) if i > 0 => {
            let scheme = &s[..i];
            scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        }
        _ => false,
    }
}

pub(crate) fn unsafe_drop(what: &str) -> Error {
    Error::Invalid(format!("JSON-LD safe mode: {what}"))
}

/// Supplies JSON-LD context documents by URL.
pub trait DocumentLoader {
    fn load(&self, url: &str) -> Result<Arc<Value>>;
}

/// Contexts held in memory: no network.
#[derive(Clone, Default)]
pub struct StaticLoader {
    documents: HashMap<String, Arc<Value>>,
}

macro_rules! bundled {
    ($($file:literal),* $(,)?) => {
        &[$(($file, include_str!(concat!("../../contexts/", $file)))),*]
    };
}

const BUNDLED_FILES: &[(&str, &str)] = bundled!(
    "w3id_org_security_v1.json",
    "w3id_org_security_v2.json",
    "w3id_org_security_suites_x25519_2019_v1.json",
    "w3id_org_security_suites_ed25519_2018_v1.json",
    "w3id_org_security_suites_ed25519_2020_v1.json",
    "w3id_org_security_suites_secp256k1_2019_v1.json",
    "w3id_org_security_multikey_v1.json",
    "w3id_org_security_jwk_v1.json",
    "www_w3_org_2018_credentials_v1.json",
    "www_w3_org_ns_credentials_v2.json",
    "www_w3_org_ns_cid_v1.json",
    "w3id_org_did_v1.json",
    "www_w3_org_ns_odrl_jsonld.json",
    "schema_org.json",
    "identity_foundation_presentation_exchange_submission_v1.json",
    "purl_imsglobal_org_spec_ob_v3p0_context_json.json",
    "w3c_ccg_github_io_vc_status_rl_2020_contexts_vc_revocation_list_2020_v1_jsonld.json",
    "w3id_org_security_data_integrity_v2.json",
    "identity_foundation_linked_vp_contexts_v1.json",
    // Not published yet: bundled until they are
    "utopia_world_dev_contexts_holderstatement_v1.json",
    "utopia_world_dev_contexts_signedinvitation_v1.json",
);

const BUNDLED_INDEX: &str = include_str!("../../contexts/index.json");

impl StaticLoader {
    /// The contexts Credo bundles: credentials v1 and v2, the security and suite contexts, DID v1, schema.org,
    /// Presentation Exchange submission and a few more.
    pub fn bundled() -> Self {
        static BUNDLED: OnceLock<StaticLoader> = OnceLock::new();
        BUNDLED
            .get_or_init(|| {
                let files: HashMap<&str, Arc<Value>> = BUNDLED_FILES
                    .iter()
                    .map(|(name, text)| (*name, Arc::new(serde_json::from_str(text).expect("a bundled context"))))
                    .collect();
                let index: HashMap<String, String> = serde_json::from_str(BUNDLED_INDEX).expect("the context index");
                let documents = index.into_iter().map(|(url, file)| (url, Arc::clone(&files[file.as_str()]))).collect();
                StaticLoader { documents }
            })
            .clone()
    }

    pub fn insert(&mut self, url: impl Into<String>, document: Value) {
        self.documents.insert(url.into(), Arc::new(document));
    }

    pub fn contains(&self, url: &str) -> bool {
        self.documents.contains_key(url) || self.documents.contains_key(url.split('#').next().unwrap_or(url))
    }
}

impl DocumentLoader for StaticLoader {
    fn load(&self, url: &str) -> Result<Arc<Value>> {
        self.documents
            .get(url)
            .or_else(|| self.documents.get(url.split('#').next().unwrap_or(url)))
            .cloned()
            .ok_or_else(|| Error::Unsupported(format!("JSON-LD context {url} is not available")))
    }
}

/// The context URLs a document names (at any depth, inline contexts searched too), so a caller can fetch the
/// ones its loader lacks before canonicalizing.
pub fn context_urls(document: &Value) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    if k == "@context" {
                        collect(x, out);
                    }
                    walk(x, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    fn collect(ctx: &Value, out: &mut Vec<String>) {
        match ctx {
            Value::String(s) if !out.contains(s) => out.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
            Value::Object(m) => {
                if let Some(Value::String(s)) = m.get("@import") {
                    if !out.contains(s) {
                        out.push(s.clone());
                    }
                }
                for v in m.values() {
                    if let Some(scoped) = v.get("@context") {
                        collect(scoped, out);
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = vec![];
    walk(document, &mut out);
    out
}

/// Expanded JSON-LD (safe mode).
pub fn expand(document: &Value, loader: &dyn DocumentLoader) -> Result<Vec<Value>> {
    let expander = expand::Expander { processor: context::Processor { loader } };
    expander.expand_document(document)
}

/// The RDF dataset a document describes (safe mode).
pub fn to_rdf(document: &Value, loader: &dyn DocumentLoader) -> Result<Vec<Quad>> {
    rdf::to_rdf(&expand(document, loader)?)
}

/// Canonical N-Quads (RDFC-1.0) of a document.
pub fn canonize(document: &Value, loader: &dyn DocumentLoader) -> Result<String> {
    canon::canonicalize(&to_rdf(document, loader)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_nquads_of_a_credential() {
        let vc = json!({
            "@context": ["https://www.w3.org/2018/credentials/v1", {"@vocab": "https://example.org/vocab#"}],
            "type": ["VerifiableCredential"],
            "issuer": "did:example:issuer",
            "issuanceDate": "2026-01-01T00:00:00Z",
            "credentialSubject": {"name": "Alice", "age": 30}
        });
        let nquads = canonize(&vc, &StaticLoader::bundled()).unwrap();
        assert_eq!(
            nquads,
            concat!(
                "_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .\n",
                "_:c14n0 <https://www.w3.org/2018/credentials#credentialSubject> _:c14n1 .\n",
                "_:c14n0 <https://www.w3.org/2018/credentials#issuanceDate> \"2026-01-01T00:00:00Z\"^^<http://www.w3.org/2001/XMLSchema#dateTime> .\n",
                "_:c14n0 <https://www.w3.org/2018/credentials#issuer> <did:example:issuer> .\n",
                "_:c14n1 <https://example.org/vocab#age> \"30\"^^<http://www.w3.org/2001/XMLSchema#integer> .\n",
                "_:c14n1 <https://example.org/vocab#name> \"Alice\" .\n",
            )
        );
    }

    #[test]
    fn undefined_terms_are_refused() {
        let vc = json!({
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential"],
            "issuer": "did:example:issuer",
            "credentialSubject": {"undefinedTerm": "x"}
        });
        assert!(canonize(&vc, &StaticLoader::bundled()).is_err());
    }

    #[test]
    fn protected_terms_cannot_be_redefined() {
        let vc = json!({
            "@context": ["https://www.w3.org/2018/credentials/v1", {"VerifiableCredential": "https://evil.example/Credential"}],
            "type": ["VerifiableCredential"],
            "issuer": "did:example:issuer",
        });
        assert!(canonize(&vc, &StaticLoader::bundled()).is_err());
    }
}
