//! DID documents and the DID methods a DIDComm v2 wallet needs locally: did:peer:2, did:peer:4, did:key and did:jwk.

pub mod jwk;
pub mod key;
pub mod peer;
pub mod web;

use serde_json::Value;

use crate::encoding::base58_decode;
use crate::error::{Error, Result};
use crate::keys::{to_32, PublicKey};

/// A verification method, with an absolute id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationMethod {
    pub id: String,
    pub key: PublicKey,
}

/// A DIDComm messaging service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DidCommService {
    pub id: String,
    pub uri: String,
    pub accept: Vec<String>,
    pub routing_keys: Vec<String>,
}

impl DidCommService {
    /// Whether the service takes DIDComm v2 (a service that names no profiles is taken to).
    pub fn accepts_v2(&self) -> bool {
        self.accept.is_empty() || self.accept.iter().any(|a| a == "didcomm/v2")
    }
}

/// The parts of a DID document that DIDComm v2 uses.
#[derive(Clone, Debug, Default)]
pub struct DidDoc {
    pub id: String,
    pub also_known_as: Vec<String>,
    pub verification_methods: Vec<VerificationMethod>,
    /// Absolute ids of authentication verification methods.
    pub authentication: Vec<String>,
    /// Absolute ids of keyAgreement verification methods.
    pub key_agreement: Vec<String>,
    /// Absolute ids of assertionMethod verification methods (keys that sign credentials).
    pub assertion_method: Vec<String>,
    pub services: Vec<DidCommService>,
}

impl DidDoc {
    /// Parse a DID document in JSON. Relative ids (`#key-1`) are made absolute with `did`.
    pub fn from_json(did: &str, doc: &Value) -> Result<Self> {
        let abs = |id: &str| if id.starts_with('#') { format!("{did}{id}") } else { id.to_string() };
        let mut out = DidDoc {
            id: did.to_string(),
            also_known_as: string_list(doc.get("alsoKnownAs")),
            ..Default::default()
        };
        for vm in doc.get("verificationMethod").and_then(Value::as_array).into_iter().flatten() {
            out.verification_methods.push(parse_vm(vm, &abs)?);
        }
        for (field, target) in [("authentication", 0usize), ("keyAgreement", 1), ("assertionMethod", 2)] {
            for entry in doc.get(field).and_then(Value::as_array).into_iter().flatten() {
                let id = match entry {
                    Value::String(id) => abs(id),
                    Value::Object(_) => {
                        let vm = parse_vm(entry, &abs)?;
                        let id = vm.id.clone();
                        out.verification_methods.push(vm);
                        id
                    }
                    _ => continue,
                };
                match target {
                    0 => out.authentication.push(id),
                    1 => out.key_agreement.push(id),
                    _ => out.assertion_method.push(id),
                }
            }
        }
        for (index, service) in doc.get("service").and_then(Value::as_array).into_iter().flatten().enumerate() {
            let ty = service.get("type");
            let is_didcomm = match ty {
                Some(Value::String(t)) => t == "DIDCommMessaging",
                Some(Value::Array(ts)) => ts.iter().any(|t| t == "DIDCommMessaging"),
                _ => false,
            };
            if !is_didcomm {
                continue;
            }
            let id = service
                .get("id")
                .and_then(Value::as_str)
                .map(&abs)
                .unwrap_or_else(|| format!("{did}#service-{index}"));
            let endpoints: Vec<&Value> = match service.get("serviceEndpoint") {
                Some(Value::Array(items)) => items.iter().collect(),
                Some(other) => vec![other],
                None => vec![],
            };
            for endpoint in endpoints {
                // DIDComm v2.1: an object with uri, accept and routingKeys. DIDComm v2.0: a string, with accept and
                // routingKeys on the service.
                let (uri, holder) = match endpoint {
                    Value::String(uri) => (uri.clone(), service),
                    Value::Object(_) => match endpoint.get("uri").and_then(Value::as_str) {
                        Some(uri) => (uri.to_string(), endpoint),
                        None => continue,
                    },
                    _ => continue,
                };
                out.services.push(DidCommService {
                    id: id.clone(),
                    uri,
                    accept: string_list(holder.get("accept")),
                    routing_keys: string_list(holder.get("routingKeys")),
                });
            }
        }
        Ok(out)
    }

    pub fn verification_method(&self, id: &str) -> Option<&VerificationMethod> {
        self.verification_methods.iter().find(|vm| vm.id == id)
    }

    /// The key agreement key with this DID URL. A DID URL of an equivalent DID form (did:peer:4 short or long) matches.
    pub fn key_agreement_key(&self, kid: &str) -> Option<&VerificationMethod> {
        let kid = self.normalize_kid(kid);
        self.key_agreement.iter().find(|id| **id == kid).and_then(|id| self.verification_method(id))
    }

    /// The key with this DID URL that may sign credentials (an assertionMethod key).
    pub fn assertion_key(&self, kid: &str) -> Option<&VerificationMethod> {
        let kid = self.normalize_kid(kid);
        self.assertion_method.iter().find(|id| **id == kid).and_then(|id| self.verification_method(id))
    }

    pub fn authentication_key(&self, kid: &str) -> Option<&VerificationMethod> {
        let kid = self.normalize_kid(kid);
        self.authentication.iter().find(|id| **id == kid).and_then(|id| self.verification_method(id))
    }

    /// Key agreement verification methods that hold X25519 keys.
    pub fn x25519_key_agreements(&self) -> Vec<&VerificationMethod> {
        self.key_agreement
            .iter()
            .filter_map(|id| self.verification_method(id))
            .filter(|vm| matches!(vm.key, PublicKey::X25519(_)))
            .collect()
    }

    /// The DIDComm v2 services, in document order.
    pub fn didcomm_v2_services(&self) -> Vec<&DidCommService> {
        self.services.iter().filter(|s| s.accepts_v2()).collect()
    }

    fn normalize_kid(&self, kid: &str) -> String {
        match kid.split_once('#') {
            Some((did, fragment)) if same_did(did, &self.id) || self.also_known_as.iter().any(|a| a == did) => {
                format!("{}#{fragment}", self.id)
            }
            _ => kid.to_string(),
        }
    }
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => vec![],
    }
}

fn parse_vm(vm: &Value, abs: &impl Fn(&str) -> String) -> Result<VerificationMethod> {
    let id = vm
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Malformed("verification method without id".into()))?;
    let ty = vm.get("type").and_then(Value::as_str).unwrap_or_default();
    let key = if let Some(jwk) = vm.get("publicKeyJwk") {
        PublicKey::from_jwk(jwk)?
    } else if let Some(mb) = vm.get("publicKeyMultibase").and_then(Value::as_str) {
        match ty {
            // The 2020 suites hold the raw key in multibase, without a multicodec prefix
            "Ed25519VerificationKey2020" | "X25519KeyAgreementKey2020" => {
                match PublicKey::from_multibase(mb) {
                    Ok(key) => key,
                    Err(_) => raw_key(ty, &crate::encoding::multibase_decode(mb)?)?,
                }
            }
            _ => PublicKey::from_multibase(mb)?,
        }
    } else if let Some(b58) = vm.get("publicKeyBase58").and_then(Value::as_str) {
        raw_key(ty, &base58_decode(b58)?)?
    } else {
        return Err(Error::Unsupported(format!("verification method {id} has no supported key format")));
    };
    Ok(VerificationMethod { id: abs(id), key })
}

fn raw_key(ty: &str, bytes: &[u8]) -> Result<PublicKey> {
    let bytes = to_32(bytes)?;
    match ty {
        "Ed25519VerificationKey2018" | "Ed25519VerificationKey2020" => Ok(PublicKey::Ed25519(bytes)),
        "X25519KeyAgreementKey2019" | "X25519KeyAgreementKey2020" => Ok(PublicKey::X25519(bytes)),
        other => Err(Error::Unsupported(format!("verification method type '{other}'"))),
    }
}

/// Resolves DIDs to documents.
pub trait DidResolver {
    fn resolve(&self, did: &str) -> Result<DidDoc>;
}

/// Resolves the DID methods that need no network: did:peer:2, long form did:peer:4, did:key and did:jwk.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalResolver;

impl DidResolver for LocalResolver {
    fn resolve(&self, did: &str) -> Result<DidDoc> {
        resolve_local(did)
    }
}

pub fn resolve_local(did: &str) -> Result<DidDoc> {
    let did = did.split('#').next().unwrap_or(did);
    if did.starts_with("did:peer:4") {
        peer::resolve_peer4(did)
    } else if did.starts_with("did:peer:2") {
        peer::resolve_peer2(did)
    } else if did.starts_with("did:key:") {
        key::resolve_did_key(did)
    } else if did.starts_with("did:jwk:") {
        jwk::resolve_did_jwk(did)
    } else {
        Err(Error::DidResolution { did: did.into(), reason: "unsupported DID method".into() })
    }
}

/// Whether two DIDs are the same, treating the short and the long form of a did:peer:4 as one.
pub fn same_did(a: &str, b: &str) -> bool {
    a == b || matches!((peer::peer4_short_form(a), peer::peer4_short_form(b)), (Some(x), Some(y)) if x == y)
}

/// The DID of a DID URL.
pub fn did_of(did_url: &str) -> &str {
    did_url.split(['#', '?']).next().unwrap_or(did_url)
}
