//! did:web for a service of our own: its DID and the document it publishes. Fetching others' documents takes a network,
//! which is up to the agent.

use serde_json::{json, Value};

use super::key::did_key;
use crate::keys::PublicKey;

/// A service's did:web: its public keys and where it receives messages.
#[derive(Clone, Debug)]
pub struct WebDid {
    pub did: String,
    /// The Ed25519 key.
    pub authentication: PublicKey,
    /// The X25519 key.
    pub key_agreement: PublicKey,
    /// DIDComm v2 endpoints, by preference.
    pub endpoints: Vec<String>,
}

/// The did:web of what is served at `origin`: `https://host:port/path` is `did:web:host%3Aport:path`.
pub fn did_web_of(origin: &str) -> String {
    let rest = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let mut did = format!("did:web:{}", host.replace(':', "%3A"));
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        did.push(':');
        did.push_str(segment);
    }
    did
}

impl WebDid {
    pub fn authentication_kid(&self) -> String {
        format!("{}#key-ed25519", self.did)
    }

    pub fn key_agreement_kid(&self) -> String {
        format!("{}#key-x25519", self.did)
    }

    /// The document to publish: at `/.well-known/did.json`, or at `<path>/did.json` for a DID with a path. The Ed25519
    /// key also signs credentials, and is known as a did:key too, for verifiers that resolve no did:web.
    pub fn document(&self) -> Value {
        let key = |id: String, r#type: &str, key: &PublicKey| {
            json!({ "id": id, "type": r#type, "controller": self.did, "publicKeyMultibase": key.to_multibase() })
        };
        let service = |(n, uri): (usize, &String)| {
            json!({
                "id": format!("{}#didcomm-{n}", self.did),
                "type": "DIDCommMessaging",
                "serviceEndpoint": { "uri": uri, "accept": ["didcomm/v2"] }
            })
        };
        json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/suites/ed25519-2020/v1",
                "https://w3id.org/security/suites/x25519-2020/v1"
            ],
            "id": self.did,
            "alsoKnownAs": [did_key(&self.authentication)],
            "verificationMethod": [
                key(self.key_agreement_kid(), "X25519KeyAgreementKey2020", &self.key_agreement),
                key(self.authentication_kid(), "Ed25519VerificationKey2020", &self.authentication)
            ],
            "authentication": [self.authentication_kid()],
            "assertionMethod": [self.authentication_kid()],
            "keyAgreement": [self.key_agreement_kid()],
            "service": self.endpoints.iter().enumerate().map(service).collect::<Vec<_>>()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::DidDoc;
    use crate::keys::{Ed25519KeyPair, X25519KeyPair};

    #[test]
    fn did_web_of_an_origin() {
        assert_eq!(did_web_of("https://a.example/"), "did:web:a.example");
        assert_eq!(did_web_of("http://localhost:8080"), "did:web:localhost%3A8080");
        assert_eq!(did_web_of("https://a.example/b/c"), "did:web:a.example:b:c");
    }

    #[test]
    fn the_document_reads_back() {
        let web = WebDid {
            did: did_web_of("https://a.example"),
            authentication: Ed25519KeyPair::generate().public(),
            key_agreement: X25519KeyPair::generate().public(),
            endpoints: vec!["https://a.example/didcomm".into(), "wss://a.example/didcomm/ws".into()],
        };
        let doc = DidDoc::from_json(&web.did, &web.document()).unwrap();
        assert_eq!(doc.key_agreement_key(&web.key_agreement_kid()).unwrap().key, web.key_agreement);
        assert_eq!(doc.authentication_key(&web.authentication_kid()).unwrap().key, web.authentication);
        assert_eq!(doc.assertion_key(&web.authentication_kid()).unwrap().key, web.authentication);
        assert_eq!(doc.didcomm_v2_services().iter().map(|s| s.uri.clone()).collect::<Vec<_>>(), web.endpoints);
    }
}
