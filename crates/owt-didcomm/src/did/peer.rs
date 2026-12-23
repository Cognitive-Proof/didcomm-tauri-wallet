//! did:peer method 4 (hashed, with a short and a long form) and method 2 (inline keys and services).

use serde_json::{json, Map, Value};

use super::{DidDoc, VerificationMethod};
use crate::encoding::{
    b64url_decode, b64url_encode, base58_encode, multibase_decode, multibase_encode, multicodec_decode, multicodec_encode,
    multihash_sha256_multibase, MULTICODEC_JSON,
};
use crate::error::{Error, Result};
use crate::keys::PublicKey;

fn resolution_error(did: &str, reason: impl Into<String>) -> Error {
    Error::DidResolution { did: did.into(), reason: reason.into() }
}

fn is_b58(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l'))
}

/// The short form of a did:peer:4 (short or long), or None for any other DID.
pub fn peer4_short_form(did: &str) -> Option<String> {
    let rest = did.strip_prefix("did:peer:4")?;
    let hash = rest.split(':').next()?;
    (hash.len() == 47 && hash.starts_with('z') && is_b58(&hash[1..])).then(|| format!("did:peer:4{hash}"))
}

pub fn is_peer4_long_form(did: &str) -> bool {
    did.strip_prefix("did:peer:4").is_some_and(|rest| rest.split(':').count() == 2) && peer4_short_form(did).is_some()
}

/// A new did:peer:4 for a DID document (without `id`). Returns (long form, short form).
pub fn create_peer4(input_doc: &Value) -> Result<(String, String)> {
    let encoded = multibase_encode(multicodec_encode(MULTICODEC_JSON, &serde_json::to_vec(input_doc)?));
    let short = format!("did:peer:4{}", multihash_sha256_multibase(encoded.as_bytes()));
    Ok((format!("{short}:{encoded}"), short))
}

/// The input document of a did:peer:4 with an Ed25519 authentication key (`#key-1`), an X25519 key agreement
/// key (`#key-2`) and a DIDComm v2 service for each endpoint, by preference. This is the shape Credo uses.
pub fn peer4_input_doc(auth: &PublicKey, agreement: &PublicKey, endpoints: &[&str], routing_keys: &[String]) -> Value {
    let mut doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "authentication": [{
            "id": "#key-1",
            "type": "Ed25519VerificationKey2018",
            "publicKeyBase58": base58_encode(auth.bytes()),
        }],
        "keyAgreement": [{
            "id": "#key-2",
            "type": "X25519KeyAgreementKey2019",
            "publicKeyBase58": base58_encode(agreement.bytes()),
        }],
    });
    let service = |(n, uri): (usize, &&str)| {
        let mut service_endpoint = json!({ "uri": uri, "accept": ["didcomm/v2"] });
        if !routing_keys.is_empty() {
            service_endpoint["routingKeys"] = json!(routing_keys);
        }
        json!({ "id": format!("#didcommmessaging-{n}"), "type": "DIDCommMessaging", "serviceEndpoint": service_endpoint })
    };
    if !endpoints.is_empty() {
        doc["service"] = endpoints.iter().enumerate().map(service).collect();
    }
    doc
}

/// The did:peer:2 with an X25519 key agreement key (`#key-1`), an Ed25519 authentication key (`#key-2`) and a DIDComm
/// v2 service for each endpoint, by preference.
pub fn create_peer2(auth: &PublicKey, agreement: &PublicKey, endpoints: &[&str]) -> String {
    let mut did = format!("did:peer:2.E{}.V{}", agreement.to_multibase(), auth.to_multibase());
    for uri in endpoints {
        // Written out: the order of the members is part of the DID, and that of `json!` depends on how serde_json is built
        let service = format!(r#"{{"t":"dm","s":{{"uri":{},"a":["didcomm/v2"]}}}}"#, json!(uri));
        did.push_str(".S");
        did.push_str(&b64url_encode(service));
    }
    did
}

/// Resolve a long form did:peer:4. The short form can't be resolved without having seen the long form.
pub fn resolve_peer4(did: &str) -> Result<DidDoc> {
    let rest = did.strip_prefix("did:peer:4").ok_or_else(|| resolution_error(did, "not a did:peer:4"))?;
    let Some((hash, encoded)) = rest.split_once(':') else {
        return Err(resolution_error(did, "the short form of a did:peer:4 resolves only from its long form"));
    };
    if multihash_sha256_multibase(encoded.as_bytes()) != hash {
        return Err(resolution_error(did, "hash does not match the encoded document"));
    }
    let raw = multibase_decode(encoded)?;
    let (code, json_bytes) = multicodec_decode(&raw)?;
    if code != MULTICODEC_JSON {
        return Err(resolution_error(did, "encoded document is not JSON"));
    }
    let doc: Value = serde_json::from_slice(json_bytes)?;
    let mut parsed = DidDoc::from_json(did, &doc)?;
    parsed.also_known_as = vec![format!("did:peer:4{hash}")];
    Ok(parsed)
}

/// Expand the abbreviations of a did:peer:2 service.
fn expand_service(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let key = match k.as_str() {
                        "t" => "type",
                        "s" => "serviceEndpoint",
                        "r" => "routingKeys",
                        "a" => "accept",
                        other => other,
                    }
                    .to_string();
                    let v = if key == "type" && v == "dm" { Value::String("DIDCommMessaging".into()) } else { expand_service(v) };
                    (key, v)
                })
                .collect::<Map<_, _>>(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(expand_service).collect()),
        other => other,
    }
}

/// Resolve a did:peer:2 (keys are `#key-1`, `#key-2`, … in order; services `#service`, `#service-1`, …).
pub fn resolve_peer2(did: &str) -> Result<DidDoc> {
    let rest = did.strip_prefix("did:peer:2").ok_or_else(|| resolution_error(did, "not a did:peer:2"))?;
    let mut doc = DidDoc { id: did.to_string(), ..Default::default() };
    let mut key_index = 0;
    let mut services = Vec::new();
    for element in rest.split('.').filter(|e| !e.is_empty()) {
        let (purpose, value) = element.split_at(1);
        match purpose {
            "S" => {
                let json: Value = serde_json::from_slice(&b64url_decode(value)?)?;
                services.push(expand_service(json));
            }
            "E" | "V" | "A" | "I" | "D" => {
                key_index += 1;
                let vm = VerificationMethod { id: format!("{did}#key-{key_index}"), key: PublicKey::from_multibase(value)? };
                match purpose {
                    "E" => doc.key_agreement.push(vm.id.clone()),
                    "V" => doc.authentication.push(vm.id.clone()),
                    "A" => doc.assertion_method.push(vm.id.clone()),
                    _ => {}
                }
                doc.verification_methods.push(vm);
            }
            other => return Err(resolution_error(did, format!("unknown purpose code '{other}'"))),
        }
    }
    let services: Vec<Value> = services
        .into_iter()
        .enumerate()
        .map(|(i, mut s)| {
            if s.get("id").is_none() {
                s["id"] = Value::String(if i == 0 { "#service".into() } else { format!("#service-{i}") });
            }
            s
        })
        .collect();
    doc.services = DidDoc::from_json(did, &json!({ "service": services }))?.services;
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Ed25519KeyPair, X25519KeyPair};

    #[test]
    fn peer4_roundtrip() {
        let auth = Ed25519KeyPair::generate().public();
        let ka = X25519KeyPair::generate().public();
        let input = peer4_input_doc(&auth, &ka, &["http://localhost:1234"], &[]);
        let (long, short) = create_peer4(&input).unwrap();
        assert!(is_peer4_long_form(&long));
        assert_eq!(peer4_short_form(&long).as_deref(), Some(short.as_str()));
        let doc = resolve_peer4(&long).unwrap();
        assert_eq!(doc.id, long);
        assert_eq!(doc.also_known_as, vec![short.clone()]);
        assert_eq!(doc.key_agreement_key(&format!("{short}#key-2")).unwrap().key, ka);
        assert_eq!(doc.authentication_key(&format!("{long}#key-1")).unwrap().key, auth);
        assert_eq!(doc.services[0].uri, "http://localhost:1234");
        assert!(resolve_peer4(&short).is_err());
    }

    /// A did:peer:4 that Credo 0.8 made for an out-of-band 2.0 invitation.
    #[test]
    fn refuses_a_tampered_peer4() {
        let (auth, agreement) = (Ed25519KeyPair::generate().public(), X25519KeyPair::generate().public());
        let (long, _) = create_peer4(&peer4_input_doc(&auth, &agreement, &[], &[])).unwrap();
        let (other, _) = create_peer4(&peer4_input_doc(&auth, &agreement, &["https://evil.example"], &[])).unwrap();
        let (hash, _) = long.rsplit_once(':').unwrap();
        let (_, document) = other.rsplit_once(':').unwrap();
        assert!(resolve_peer4(&format!("{hash}:{document}")).is_err());
    }

    #[test]
    fn resolves_credo_peer4() {
        let did = "did:peer:4zQmRsuEEFjsfmdfvUVtx8aeS1cYt5k7jG7TZ9ottBmx2ExJ:z4PjCzQxge47VyZmqcgcWLZNmWVg3UgE3QvtpqnXFfakjK8gFTUZoeTxed3QSvzEpEtHFa3FcmrHSBqwYCvyNmXSLz5aJc3G4whnMDAKsv7qhRhD97pX8A4QzBggxpUaJwkD9hLZdxgSrc4zWh2UJqN6syAiuUp7hiTadTc58LbaihuScGwGuVM7NBjEoDJMeotbmksANr2ENU4RyXjY4yJ8tVboLa2HL7Dy7Y2GihCtMF2V8TcpHN3zCSSjauAiP2RxHjuTrwN7ZGdity14FgpqR6Dn6tgVcEB5TYTQcMePfv1wByKHA2jtT5VLc5vuU6J2YhKz4D43k97Z9bQjzfC7wTnesJ6r8n89ZUsE2wy4xfX4nnMhQwnfkiAGhhaqSZDAVJVN5fgcFgxri6kYeFYiPMZwz21CxKA27QUN2JoMd9YpeUuRpoaygSQcffvsM6dqcjW9dNxJYgBuxWdpwpeVDSLRAyKGHdLSV4NFUsfBDRFh6Xx6WPn4rAiNRgwdEsVKTFXN2cRjEEGEsePbGDmCq7aMSQUj551TVJCgYb6jmMQn7jgjio86anzYJxucLDdCNsbxJBZb9FkQVcL4BdJdJkhQQkvF8xgvQNxV8eWr3KjsdMv";
        let doc = resolve_peer4(did).unwrap();
        assert_eq!(doc.x25519_key_agreements().len(), 1);
        assert_eq!(doc.didcomm_v2_services()[0].uri, "http://127.0.0.1:56681");
        assert!(matches!(doc.authentication_key(&format!("{did}#key-1")).unwrap().key, PublicKey::Ed25519(_)));
    }

    #[test]
    fn resolves_peer2() {
        let ka = X25519KeyPair::generate().public();
        let auth = Ed25519KeyPair::generate().public();
        let service = crate::encoding::b64url_encode(
            serde_json::to_vec(&json!({"t":"dm","s":{"uri":"https://example.com/didcomm","a":["didcomm/v2"],"r":["did:example:mediator#key-1"]}}))
                .unwrap(),
        );
        let did = format!("did:peer:2.E{}.V{}.S{service}", ka.to_multibase(), auth.to_multibase());
        let doc = resolve_peer2(&did).unwrap();
        assert_eq!(doc.key_agreement_key(&format!("{did}#key-1")).unwrap().key, ka);
        assert_eq!(doc.authentication_key(&format!("{did}#key-2")).unwrap().key, auth);
        let s = &doc.didcomm_v2_services()[0];
        assert_eq!(s.uri, "https://example.com/didcomm");
        assert_eq!(s.routing_keys, vec!["did:example:mediator#key-1".to_string()]);
    }

    #[test]
    fn peer2_that_we_create_resolves() {
        let (auth, agreement) = (Ed25519KeyPair::generate().public(), X25519KeyPair::generate().public());
        let did = create_peer2(&auth, &agreement, &["https://a.example/didcomm", "wss://a.example/didcomm/ws"]);
        let doc = resolve_peer2(&did).unwrap();
        assert_eq!(doc.key_agreement_key(&format!("{did}#key-1")).unwrap().key, agreement);
        assert_eq!(doc.authentication_key(&format!("{did}#key-2")).unwrap().key, auth);
        let services: Vec<_> = doc.didcomm_v2_services().iter().map(|s| (s.id.clone(), s.uri.clone())).collect();
        assert_eq!(
            services,
            [
                (format!("{did}#service"), "https://a.example/didcomm".to_string()),
                (format!("{did}#service-1"), "wss://a.example/didcomm/ws".to_string())
            ]
        );
        assert!(resolve_peer2(&create_peer2(&auth, &agreement, &[])).unwrap().services.is_empty());
    }
}
