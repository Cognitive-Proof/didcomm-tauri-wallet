//! Envelopes between this crate and `didcomm` (didcomm-rust), in both directions.

use async_trait::async_trait;
use didcomm::did as other;
use didcomm::error::Result as OtherResult;
use didcomm::secrets::{Secret, SecretMaterial, SecretType, SecretsResolver as OtherSecrets};
use didcomm::{Message as OtherMessage, PackEncryptedOptions, UnpackOptions};
use owt_didcomm::did::peer::{create_peer2, create_peer4, peer4_input_doc};
use owt_didcomm::did::{did_of, resolve_local};
use owt_didcomm::envelope::{pack_signed, sign_from_prior};
use owt_didcomm::{pack_authcrypt, unpack, Attachment, Ed25519KeyPair, LocalResolver, Message, PublicKey, SecretsResolver, X25519KeyPair};
use serde_json::{json, Value};

struct Party {
    did: String,
    auth: Ed25519KeyPair,
    auth_kid: String,
    agreement: X25519KeyPair,
    agreement_kid: String,
}

impl Party {
    fn peer2() -> Self {
        let (auth, agreement) = (Ed25519KeyPair::generate(), X25519KeyPair::generate());
        let did = create_peer2(&auth.public(), &agreement.public(), &["https://a.example"]);
        Self { auth_kid: format!("{did}#key-2"), agreement_kid: format!("{did}#key-1"), did, auth, agreement }
    }

    fn peer4() -> Self {
        let (auth, agreement) = (Ed25519KeyPair::generate(), X25519KeyPair::generate());
        let (did, _) = create_peer4(&peer4_input_doc(&auth.public(), &agreement.public(), &["https://a.example"], &[])).unwrap();
        Self { auth_kid: format!("{did}#key-1"), agreement_kid: format!("{did}#key-2"), did, auth, agreement }
    }
}

impl SecretsResolver for Party {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        (kid == self.agreement_kid).then(|| self.agreement.clone())
    }
}

/// What our resolver finds, in the other crate's terms.
struct Resolver;

#[async_trait]
impl other::DIDResolver for Resolver {
    async fn resolve(&self, did: &str) -> OtherResult<Option<other::DIDDoc>> {
        let doc = resolve_local(did).unwrap();
        let verification_method = doc.verification_methods.iter().map(|vm| other::VerificationMethod {
            id: vm.id.clone(),
            type_: match vm.key {
                PublicKey::X25519(_) => other::VerificationMethodType::X25519KeyAgreementKey2020,
                _ => other::VerificationMethodType::Ed25519VerificationKey2020,
            },
            controller: did.to_string(),
            verification_material: other::VerificationMaterial::Multibase { public_key_multibase: vm.key.to_multibase() },
        });
        Ok(Some(other::DIDDoc {
            id: did.to_string(),
            verification_method: verification_method.collect(),
            key_agreement: doc.key_agreement,
            authentication: doc.authentication,
            service: vec![],
        }))
    }
}

struct Secrets<'a>(&'a Party);

#[async_trait]
impl OtherSecrets for Secrets<'_> {
    async fn get_secret(&self, id: &str) -> OtherResult<Option<Secret>> {
        let (public, pair) = if id == self.0.agreement_kid {
            (self.0.agreement.public(), serde_json::to_value(&self.0.agreement).unwrap())
        } else if id == self.0.auth_kid {
            (self.0.auth.public(), serde_json::to_value(&self.0.auth).unwrap())
        } else {
            return Ok(None);
        };
        // A key pair serializes to its secret in base64url, as a JWK has it
        let mut private_key_jwk = public.to_jwk();
        private_key_jwk["d"] = pair["secret"].clone();
        Ok(Some(Secret { id: id.into(), type_: SecretType::JsonWebKey2020, secret_material: SecretMaterial::JWK { private_key_jwk } }))
    }

    async fn find_secrets<'a>(&self, ids: &'a [&'a str]) -> OtherResult<Vec<&'a str>> {
        Ok(ids.iter().filter(|id| **id == self.0.agreement_kid || **id == self.0.auth_kid).copied().collect())
    }
}

fn message(from: &Party, to: &Party) -> Message {
    let mut message = Message::new("https://example.org/test/1.0/hello", json!({ "text": "grüße ✓", "n": [1, 2.5, null] }))
        .thid("thread")
        .pthid("parent")
        .expires_time(4_000_000_000)
        .attach(Attachment::base64("raw", b"\x00\xffbytes").media_type("image/jpeg"))
        .attach(Attachment::json("json", json!({ "a": { "b": "c" } })));
    message.from = Some(from.did.clone());
    message.to = Some(vec![to.did.clone()]);
    message.return_route = Some("all".into());
    message
}

fn pairs() -> Vec<(Party, Party)> {
    vec![(Party::peer2(), Party::peer2()), (Party::peer4(), Party::peer2()), (Party::peer2(), Party::peer4()), (Party::peer4(), Party::peer4())]
}

#[tokio::test]
async fn we_pack_and_the_other_unpacks() {
    for (alice, bob) in pairs() {
        let mut sent = message(&alice, &bob);
        // Rotated from an earlier DID
        let old = Party::peer2();
        sent.from_prior = Some(sign_from_prior(&old.auth_kid, &old.auth, &alice.did).unwrap());
        let packed = pack_authcrypt(&sent, &alice.agreement_kid, &alice.agreement, &resolve_local(&bob.did).unwrap()).unwrap();
        let (got, meta) = OtherMessage::unpack(&packed.to_string(), &Resolver, &Secrets(&bob), &UnpackOptions::default()).await.unwrap();
        assert!(meta.encrypted && meta.authenticated && !meta.anonymous_sender);
        assert_eq!(meta.encrypted_from_kid.as_deref(), Some(alice.agreement_kid.as_str()));
        assert_eq!(meta.from_prior.unwrap().iss, old.did);
        assert_eq!((&got.id, &got.type_, &got.body), (&sent.id, &sent.type_, &sent.body));
        assert_eq!((&got.from, &got.to, &got.thid, &got.pthid), (&sent.from, &sent.to, &sent.thid, &sent.pthid));
        assert_eq!((got.created_time, got.expires_time), (sent.created_time, sent.expires_time));
        assert_eq!(got.extra_headers["return_route"], "all");
        let (theirs, ours) = (got.attachments.unwrap(), sent.attachments.unwrap());
        assert_eq!(theirs.len(), ours.len());
        for (theirs, ours) in theirs.iter().zip(&ours) {
            assert_eq!((&theirs.id, &theirs.media_type), (&ours.id, &ours.media_type));
            assert_eq!(serde_json::to_value(&theirs.data).unwrap(), ours.data);
        }
    }
}

#[tokio::test]
async fn the_other_packs_and_we_unpack() {
    for (alice, bob) in pairs() {
        let expected = message(&alice, &bob);
        let mut value = serde_json::to_value(&expected).unwrap();
        value["typ"] = Value::from("application/didcomm-plain+json");
        let sent: OtherMessage = serde_json::from_value(value).unwrap();
        // Authcrypt, signed and authcrypted, signed and anoncrypted
        for (from, signed) in [(true, false), (true, true), (false, true)] {
            let options = PackEncryptedOptions { forward: false, ..Default::default() };
            let (from_did, signer) = (from.then_some(alice.did.as_str()), signed.then_some(alice.did.as_str()));
            let (packed, _) = sent.pack_encrypted(&bob.did, from_did, signer, &Resolver, &Secrets(&alice), &options).await.unwrap();
            let got = unpack(packed.as_bytes(), &LocalResolver, &bob).unwrap();
            assert_eq!((got.metadata.authenticated, got.metadata.anonymous_sender, got.metadata.signed), (from, !from, signed));
            assert_eq!(got.metadata.recipient_kid.as_deref().map(did_of), Some(bob.did.as_str()));
            assert_eq!(Message { typ: None, ..got.message }, expected);
        }
    }
}

#[tokio::test]
async fn our_signed_messages_verify_there() {
    let (alice, bob) = (Party::peer2(), Party::peer2());
    let sent = message(&alice, &bob);
    let signed = pack_signed(&sent, &alice.auth_kid, &alice.auth).unwrap();
    let (got, meta) = OtherMessage::unpack(&signed.to_string(), &Resolver, &Secrets(&bob), &UnpackOptions::default()).await.unwrap();
    assert!(meta.non_repudiation && !meta.encrypted);
    assert_eq!((got.id, got.body), (sent.id, sent.body));
}
