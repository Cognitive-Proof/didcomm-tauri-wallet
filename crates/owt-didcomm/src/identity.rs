//! A DID of ours with its keys, for a party that needs no agent: a service with one DID, a small client.

use serde_json::Value;

use crate::did::peer::create_peer2;
use crate::did::{DidDoc, DidResolver};
use crate::envelope::{pack_authcrypt, unpack, SecretsResolver, Unpacked};
use crate::error::Result;
use crate::keys::{Ed25519KeyPair, X25519KeyPair};
use crate::message::Message;

/// A did:peer:2 of ours.
#[derive(Clone, Debug)]
pub struct Identity {
    did: String,
    key_agreement: X25519KeyPair,
}

impl Identity {
    /// The DID of these keys, reached at `endpoints`, by preference. The same input always makes the same DID.
    pub fn new(authentication: &Ed25519KeyPair, key_agreement: X25519KeyPair, endpoints: &[&str]) -> Self {
        Self { did: create_peer2(&authentication.public(), &key_agreement.public(), endpoints), key_agreement }
    }

    /// A DID of new keys.
    pub fn generate(endpoints: &[&str]) -> Self {
        Self::new(&Ed25519KeyPair::generate(), X25519KeyPair::generate(), endpoints)
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    fn key_agreement_kid(&self) -> String {
        format!("{}#key-1", self.did)
    }

    /// Authcrypt `message`, whose `from` is this DID, to every key agreement key of `to`.
    pub fn pack(&self, message: &Message, to: &DidDoc) -> Result<Value> {
        pack_authcrypt(message, &self.key_agreement_kid(), &self.key_agreement, to)
    }

    /// Unpack a message to this DID. What it proves about its sender is in the metadata.
    pub fn unpack(&self, raw: &[u8], resolver: &dyn DidResolver) -> Result<Unpacked> {
        unpack(raw, resolver, self)
    }
}

impl SecretsResolver for Identity {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        (kid == self.key_agreement_kid()).then(|| self.key_agreement.clone())
    }
}

/// Several DIDs of ours.
impl SecretsResolver for Vec<Identity> {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        self.iter().find_map(|identity| identity.key_agreement_secret(kid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::{resolve_local, LocalResolver};
    use serde_json::json;

    /// Peers hold this DID: nothing about how it is written may change.
    #[test]
    fn the_did_of_given_keys_stays_the_same() {
        let identity = Identity::new(
            &Ed25519KeyPair::from_secret([1; 32]),
            X25519KeyPair::from_secret([2; 32]),
            &["https://a.example/didcomm", "wss://a.example/ws"],
        );
        let services: Vec<Vec<u8>> =
            identity.did().split(".S").skip(1).map(|s| crate::encoding::b64url_decode(s).unwrap()).collect();
        assert_eq!(services[0], br#"{"t":"dm","s":{"uri":"https://a.example/didcomm","a":["didcomm/v2"]}}"#);
        assert_eq!(services[1], br#"{"t":"dm","s":{"uri":"wss://a.example/ws","a":["didcomm/v2"]}}"#);
    }

    #[test]
    fn two_parties_write_to_each_other() {
        let (alice, bob) = (Identity::generate(&[]), Identity::generate(&["https://b.example"]));
        let mut message = Message::new("https://example.org/notes/1.0/note", json!({ "n": 1 }));
        message.from = Some(alice.did().into());
        let packed = alice.pack(&message, &resolve_local(bob.did()).unwrap()).unwrap().to_string();
        let unpacked = bob.unpack(packed.as_bytes(), &LocalResolver).unwrap();
        assert!(unpacked.metadata.authenticated && !unpacked.metadata.anonymous_sender);
        assert_eq!(unpacked.message, message);
        assert!(alice.unpack(packed.as_bytes(), &LocalResolver).is_err());
        assert!(vec![alice, bob].key_agreement_secret(unpacked.metadata.recipient_kid.as_deref().unwrap()).is_some());
    }
}
