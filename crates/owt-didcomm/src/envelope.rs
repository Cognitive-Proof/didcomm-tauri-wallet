//! Packing and unpacking DIDComm v2 messages: authcrypt, anoncrypt, signing, forward wrapping and `from_prior`.

use serde_json::{json, Value};

use crate::did::{did_of, same_did, DidDoc, DidResolver};
use crate::error::{malformed, Error, Result};
use crate::jwe::{self, ContentEncryption, Jwe, Recipient};
use crate::jws::{self, Jws, Jwt};
use crate::keys::{Ed25519KeyPair, X25519KeyPair};
use crate::message::{Attachment, Message};

pub const FORWARD_TYPE: &str = "https://didcomm.org/routing/2.0/forward";

/// Finds our secret keys by key id (a DID URL).
pub trait SecretsResolver {
    /// The X25519 secret of one of our key agreement keys. `kid` may name a did:peer:4 in either form.
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair>;
}

/// The recipients of a message to `doc`: every X25519 key agreement key, or only `kid` when given.
pub fn recipients_of(doc: &DidDoc, kid: Option<&str>) -> Result<Vec<Recipient>> {
    let recipients: Vec<Recipient> = doc
        .x25519_key_agreements()
        .into_iter()
        .filter(|vm| kid.is_none_or(|kid| doc.key_agreement_key(kid).is_some_and(|k| k.id == vm.id)))
        .map(|vm| Recipient { kid: vm.id.clone(), key: vm.key.clone() })
        .collect();
    if recipients.is_empty() {
        return Err(Error::Unsupported(format!("{} has no X25519 key agreement key", doc.id)));
    }
    Ok(recipients)
}

/// Authcrypt a message from our key `sender_kid` to every key agreement key of `to`.
pub fn pack_authcrypt(message: &Message, sender_kid: &str, sender: &X25519KeyPair, to: &DidDoc) -> Result<Value> {
    if let Some(from) = &message.from {
        if !same_did(from, did_of(sender_kid)) {
            return Err(Error::Validation("the sender key must belong to the message's from DID".into()));
        }
    }
    jwe::authcrypt(&message.to_bytes(), sender_kid, sender, &recipients_of(to, None)?)
}

/// Sign a message with the Ed25519 key `kid` (into a JWS), for non-repudiation.
pub fn pack_signed(message: &Message, kid: &str, key: &Ed25519KeyPair) -> Result<Value> {
    jws::sign(&message.to_bytes(), kid, key)
}

/// Wrap an encrypted message in forward messages for the mediators of `routing_keys` (first key = first hop).
/// `next` is the recipient's DID.
pub fn wrap_in_forwards(
    encrypted: Value,
    next: &str,
    routing_keys: &[String],
    resolver: &dyn DidResolver,
) -> Result<Value> {
    let mut current = encrypted;
    let mut next = next.to_string();
    for routing_key in routing_keys.iter().rev() {
        let doc = resolver.resolve(did_of(routing_key))?;
        let kid = routing_key.contains('#').then_some(routing_key.as_str());
        let recipients = recipients_of(&doc, kid)?;
        let mut forward = Message::new(FORWARD_TYPE, json!({ "next": next }));
        forward.to = Some(vec![did_of(routing_key).to_string()]);
        forward.attachments = Some(vec![Attachment {
            id: Some(uuid::Uuid::new_v4().to_string()),
            description: None,
            filename: None,
            media_type: None,
            format: None,
            data: json!({ "json": current }),
            extra: Default::default(),
        }]);
        current = jwe::anoncrypt(&forward.to_bytes(), &recipients, ContentEncryption::A256CbcHs512)?;
        next = routing_key.clone();
    }
    Ok(current)
}

/// A verified `from_prior`: the sender rotated from `iss` to `sub`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FromPrior {
    pub iss: String,
    pub sub: String,
}

/// Sign a `from_prior` JWT announcing a rotation from `iss` (signed with its authentication key) to `sub`.
pub fn sign_from_prior(iss_kid: &str, iss_key: &Ed25519KeyPair, sub: &str) -> Result<String> {
    let claims = json!({ "iss": did_of(iss_kid), "sub": sub, "iat": crate::message::now_seconds() });
    jws::sign_jwt(&claims, iss_kid, iss_key)
}

pub fn verify_from_prior(jwt: &str, resolver: &dyn DidResolver) -> Result<FromPrior> {
    let jwt = Jwt::parse(jwt)?;
    let iss = jwt.claim("iss").ok_or_else(|| malformed("from_prior without iss"))?.to_string();
    let sub = jwt.claim("sub").ok_or_else(|| malformed("from_prior without sub"))?.to_string();
    let kid = jwt.kid().ok_or_else(|| malformed("from_prior without kid"))?;
    if !same_did(did_of(kid), &iss) {
        return Err(Error::Validation("from_prior kid is not a key of iss".into()));
    }
    if same_did(&iss, &sub) {
        return Err(Error::Validation("from_prior iss and sub are the same DID".into()));
    }
    let doc = resolver.resolve(&iss)?;
    let vm = doc
        .authentication_key(kid)
        .ok_or_else(|| Error::Validation(format!("from_prior kid {kid} is not an authentication key of iss")))?;
    jwt.verify(&vm.key)?;
    Ok(FromPrior { iss, sub })
}

/// What unpacking learned about a message.
#[derive(Clone, Debug, Default)]
pub struct UnpackMetadata {
    pub encrypted: bool,
    /// The sender is proven by authcrypt.
    pub authenticated: bool,
    /// The message was anoncrypted at the outer layer.
    pub anonymous_sender: bool,
    /// The message was signed (non-repudiation).
    pub signed: bool,
    pub sender_kid: Option<String>,
    pub signer_kid: Option<String>,
    /// Our key the message was encrypted to (as named in the envelope).
    pub recipient_kid: Option<String>,
    pub from_prior: Option<FromPrior>,
}

#[derive(Clone, Debug)]
pub struct Unpacked {
    pub message: Message,
    pub metadata: UnpackMetadata,
}

/// Unpack a received message: JWE (authcrypt or anoncrypt, possibly nested), JWS or plaintext.
pub fn unpack(raw: &[u8], resolver: &dyn DidResolver, secrets: &dyn SecretsResolver) -> Result<Unpacked> {
    let value: Value = serde_json::from_slice(raw).map_err(|e| malformed(format!("message is not JSON: {e}")))?;
    let mut metadata = UnpackMetadata::default();
    let message = unpack_layer(&value, resolver, secrets, &mut metadata, 0)?;

    if metadata.authenticated {
        let skid = metadata.sender_kid.as_deref().unwrap_or_default();
        match &message.from {
            Some(from) if same_did(from, did_of(skid)) => {}
            Some(from) => return Err(Error::Validation(format!("from {from} does not match the sender key {skid}"))),
            None => return Err(Error::Validation("an authcrypted message must name its sender in from".into())),
        }
    }
    if let Some(signer) = &metadata.signer_kid {
        if !message.from.as_deref().is_some_and(|from| same_did(from, did_of(signer))) {
            return Err(Error::Validation("the signer of a signed message must be its from DID".into()));
        }
    }
    if let Some(jwt) = &message.from_prior {
        let from_prior = verify_from_prior(jwt, resolver)?;
        if !message.from.as_deref().is_some_and(|from| same_did(from, &from_prior.sub)) {
            return Err(Error::Validation("from_prior sub is not the message's from DID".into()));
        }
        metadata.from_prior = Some(from_prior);
    }
    Ok(Unpacked { message, metadata })
}

fn unpack_layer(
    value: &Value,
    resolver: &dyn DidResolver,
    secrets: &dyn SecretsResolver,
    metadata: &mut UnpackMetadata,
    depth: usize,
) -> Result<Message> {
    if depth > 3 {
        return Err(malformed("too many envelope layers"));
    }
    if Jwe::looks_like(value) {
        let jwe = Jwe::parse(value)?;
        let (kid, secret) = jwe
            .recipient_kids()
            .find_map(|kid| secrets.key_agreement_secret(kid).map(|s| (kid.to_string(), s)))
            .ok_or(Error::NoRecipientSecret)?;
        let sender_kid = jwe.sender_kid()?;
        let sender_key = match &sender_kid {
            Some(skid) => {
                let doc = resolver.resolve(did_of(skid))?;
                let vm = doc
                    .key_agreement_key(skid)
                    .ok_or_else(|| Error::Validation(format!("sender key {skid} is not a key agreement key")))?;
                Some(vm.key.clone())
            }
            None => None,
        };
        let inner = jwe.decrypt(&kid, &secret, sender_key.as_ref())?;
        if depth == 0 {
            metadata.recipient_kid = Some(kid);
            metadata.anonymous_sender = sender_kid.is_none();
        }
        metadata.encrypted = true;
        if let Some(skid) = sender_kid {
            metadata.authenticated = true;
            metadata.sender_kid = Some(skid);
        }
        let inner: Value = serde_json::from_slice(&inner).map_err(|e| malformed(format!("decrypted content is not JSON: {e}")))?;
        return unpack_layer(&inner, resolver, secrets, metadata, depth + 1);
    }
    if Jws::looks_like(value) {
        let jws = Jws::parse(value)?;
        let doc = resolver.resolve(did_of(&jws.kid))?;
        let vm = doc
            .authentication_key(&jws.kid)
            .ok_or_else(|| Error::Validation(format!("signer key {} is not an authentication key", jws.kid)))?;
        let payload = jws.verify(&vm.key)?;
        metadata.signed = true;
        metadata.signer_kid = Some(jws.kid.clone());
        let inner: Value = serde_json::from_slice(&payload)?;
        return unpack_layer(&inner, resolver, secrets, metadata, depth + 1);
    }
    if value.get("type").is_some() && value.get("id").is_some() {
        return serde_json::from_value(value.clone()).map_err(|e| malformed(format!("invalid plaintext message: {e}")));
    }
    Err(malformed("not a DIDComm v2 message"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::peer::{create_peer4, peer4_input_doc, peer4_short_form};
    use crate::did::{key::did_key, resolve_local, LocalResolver};

    struct Party {
        did: String,
        auth: Ed25519KeyPair,
        agreement: X25519KeyPair,
    }

    impl Party {
        fn new(endpoint: &str) -> Self {
            let auth = Ed25519KeyPair::generate();
            let agreement = X25519KeyPair::generate();
            let (did, _) = create_peer4(&peer4_input_doc(&auth.public(), &agreement.public(), Some(endpoint), &[])).unwrap();
            Self { did, auth, agreement }
        }
        fn doc(&self) -> DidDoc {
            resolve_local(&self.did).unwrap()
        }
    }

    impl SecretsResolver for Party {
        fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
            let (did, fragment) = kid.split_once('#')?;
            (same_did(did, &self.did) && fragment == "key-2").then(|| self.agreement.clone())
        }
    }

    struct Key(X25519KeyPair, String);
    impl SecretsResolver for Key {
        fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
            (did_of(kid) == self.1).then(|| self.0.clone())
        }
    }

    fn message(alice: &Party, bob: &Party) -> Message {
        let mut m = Message::new("https://didcomm.org/basicmessage/2.0/message", json!({ "content": "hi" }));
        m.from = Some(alice.did.clone());
        m.to = Some(vec![bob.did.clone()]);
        m
    }

    #[test]
    fn authcrypt_between_peer4_dids() {
        let (alice, bob) = (Party::new("http://a"), Party::new("http://b"));
        let m = message(&alice, &bob);
        let packed = pack_authcrypt(&m, &format!("{}#key-2", alice.did), &alice.agreement, &bob.doc()).unwrap();
        let out = unpack(&serde_json::to_vec(&packed).unwrap(), &LocalResolver, &bob).unwrap();
        assert_eq!(out.message, m);
        assert!(out.metadata.authenticated);
        assert_eq!(out.metadata.sender_kid.unwrap(), format!("{}#key-2", alice.did));
    }

    #[test]
    fn rejects_from_that_is_not_the_sender() {
        let (alice, bob, mallory) = (Party::new("http://a"), Party::new("http://b"), Party::new("http://m"));
        let mut m = message(&alice, &bob);
        m.from = Some(alice.did.clone());
        // Mallory authcrypts a message that claims to be from Alice
        let packed = jwe::authcrypt(&m.to_bytes(), &format!("{}#key-2", mallory.did), &mallory.agreement, &recipients_of(&bob.doc(), None).unwrap()).unwrap();
        let err = unpack(&serde_json::to_vec(&packed).unwrap(), &LocalResolver, &bob).unwrap_err();
        assert!(matches!(err, Error::Validation(_)), "{err}");
    }

    #[test]
    fn forward_wrapping_unwraps_at_mediator() {
        let (alice, bob) = (Party::new("http://a"), Party::new("http://b"));
        let mediator_key = X25519KeyPair::generate();
        let mediator_did = did_key(&mediator_key.public());
        let routing_key = format!("{mediator_did}#{}", mediator_key.public().to_multibase());
        let m = message(&alice, &bob);
        let packed = pack_authcrypt(&m, &format!("{}#key-2", alice.did), &alice.agreement, &bob.doc()).unwrap();
        let wrapped = wrap_in_forwards(packed.clone(), &bob.did, &[routing_key], &LocalResolver).unwrap();
        let at_mediator = unpack(&serde_json::to_vec(&wrapped).unwrap(), &LocalResolver, &Key(mediator_key, mediator_did)).unwrap();
        assert_eq!(at_mediator.message.type_, FORWARD_TYPE);
        assert!(at_mediator.metadata.anonymous_sender);
        assert_eq!(at_mediator.message.body["next"], json!(bob.did));
        let inner = &at_mediator.message.attachments.unwrap()[0].data["json"];
        assert_eq!(inner, &packed);
    }

    #[test]
    fn signed_then_anoncrypted() {
        let (alice, bob) = (Party::new("http://a"), Party::new("http://b"));
        let m = message(&alice, &bob);
        let signed = pack_signed(&m, &format!("{}#key-1", alice.did), &alice.auth).unwrap();
        let encrypted = jwe::anoncrypt(&serde_json::to_vec(&signed).unwrap(), &recipients_of(&bob.doc(), None).unwrap(), ContentEncryption::A256Gcm).unwrap();
        let out = unpack(&serde_json::to_vec(&encrypted).unwrap(), &LocalResolver, &bob).unwrap();
        assert!(out.metadata.signed && out.metadata.anonymous_sender && !out.metadata.authenticated);
        assert_eq!(out.message, m);
    }

    #[test]
    fn from_prior_rotation() {
        let (old, new, bob) = (Party::new("http://a"), Party::new("http://a2"), Party::new("http://b"));
        let mut m = message(&new, &bob);
        m.from_prior = Some(sign_from_prior(&format!("{}#key-1", old.did), &old.auth, &new.did).unwrap());
        let packed = pack_authcrypt(&m, &format!("{}#key-2", new.did), &new.agreement, &bob.doc()).unwrap();
        let out = unpack(&serde_json::to_vec(&packed).unwrap(), &LocalResolver, &bob).unwrap();
        assert_eq!(out.metadata.from_prior, Some(FromPrior { iss: old.did.clone(), sub: new.did.clone() }));
    }

    #[test]
    fn short_form_recipient_kid() {
        let (alice, bob) = (Party::new("http://a"), Party::new("http://b"));
        let short = peer4_short_form(&bob.did).unwrap();
        let doc = bob.doc();
        let recipients = vec![Recipient { kid: format!("{short}#key-2"), key: doc.x25519_key_agreements()[0].key.clone() }];
        let m = message(&alice, &bob);
        let packed = jwe::authcrypt(&m.to_bytes(), &format!("{}#key-2", alice.did), &alice.agreement, &recipients).unwrap();
        let out = unpack(&serde_json::to_vec(&packed).unwrap(), &LocalResolver, &bob).unwrap();
        assert_eq!(out.metadata.recipient_kid.unwrap(), format!("{short}#key-2"));
    }
}
