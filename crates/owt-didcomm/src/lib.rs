//! DIDComm v2 in pure Rust: plaintext messages, encrypted envelopes (authcrypt with ECDH-1PU+A256KW, anoncrypt
//! with ECDH-ES+A256KW), signed messages (EdDSA), forward wrapping, `from_prior`, and the peer DID methods
//! (did:peer:2, did:peer:4, did:key) a wallet needs.
//!
//! The crate does no I/O: an agent (see `owt-agent`) brings storage and transports.

pub mod did;
pub mod encoding;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod jwe;
pub mod jws;
pub mod keys;
pub mod message;
pub mod routing;

pub use did::{DidDoc, DidResolver, LocalResolver};
pub use envelope::{pack_authcrypt, unpack, SecretsResolver, Unpacked, UnpackMetadata};
pub use error::{Error, Result};
pub use identity::Identity;
pub use keys::{Ed25519KeyPair, P256KeyPair, PublicKey, SigningKey, X25519KeyPair};
pub use message::{Attachment, Message};

/// Media type of a DIDComm v2 message over HTTP.
pub const DIDCOMM_ENCRYPTED_MEDIA_TYPE: &str = jwe::ENCRYPTED_MEDIA_TYPE;
