//! Verifiable credentials for a holder, in pure Rust: no AnonCreds.
//!
//! - [`sdjwt`]: SD-JWT VC (`dc+sd-jwt`): verify what an issuer sends, keep it, present a selection of its claims
//!   with a Key Binding JWT; and issue them.
//! - [`dcql`]: the Digital Credentials Query Language: which stored credentials answer a verifier's query, and
//!   which claims of each to disclose.
//! - [`w3c`]: W3C credentials in JSON-LD with Linked Data Proofs ([`ldp`]: Ed25519Signature2018 and 2020 over
//!   RDFC-1.0 canonical N-Quads from [`jsonld`]), and signed presentations of them.
//! - [`pex`]: DIF Presentation Exchange: which stored credentials answer a presentation definition, and the
//!   submission that says so.
//! - [`sdvc`]: W3C VC 2.0 credentials with `ecdsa-sd-2023` proofs: verify what an issuer sends, derive a proof that
//!   shows only some claims, and present it with an `eddsa-rdfc-2022` proof.
//! - [`status`]: revocation and suspension: Token Status List (SD-JWT VC) and Bitstring Status List (JSON-LD); and
//!   [`status_list`]: such lists as their issuer keeps them.
//! - [`transaction`]: what a verifier asks the holder to agree to with a credential, such as a payment.
//! - [`signing`]: issuing with a key that is elsewhere: every format is prepared, signed, then finished.
//!
//! No I/O: DIDs resolve through [`owt_didcomm::DidResolver`].

pub mod cawg;
pub mod dcql;
pub mod error;
pub mod jsonld;
pub mod ldp;
pub mod mdoc;
pub mod path;
pub mod pex;
pub mod sdjwt;
pub mod sdvc;
pub mod signing;
pub mod status;
pub mod status_list;
pub mod time;
pub mod transaction;
pub mod trqp;
pub mod w3c;
pub mod x509;

pub use error::{Error, Result};
pub use path::{ClaimPath, PathElement};
pub use sdjwt::{Disclosure, KeyBinding, SdJwt, VerifiedSdJwt};
pub use signing::Unsigned;
pub use w3c::VerifiedLdCredential;
