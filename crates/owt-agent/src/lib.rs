//! A DIDComm v2 wallet agent in pure Rust.
//!
//! - Connections over out-of-band 2.0 (as invitee and as inviter), with did:peer:4 per connection
//! - Trust Ping 2.0, Basic Message 2.0, Discover Features 2.0, problem reports
//! - DID rotation of the peer (`from_prior`), forward wrapping for a peer's mediator
//! - A mediator: Coordinate Mediation 2.0, Message Pickup 4.0 (polling and live delivery), sending to DIDs
//!   whose endpoint is a mediator's routing DID
//! - Credentials as holder: Issue Credential 2.0 with SD-JWT VC, Present Proof 2.0 with DCQL (see `owt-vc`)
//! - Selective-disclosure W3C credentials (`ecdsa-sd-2023`) over the same protocols, with Utopia World's formats
//! - CAWG Certificate Enrollment 1.0 as the applicant: X.509 signing certificates for keys the wallet holds
//! - CAWG Sign-off 1.0 as the wallet: identity assertions for C2PA manifests, consent, delegations
//! - ToIP TRQP 2.0 over HTTPS: trust registries' answers about issuers
//! - HTTP and WebSocket transports (inbound HTTP for an agent with an endpoint)
//!
//! No AnonCreds. Built to sit behind a Tauri app: [`Agent`] is `Clone + Send + Sync`, events are a broadcast
//! channel, errors serialize as strings.

pub mod agent;
pub mod backup;
pub mod cawg;
pub mod oid4vci;
pub mod oid4vp;
pub mod credentials;
pub mod error;
pub mod ld;
pub mod mediation;
pub mod protocol;
pub mod protocols;
pub mod sdvc;
pub mod signoff;
pub mod trqp;
pub mod status;
pub mod store;
pub mod transport;
pub mod vault;
mod wallet;
pub mod web;

pub use backup::{BackupStatus, RecoveryKey};
pub use cawg::{Enrollment, EnrollmentState, SigningCertificate};
pub use signoff::{Grant, Signoff, SignoffState};
pub use trqp::{IssuerTrust, IssuerTrustState, TrustFramework};
pub use oid4vci::{OpenIdOffer, OpenIdOfferState};
pub use oid4vp::{OpenIdRequest, OpenIdRequestState};
pub use agent::{Agent, AgentConfig, AgentEvent, OutOfBandInvitation};
pub use error::{AgentError, Result};
pub use mediation::Migration;
pub use protocol::{Inbound, Outcome, Protocol};
pub use web::Hosts;
pub use vault::{KeyStore, MemoryKeyStore, OsKeychain, SlotKind, Unlock};
pub use credentials::{CredentialSummary, SharedCredential};
pub use store::{
    BasicMessageRecord, Connection, ConnectionRole, ConnectionState, CredentialExchange, CredentialExchangeState, CredentialFormat,
    Invitation, Mediation, ProofExchange, ProofExchangeState, ProofFormat, StoredCredential,
};
