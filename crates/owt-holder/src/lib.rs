//! A wallet agent in pure Rust, on the framework of `owt-agent`.
//!
//! - A mediator: Coordinate Mediation 2.0, Message Pickup 4.0 (polling and live delivery)
//! - Credentials as holder: Issue Credential 2.0 with SD-JWT VC, Present Proof 2.0 with DCQL (see `owt-vc`)
//! - Selective-disclosure W3C credentials (`ecdsa-sd-2023`) over the same protocols, with Utopia World's formats
//! - OpenID4VCI and OpenID4VP as the wallet
//! - CAWG Certificate Enrollment 1.0 as the applicant: X.509 signing certificates for keys the wallet holds
//! - CAWG Sign-off 1.0 as the wallet: identity assertions for C2PA manifests, consent, delegations
//! - Agents that act for the person on websites: which ones, on which sites, and what those sites ask ([`agents`])
//! - ToIP TRQP 2.0 over HTTPS: trust registries' answers about issuers
//! - The wallet file, encrypted at rest, and its backups
//!
//! No AnonCreds. Built to sit behind a Tauri app: [`Agent`] is `Clone + Send + Sync`, events are a broadcast
//! channel, errors serialize as strings.

pub mod agent;
pub mod agents;
pub mod backup;
pub mod cawg;
pub mod chip;
pub mod credentials;
pub mod exchange;
pub mod ld;
pub mod mediation;
pub mod offer;
pub mod oid4vci;
pub mod oid4vp;
pub mod sdvc;
pub mod requester;
pub mod signoff;
pub mod status;
mod storage;
pub mod store;
pub mod trqp;
pub mod vault;
mod wallet;
pub mod zcap;

pub use owt_agent::{error, protocols, transport, web};

pub use agent::{Agent, AgentConfig, AgentEvent, OutOfBandInvitation};
pub use agents::{AgentLink, Approval, SiteQuestion};
pub use backup::{BackupStatus, RecoveryKey};
pub use cawg::{Enrollment, EnrollmentState, SigningCertificate};
pub use chip::{KeyChip, StandInChip};
pub use credentials::{CredentialSummary, SharedCredential};
pub use error::{AgentError, Result};
pub use mediation::Migration;
pub use offer::{CaOffers, Offer, OfferRef, Planned, Preview};
pub use oid4vci::{AttestedBy, Attester, OpenIdOffer, OpenIdOfferState};
pub use oid4vp::{OpenIdRequest, OpenIdRequestState};
pub use requester::RequesterCheck;
pub use signoff::{Grant, Signoff, SignoffState};
pub use zcap::{Attribution, Evidence, GrantIdentity};
pub use store::{
    BasicMessageRecord, Connection, ConnectionRole, ConnectionState, CredentialExchange, CredentialExchangeState, CredentialFormat,
    Invitation, Mediation, ProofExchange, ProofExchangeState, ProofFormat, StoredCredential,
};
pub use trqp::{IssuerTrust, IssuerTrustState, TrustFramework};
pub use vault::{KeyStore, MemoryKeyStore, OsKeychain, SlotKind, Unlock};
pub use owt_vc::transaction::{Transaction, TransactionType};
pub use web::Hosts;
