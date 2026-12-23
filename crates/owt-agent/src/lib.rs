//! A DIDComm v2 agent framework in pure Rust, for wallets (see `owt-holder`) and for services.
//!
//! - Connections over out-of-band 2.0 (as invitee and as inviter), with a did:peer:4 or did:peer:2 per connection
//! - Trust Ping 2.0, Basic Message 2.0, Discover Features 2.0, problem reports; others plug in as a [`Protocol`]
//! - DID rotation (`from_prior`), forward wrapping for a peer's mediator
//! - HTTP and WebSocket transports, both ways, with `return_route`; a service mounts [`Agent::router`]
//! - Peers with a did:web
//! - Records in any [`Storage`], and [`Hooks`] for what depends on where the agent runs
//!
//! [`Agent`] is `Clone + Send + Sync`, events are a broadcast channel, errors serialize as strings.

pub mod agent;
mod dids;
pub mod error;
pub mod hooks;
pub mod protocol;
pub mod protocols;
pub mod records;
pub mod storage;
pub mod transport;
pub mod web;

pub use agent::{Agent, AgentConfig, AgentEvent, Channel, OutOfBandInvitation};
pub use error::{AgentError, Result};
pub use hooks::Hooks;
pub use protocol::{Inbound, Outcome, Protocol};
pub use records::{BasicMessageRecord, Connection, ConnectionRole, ConnectionState, Invitation, OwnDid, PeerMethod};
pub use storage::{MemoryStorage, Storage};
pub use web::Hosts;
