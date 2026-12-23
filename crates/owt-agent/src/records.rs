//! The records the framework keeps.

use owt_didcomm::did::peer::peer4_short_form;
use owt_didcomm::did::{did_of, same_did};
use owt_didcomm::{Ed25519KeyPair, X25519KeyPair};
use serde::{Deserialize, Serialize};

use crate::storage::{Entity, Tags};

/// The form of a DID to look it up by: the short form of a did:peer:4, whichever form is given.
pub fn canonical_did(did: &str) -> String {
    let did = did_of(did);
    peer4_short_form(did).unwrap_or_else(|| did.to_string())
}

fn key_1() -> String {
    "key-1".into()
}

fn key_2() -> String {
    "key-2".into()
}

/// The DID method of the DIDs we make for connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PeerMethod {
    /// did:peer:4: a short form, once the peer has seen the long one.
    #[default]
    Peer4,
    /// did:peer:2, for peers that don't resolve did:peer:4.
    Peer2,
}

/// A DID we control.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnDid {
    /// The DID; of a did:peer:4, the long form.
    pub did: String,
    pub short_did: String,
    pub authentication: Ed25519KeyPair,
    pub key_agreement: X25519KeyPair,
    /// Which keys of the DID document these are.
    #[serde(default = "key_1")]
    pub authentication_id: String,
    #[serde(default = "key_2")]
    pub key_agreement_id: String,
    /// The (first) DIDComm v2 service endpoint in the DID document: a URL, a mediator's routing DID, or none.
    #[serde(default)]
    pub service: Option<String>,
    pub created_at: u64,
}

impl OwnDid {
    pub fn authentication_kid(&self) -> String {
        format!("{}#{}", self.did, self.authentication_id)
    }
    pub fn key_agreement_kid(&self) -> String {
        format!("{}#{}", self.did, self.key_agreement_id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectionRole {
    /// We accepted their invitation.
    Invitee,
    /// They accepted our invitation.
    Inviter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectionState {
    /// We sent our first message and have not heard back.
    Requested,
    /// Both sides have sent a message.
    Active,
}

/// A DIDComm v2 connection: a pair of DIDs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Connection {
    pub id: String,
    pub our_did: String,
    pub their_did: String,
    /// DIDs the peer rotated away from (`from_prior`).
    #[serde(default)]
    pub previous_their_dids: Vec<String>,
    /// Our DIDs of this connection before we rotated (we still accept messages to them).
    #[serde(default)]
    pub previous_our_dids: Vec<String>,
    /// The `from_prior` of our last rotation, sent with each message until the peer writes to our new DID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_from_prior: Option<String>,
    pub role: ConnectionRole,
    pub state: ConnectionState,
    /// The out-of-band invitation (message id) the connection came from.
    pub invitation_id: Option<String>,
    /// What the invitation says about the peer (out-of-band 2.0 has no label: its goal).
    pub label: Option<String>,
    pub created_at: u64,
}

impl Connection {
    /// Whether `did` is our DID of this connection, now or before a rotation.
    pub fn is_ours(&self, did: &str) -> bool {
        same_did(&self.our_did, did) || self.previous_our_dids.iter().any(|d| same_did(d, did))
    }
}

/// An out-of-band 2.0 invitation we made.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invitation {
    pub id: String,
    pub did: String,
    pub reusable: bool,
    pub used: bool,
    pub goal: Option<String>,
    pub url: String,
    pub created_at: u64,
}

/// A basic message, sent or received.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BasicMessageRecord {
    pub id: String,
    pub connection_id: String,
    pub sent: bool,
    pub content: String,
    pub created_time: Option<u64>,
    pub thid: Option<String>,
}

/// The long form of a peer's did:peer:4: the peer may name its DID in the short form once it sent the long.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerDid {
    pub short: String,
    pub long: String,
}

impl Entity for OwnDid {
    const KIND: &'static str = "own-did";
    fn id(&self) -> String {
        canonical_did(&self.did)
    }
}

impl Entity for Connection {
    const KIND: &'static str = "connection";
    fn id(&self) -> String {
        self.id.clone()
    }
    /// Our DID includes those we rotated away from: messages to them still count.
    fn tags(&self) -> Tags {
        let ours = std::iter::once(&self.our_did).chain(&self.previous_our_dids).map(|did| ("our_did", canonical_did(did)));
        ours.chain([("their_did", canonical_did(&self.their_did))]).collect()
    }
}

impl Entity for Invitation {
    const KIND: &'static str = "invitation";
    fn id(&self) -> String {
        self.id.clone()
    }
    fn tags(&self) -> Tags {
        vec![("did", canonical_did(&self.did))]
    }
}

impl Entity for BasicMessageRecord {
    const KIND: &'static str = "basic-message";
    /// Peers choose the ids of their messages, so those of one can't get in the way of another's, or of ours.
    fn id(&self) -> String {
        format!("{}/{}/{}", self.connection_id, if self.sent { "sent" } else { "received" }, self.id)
    }
    fn tags(&self) -> Tags {
        vec![("connection_id", self.connection_id.clone())]
    }
}

impl Entity for PeerDid {
    const KIND: &'static str = "peer-did";
    fn id(&self) -> String {
        self.short.clone()
    }
}
