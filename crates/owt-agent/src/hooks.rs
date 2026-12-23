//! What depends on where the agent runs: a wallet behind a mediator is reached, and hears replies, differently from a
//! service with an address of its own.

use async_trait::async_trait;
use owt_didcomm::Message;

use crate::agent::AgentEvent;
use crate::error::Result;

/// Whether a message goes over the connection's own socket ([`crate::Agent::open_connection_socket`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketUse {
    Never,
    IfOpen,
    /// Fail when it isn't open.
    Only,
}

/// The defaults are those of an agent that peers reach at its endpoint.
#[async_trait]
pub trait Hooks: Send + Sync {
    /// Each event, before [`crate::Agent::subscribe`]rs get it.
    fn event(&self, _event: &AgentEvent) {}

    /// The DIDComm service of new DIDs of ours, in place of our endpoint: a mediator's routing DID.
    fn service(&self) -> Option<String> {
        None
    }
    /// We made a DID for a connection or an invitation.
    async fn did_created(&self, _did: &str) -> Result<()> {
        Ok(())
    }
    /// A deleted connection used this DID of ours. Something else may still.
    async fn did_released(&self, _did: &str) -> Result<()> {
        Ok(())
    }

    /// Whether messages on this connection go only over a WebSocket of the peer.
    fn websocket_only(&self, _connection_id: &str) -> bool {
        false
    }
    fn socket_use(&self, _message: &Message) -> SocketUse {
        SocketUse::Never
    }
    /// Where replies on this connection wait to be fetched, for [`Self::fetch`].
    fn replies_wait_at(&self, _connection_id: &str) -> Option<String> {
        None
    }
    async fn fetch(&self, _place: &str) -> Result<()> {
        Ok(())
    }

    /// The WebSocket to `uri` closed.
    fn socket_closed(&self, _uri: &str) {}
    /// A connection's own socket closed without us closing it.
    fn connection_socket_lost(&self, _connection_id: &str, _uri: &str) {}
}

/// For an agent that peers reach at its endpoint.
pub struct NoHooks;

impl Hooks for NoHooks {}
