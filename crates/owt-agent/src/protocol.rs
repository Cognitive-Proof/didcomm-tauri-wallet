//! How protocols plug into the agent: each registers a [`Protocol`], and received messages go to those that name
//! their type, in the order they were registered, until one takes the message.

use std::sync::Arc;

use async_trait::async_trait;
use owt_didcomm::Message;
use serde_json::{json, Value};

use crate::agent::{Agent, AgentEvent};
use crate::error::{AgentError, Result};
use crate::protocols::{self, *};
use crate::records::BasicMessageRecord;

/// A message on a connection: its sender is authenticated, and is the connection's peer.
#[derive(Clone, Debug)]
pub struct Inbound {
    pub connection_id: String,
    pub message: Message,
}

/// What a protocol made of a message.
#[derive(Debug)]
pub enum Outcome {
    Done,
    /// Send this back on the connection.
    Reply(Box<Message>),
    /// Not for this protocol after all (a thread it doesn't know, say): the next one may look at it.
    NotMine,
}

impl Outcome {
    pub fn taken(taken: bool) -> Self {
        if taken { Self::Done } else { Self::NotMine }
    }
}

#[async_trait]
pub trait Protocol: Send + Sync {
    /// The protocols whose messages it handles, as protocol URIs (`https://didcomm.org/trust-ping/2.0`).
    fn protocols(&self) -> &[&str];

    /// The protocols Discover Features tells peers about.
    fn disclosed(&self) -> &[&str] {
        self.protocols()
    }

    async fn handle(&self, agent: &Agent, inbound: &Inbound) -> Result<Outcome>;
}

/// Whether message type `type` belongs to the protocol `piuri`.
pub fn is_of(r#type: &str, piuri: &str) -> bool {
    r#type.strip_prefix(piuri).is_some_and(|rest| rest.starts_with('/'))
}

/// The protocols every agent speaks, but for basic messages.
pub(crate) fn core(basic_messages: bool) -> Vec<Arc<dyn Protocol>> {
    let mut core: Vec<Arc<dyn Protocol>> = vec![Arc::new(OutOfBand), Arc::new(TrustPing)];
    if basic_messages {
        core.push(Arc::new(BasicMessages));
    }
    core.push(Arc::new(DiscoverFeatures));
    core
}

/// Invitations travel outside DIDComm messages: there is nothing to handle, only to disclose.
struct OutOfBand;

#[async_trait]
impl Protocol for OutOfBand {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/out-of-band/2.0"]
    }
    async fn handle(&self, _: &Agent, _: &Inbound) -> Result<Outcome> {
        Ok(Outcome::NotMine)
    }
}

struct TrustPing;

#[async_trait]
impl Protocol for TrustPing {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/trust-ping/2.0"]
    }
    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        let connection_id = connection_id.clone();
        Ok(match message.type_.as_str() {
            TRUST_PING => {
                agent.emit(AgentEvent::TrustPingReceived { connection_id, id: message.id.clone() });
                if message.body.get("response_requested").and_then(Value::as_bool) == Some(false) {
                    Outcome::Done
                } else {
                    Outcome::Reply(Box::new(protocols::trust_ping_response(message)))
                }
            }
            TRUST_PING_RESPONSE => {
                agent.emit(AgentEvent::TrustPingResponseReceived { connection_id, thid: message.thid.clone().unwrap_or_default() });
                Outcome::Done
            }
            _ => Outcome::NotMine,
        })
    }
}

struct BasicMessages;

#[async_trait]
impl Protocol for BasicMessages {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/basicmessage/2.0"]
    }
    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        if message.type_ != BASIC_MESSAGE {
            return Ok(Outcome::NotMine);
        }
        let record = BasicMessageRecord {
            id: message.id.clone(),
            connection_id: connection_id.clone(),
            sent: false,
            content: message.body_str("content").unwrap_or_default().to_string(),
            created_time: message.created_time,
            thid: message.thid.clone(),
        };
        match agent.storage().insert(record.clone()).await {
            Ok(()) => agent.emit(AgentEvent::BasicMessageReceived { message: record }),
            // Delivered again
            Err(AgentError::Conflict) => tracing::debug!(id = record.id, "we have this message"),
            Err(error) => return Err(error),
        }
        Ok(Outcome::Done)
    }
}

struct DiscoverFeatures;

#[async_trait]
impl Protocol for DiscoverFeatures {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/discover-features/2.0"]
    }
    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        Ok(match message.type_.as_str() {
            DISCOVER_FEATURES_QUERIES => Outcome::Reply(Box::new(protocols::features_disclose(message, &agent.disclosed_protocols()))),
            DISCOVER_FEATURES_DISCLOSE => {
                agent.emit(AgentEvent::FeaturesDisclosed {
                    connection_id: connection_id.clone(),
                    disclosures: message.body.get("disclosures").cloned().unwrap_or(json!([])),
                });
                Outcome::Done
            }
            _ => Outcome::NotMine,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_type_belongs_to_its_protocol_only() {
        assert!(is_of(TRUST_PING, "https://didcomm.org/trust-ping/2.0"));
        assert!(!is_of("https://didcomm.org/trust-ping/2.01/ping", "https://didcomm.org/trust-ping/2.0"));
        assert!(!is_of("https://didcomm.org/trust-ping/2.0", "https://didcomm.org/trust-ping/2.0"));
    }
}
