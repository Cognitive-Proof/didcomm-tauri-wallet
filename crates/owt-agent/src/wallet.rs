//! The wallet's protocols, as the agent registers them.

use std::sync::Arc;

use async_trait::async_trait;

use crate::agent::Agent;
use crate::error::Result;
use crate::protocol::{Inbound, Outcome, Protocol};
use crate::protocols::*;

/// Sign-off and enrollment come first among those that take problem reports: a report on a thread of theirs ends it.
pub(crate) fn protocols() -> Vec<Arc<dyn Protocol>> {
    vec![Arc::new(Mediator), Arc::new(IssueCredential), Arc::new(PresentProof), Arc::new(Signoff), Arc::new(Enrollment)]
}

/// Live delivery from our mediators.
struct Mediator;

#[async_trait]
impl Protocol for Mediator {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/coordinate-mediation/2.0", "https://didcomm.org/message-pickup/4.0"]
    }
    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        match message.type_.as_str() {
            PICKUP_DELIVERY if agent.is_any_mediator_connection(connection_id) => {
                agent.process_delivery(connection_id, message).await?;
                Ok(Outcome::Done)
            }
            PICKUP_STATUS if agent.is_any_mediator_connection(connection_id) => Ok(Outcome::Done),
            _ => Ok(Outcome::NotMine),
        }
    }
}

struct IssueCredential;

#[async_trait]
impl Protocol for IssueCredential {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/issue-credential/2.0"]
    }
    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        if !matches!(message.type_.as_str(), ISSUE_CREDENTIAL_OFFER | ISSUE_CREDENTIAL_ISSUE | ISSUE_CREDENTIAL_PROBLEM_REPORT) {
            return Ok(Outcome::NotMine);
        }
        agent.handle_credential_message(connection_id, message).await?;
        Ok(Outcome::Done)
    }
}

struct PresentProof;

#[async_trait]
impl Protocol for PresentProof {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/present-proof/2.0"]
    }
    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        if !matches!(message.type_.as_str(), PRESENT_PROOF_REQUEST | PRESENT_PROOF_ACK | PRESENT_PROOF_PROBLEM_REPORT) {
            return Ok(Outcome::NotMine);
        }
        agent.handle_proof_message(connection_id, message).await?;
        Ok(Outcome::Done)
    }
}

struct Signoff;

#[async_trait]
impl Protocol for Signoff {
    fn protocols(&self) -> &[&str] {
        &[crate::signoff::PIURI, REPORT_PROBLEM_PROTOCOL]
    }
    /// We only answer requesters we approached: peers aren't told.
    fn disclosed(&self) -> &[&str] {
        &[]
    }
    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        Ok(Outcome::taken(agent.handle_signoff_message(connection_id, message).await?))
    }
}

struct Enrollment;

#[async_trait]
impl Protocol for Enrollment {
    fn protocols(&self) -> &[&str] {
        &[crate::cawg::PIURI, REPORT_PROBLEM_PROTOCOL]
    }
    /// As for sign-off.
    fn disclosed(&self) -> &[&str] {
        &[]
    }
    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        Ok(Outcome::taken(agent.handle_enrollment_message(connection_id, message).await?))
    }
}
