//! The wallet's protocols, as the agent registers them.

use std::sync::Arc;

use async_trait::async_trait;

use crate::agent::Link;
use crate::error::Result;
use owt_agent::protocol::{Inbound, Outcome, Protocol};
use crate::protocols::*;

/// Sign-off and enrollment come first among those that take problem reports: a report on a thread of theirs ends it.
pub(crate) fn protocols(link: &Link) -> Vec<Arc<dyn Protocol>> {
    vec![Arc::new(Mediator(link.clone())), Arc::new(IssueCredential(link.clone())), Arc::new(PresentProof(link.clone())), Arc::new(Signoff(link.clone())), Arc::new(Enrollment(link.clone())), Arc::new(Agents(link.clone()))]
}

/// Live delivery from our mediators.
struct Mediator(Link);

#[async_trait]
impl Protocol for Mediator {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/coordinate-mediation/2.0", "https://didcomm.org/message-pickup/4.0"]
    }
    async fn handle(&self, _: &owt_agent::Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        let Some(agent) = self.0.agent() else { return Ok(Outcome::Done) };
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

struct IssueCredential(Link);

#[async_trait]
impl Protocol for IssueCredential {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/issue-credential/2.0"]
    }
    async fn handle(&self, _: &owt_agent::Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        let Some(agent) = self.0.agent() else { return Ok(Outcome::Done) };
        if !matches!(message.type_.as_str(), ISSUE_CREDENTIAL_OFFER | ISSUE_CREDENTIAL_ISSUE | ISSUE_CREDENTIAL_PROBLEM_REPORT) {
            return Ok(Outcome::NotMine);
        }
        agent.handle_credential_message(connection_id, message).await?;
        Ok(Outcome::Done)
    }
}

struct PresentProof(Link);

#[async_trait]
impl Protocol for PresentProof {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/present-proof/2.0"]
    }
    async fn handle(&self, _: &owt_agent::Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        let Some(agent) = self.0.agent() else { return Ok(Outcome::Done) };
        if !matches!(message.type_.as_str(), PRESENT_PROOF_REQUEST | PRESENT_PROOF_ACK | PRESENT_PROOF_PROBLEM_REPORT) {
            return Ok(Outcome::NotMine);
        }
        agent.handle_proof_message(connection_id, message).await?;
        Ok(Outcome::Done)
    }
}

struct Signoff(Link);

#[async_trait]
impl Protocol for Signoff {
    fn protocols(&self) -> &[&str] {
        &[crate::signoff::PIURI, REPORT_PROBLEM_PROTOCOL]
    }
    /// We only answer requesters we approached: peers aren't told.
    fn disclosed(&self) -> &[&str] {
        &[]
    }
    async fn handle(&self, _: &owt_agent::Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        let Some(agent) = self.0.agent() else { return Ok(Outcome::Done) };
        Ok(Outcome::taken(agent.handle_signoff_message(connection_id, message).await?))
    }
}

struct Agents(Link);

#[async_trait]
impl Protocol for Agents {
    fn protocols(&self) -> &[&str] {
        &[crate::agents::PIURI]
    }
    async fn handle(&self, _: &owt_agent::Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        let Some(agent) = self.0.agent() else { return Ok(Outcome::Done) };
        Ok(Outcome::taken(agent.handle_agent_message(connection_id, message).await?))
    }
}

struct Enrollment(Link);

#[async_trait]
impl Protocol for Enrollment {
    fn protocols(&self) -> &[&str] {
        &[crate::cawg::PIURI, REPORT_PROBLEM_PROTOCOL]
    }
    /// As for sign-off.
    fn disclosed(&self) -> &[&str] {
        &[]
    }
    async fn handle(&self, _: &owt_agent::Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        let Some(agent) = self.0.agent() else { return Ok(Outcome::Done) };
        Ok(Outcome::taken(agent.handle_enrollment_message(connection_id, message).await?))
    }
}
