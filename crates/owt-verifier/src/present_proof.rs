//! Present Proof 2.0 over DIDComm v2, as verifier.
//!
//! What a holder presents is bound to our DID of the connection as audience (`didcomm:<did>` with DCQL, the proof's
//! domain with Presentation Exchange), and to the session's nonce.

use std::sync::Arc;

use async_trait::async_trait;
use owt_agent::error::problem;
use owt_agent::protocols::{
    v1_problem_report, FORMAT_DCQL_PRESENTATION, FORMAT_DCQL_REQUEST, FORMAT_PEX_PRESENTATION, FORMAT_PEX_REQUEST, PRESENT_PROOF_ACK,
    PRESENT_PROOF_PRESENTATION, PRESENT_PROOF_PROBLEM_REPORT, PRESENT_PROOF_REQUEST,
};
use owt_agent::storage::Stored;
use owt_agent::{Agent, AgentError, Inbound, Outcome, Protocol, Result};
use owt_didcomm::{Attachment, Message};
use owt_vc::dcql::{DcqlQuery, SD_JWT_VC_FORMAT};
use owt_vc::pex::PresentationDefinition;
use serde_json::{json, Value};

use crate::check::invalid;
use crate::result::PresentedCredential;
use crate::session::{brief, Question, Session, SessionRecord, SessionState, Via};
use crate::{Inner, Verifier};

pub(crate) struct PresentProof(pub Arc<Inner>);

impl Verifier {
    /// Ask the peer of a connection for credentials. `comment` is for the holder to read.
    pub async fn request_by_didcomm(&self, connection_id: &str, question: Question, comment: Option<&str>) -> Result<Session> {
        let (session, message) = self.didcomm_request(connection_id, question, comment).await?;
        if let Err(error) = self.agent.send(connection_id, message).await {
            self.delete_session(&session.id).await?;
            return Err(error);
        }
        Ok(session)
    }

    /// As [`Self::request_by_didcomm`], but leaves it to the caller to send the request: as the reply to a message, say,
    /// where the peer can't be reached otherwise.
    pub async fn didcomm_request(&self, connection_id: &str, question: Question, comment: Option<&str>) -> Result<(Session, Message)> {
        match &question {
            Question::Dcql(query) => {
                let query = DcqlQuery::to_ask(query).map_err(invalid)?;
                if let Some(other) = query.credentials.iter().find(|c| c.format != SD_JWT_VC_FORMAT) {
                    return Err(problem(format!("{} can't be asked for over DIDComm: only {SD_JWT_VC_FORMAT}", other.format)));
                }
            }
            Question::PresentationExchange(definition) => {
                PresentationDefinition::to_ask(definition).map_err(invalid)?;
            }
        }
        let our_did = self.agent.connection(connection_id).await?.our_did;
        let audience = match &question {
            Question::Dcql(_) => format!("didcomm:{our_did}"),
            Question::PresentationExchange(_) => our_did,
        };
        let via = Via::DidComm { connection_id: connection_id.to_string() };
        let record = SessionRecord::new(question, audience, via, self.inner.config.lifetime);
        let (format, request) = match &record.question {
            Question::Dcql(query) => (FORMAT_DCQL_REQUEST, json!({ "dcql_query": query, "nonce": record.nonce, "audience": record.audience })),
            Question::PresentationExchange(definition) => (
                FORMAT_PEX_REQUEST,
                json!({ "presentation_definition": definition, "options": { "challenge": record.nonce, "domain": record.audience } }),
            ),
        };
        let mut attachment = Attachment::json(uuid::Uuid::new_v4().to_string(), request);
        attachment.format = Some(format.into());
        let mut body = json!({ "will_confirm": true });
        if let Some(comment) = comment {
            body["comment"] = json!(comment);
        }
        let mut message = Message::new(PRESENT_PROOF_REQUEST, body).expires_time(record.expires_at).attach(attachment);
        // The request starts the thread
        message.id = record.id.clone();
        let session = record.session();
        self.agent.storage().insert(record).await?;
        Ok((session, message))
    }
}

impl PresentProof {
    /// The session that a message on a connection belongs to.
    async fn session(&self, agent: &Agent, connection_id: &str, message: &Message) -> Result<Option<SessionRecord>> {
        let stored: Option<Stored<SessionRecord>> = agent.storage().load(message.thread_id()).await?;
        Ok(stored.map(|s| s.value).filter(|s| matches!(&s.via, Via::DidComm { connection_id: ours } if ours == connection_id)))
    }

    async fn check(&self, agent: &Agent, session: &SessionRecord, message: &Message) -> Result<Vec<PresentedCredential>> {
        let format = match session.question {
            Question::Dcql(_) => FORMAT_DCQL_PRESENTATION,
            Question::PresentationExchange(_) => FORMAT_PEX_PRESENTATION,
        };
        let attachment = message.attachments.iter().flatten().find(|a| a.format.as_deref() == Some(format));
        let presentation = attachment.ok_or_else(|| problem(format!("no presentation as {format}")))?.json_data()?;
        match session.question {
            Question::Dcql(_) => self.0.check_vp_token(agent, session, presentation.get("vp_token").unwrap_or(&Value::Null)).await,
            Question::PresentationExchange(_) => self.0.check_ld_presentation(agent, session, &presentation).await,
        }
    }
}

#[async_trait]
impl Protocol for PresentProof {
    fn protocols(&self) -> &[&str] {
        &["https://didcomm.org/present-proof/2.0"]
    }

    async fn handle(&self, agent: &Agent, Inbound { connection_id, message }: &Inbound) -> Result<Outcome> {
        let refuse = |reason: String| Outcome::Reply(Box::new(v1_problem_report(PRESENT_PROOF_PROBLEM_REPORT, message.thread_id(), "abandoned", &reason)));
        match message.type_.as_str() {
            PRESENT_PROOF_PRESENTATION => {
                if self.session(agent, connection_id, message).await?.is_none() {
                    return Ok(refuse("this answers no request of ours".into()));
                }
                let session = match self.0.take(agent, message.thread_id()).await {
                    Ok(session) => session,
                    Err(AgentError::Protocol(reason)) => return Ok(refuse(reason)),
                    Err(error) => return Err(error),
                };
                let checked = self.check(agent, &session, message).await;
                let session = self.0.settle(agent, &session.id, checked).await?;
                Ok(match session.state {
                    SessionState::Failed { reason } => refuse(reason),
                    // It was genuine. Whether the service accepts it is between them
                    _ => Outcome::Reply(Box::new(Message::new(PRESENT_PROOF_ACK, json!({ "status": "OK" })).thid(message.thread_id()))),
                })
            }
            PRESENT_PROOF_PROBLEM_REPORT => {
                if self.session(agent, connection_id, message).await?.is_none() {
                    return Ok(Outcome::NotMine);
                }
                let description = message.body.get("description");
                let reason = description.and_then(|d| d.get("en")).or_else(|| message.body.get("comment")).and_then(Value::as_str).unwrap_or("declined");
                match self.0.take(agent, message.thread_id()).await {
                    Ok(session) => {
                        self.0.finish(agent, &session.id, SessionState::Declined { reason: brief(reason) }).await?;
                    }
                    // Too late to matter
                    Err(AgentError::Protocol(_)) => {}
                    Err(error) => return Err(error),
                }
                Ok(Outcome::Done)
            }
            _ => Ok(Outcome::NotMine),
        }
    }
}
