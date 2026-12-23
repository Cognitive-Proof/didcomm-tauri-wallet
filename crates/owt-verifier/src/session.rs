//! Sessions: one request each, that one presentation may answer, once, in time.

use std::time::Duration;

use owt_agent::error::problem;
use owt_agent::storage::{Entity, Stored, Tags, MAX_ATTEMPTS};
use owt_agent::{Agent, AgentError, Result};
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::now_seconds;
use owt_didcomm::P256KeyPair;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::result::PresentedCredential;
use crate::{Inner, Verifier};

/// More than checking an answer takes, in seconds: fetching DID documents and status lists has time limits.
const CHECK_TIME: u64 = 300;

/// What to ask for.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Question {
    /// A DCQL query: for SD-JWT VCs, and mdocs over OpenID4VP.
    Dcql(Value),
    /// A DIF presentation definition, for JSON-LD credentials with Linked Data Proofs, over DIDComm.
    PresentationExchange(Value),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SessionState {
    /// Waiting for the holder.
    Requested,
    /// An answer came in: no other will be looked at.
    Checking,
    /// The holder showed what was asked, and it is genuine. See [`PresentedCredential`] for what is left to decide.
    Verified { credentials: Vec<PresentedCredential> },
    Declined { reason: String },
    /// The answer wasn't good. A new try needs a new request.
    Failed { reason: String },
    /// Nobody answered in time.
    Expired,
}

/// A request and what became of it, as a service sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    /// The DIDComm connection it was asked on. None: over OpenID4VP.
    pub connection_id: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(flatten)]
    pub state: SessionState,
}

impl Session {
    pub fn is_finished(&self) -> bool {
        !matches!(self.state, SessionState::Requested | SessionState::Checking)
    }

    /// The credentials shown, if they were good.
    pub fn credentials(&self) -> Option<&[PresentedCredential]> {
        match &self.state {
            SessionState::Verified { credentials } => Some(credentials),
            _ => None,
        }
    }
}

/// A session as stored, with what the answer must match. It holds a private key: no `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SessionRecord {
    pub id: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub question: Question,
    pub nonce: String,
    /// Who the holder must present to: us, as the request names us.
    pub audience: String,
    pub via: Via,
    pub state: SessionState,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Via {
    /// The thread is the session's id.
    DidComm { connection_id: String },
    OpenId {
        response_uri: String,
        /// Known to who read the request, and so asked of an answer before it uses up the session.
        state: String,
        /// The key the answer is encrypted to, for `direct_post.jwt`. Gone once the session is finished.
        encryption: Option<P256KeyPair>,
        encrypted: bool,
        redirect_uri: Option<String>,
        response_code: String,
        /// The entries of the request's `transaction_data`, as the wallet gets and signs them.
        #[serde(default)]
        transaction_data: Vec<String>,
    },
}

impl Entity for SessionRecord {
    const KIND: &'static str = "verification-session";
    fn id(&self) -> String {
        self.id.clone()
    }
    fn tags(&self) -> Tags {
        vec![]
    }
}

impl SessionRecord {
    pub fn new(question: Question, audience: String, via: Via, lifetime: Duration) -> Self {
        let now = now_seconds();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            created_at: now,
            expires_at: now + lifetime.as_secs(),
            question,
            nonce: random(),
            audience,
            via,
            state: SessionState::Requested,
        }
    }

    pub fn is_over(&self) -> bool {
        self.expires_at <= now_seconds()
    }

    pub fn session(&self) -> Session {
        let expired = match self.state {
            SessionState::Requested => self.is_over(),
            // Answered in time: only a check that was cut short, by a restart say, never ends
            SessionState::Checking => self.expires_at + CHECK_TIME <= now_seconds(),
            _ => false,
        };
        Session {
            id: self.id.clone(),
            connection_id: match &self.via {
                Via::DidComm { connection_id } => Some(connection_id.clone()),
                Via::OpenId { .. } => None,
            },
            created_at: self.created_at,
            expires_at: self.expires_at,
            state: if expired { SessionState::Expired } else { self.state.clone() },
        }
    }
}

/// 256 random bits, URL safe.
pub(crate) fn random() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    b64url_encode(bytes)
}

/// Text from a peer, for a person to read.
pub(crate) fn brief(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}

impl Inner {
    /// Use up a session for the answer that came in. Of several answers at once, one gets it.
    pub async fn take(&self, agent: &Agent, id: &str) -> Result<SessionRecord> {
        for _ in 0..MAX_ATTEMPTS {
            let mut stored: Stored<SessionRecord> =
                agent.storage().load(id).await?.ok_or_else(|| AgentError::NotFound(format!("verification session {id}")))?;
            if stored.value.state != SessionState::Requested {
                return Err(problem("this request was already answered"));
            }
            if stored.value.is_over() {
                return Err(problem("this request has expired"));
            }
            stored.value.state = SessionState::Checking;
            match agent.storage().commit(vec![stored.put()?]).await {
                Err(AgentError::Conflict) => continue,
                done => return done.map(|()| stored.value),
            }
        }
        Err(AgentError::Conflict)
    }

    pub async fn finish(&self, agent: &Agent, id: &str, state: SessionState) -> Result<Session> {
        let record = agent
            .storage()
            .update::<SessionRecord>(id, |record| {
                record.state = state.clone();
                if let Via::OpenId { encryption, .. } = &mut record.via {
                    *encryption = None;
                }
            })
            .await?;
        let session = record.session();
        // No one listening is fine
        let _ = self.events.send(session.clone());
        Ok(session)
    }

    /// Record what checking a taken session's answer came to.
    pub async fn settle(&self, agent: &Agent, id: &str, checked: Result<Vec<PresentedCredential>>) -> Result<Session> {
        let state = match checked {
            Ok(credentials) => SessionState::Verified { credentials },
            Err(error) => SessionState::Failed { reason: error.to_string() },
        };
        self.finish(agent, id, state).await
    }
}

impl Verifier {
    pub async fn session(&self, id: &str) -> Result<Session> {
        let stored: Option<Stored<SessionRecord>> = self.agent.storage().load(id).await?;
        stored.map(|s| s.value.session()).ok_or_else(|| AgentError::NotFound(format!("verification session {id}")))
    }

    /// The session once it is finished, or has expired.
    pub async fn finished(&self, id: &str) -> Result<Session> {
        // Before looking, so that nothing is missed in between
        let mut events = self.subscribe();
        loop {
            let session = self.session(id).await?;
            if session.is_finished() {
                return Ok(session);
            }
            let left = Duration::from_secs(session.expires_at.saturating_sub(now_seconds()).max(1));
            let ours = async {
                loop {
                    match events.recv().await {
                        Ok(changed) if changed.id != id => continue,
                        // Ours, or we missed some: look again
                        _ => return,
                    }
                }
            };
            let _ = tokio::time::timeout(left, ours).await;
        }
    }

    /// Forget a session, and with it the claims that were shown.
    pub async fn delete_session(&self, id: &str) -> Result<()> {
        let stored: Option<Stored<SessionRecord>> = self.agent.storage().load(id).await?;
        let stored = stored.ok_or_else(|| AgentError::NotFound(format!("verification session {id}")))?;
        self.agent.storage().commit(vec![stored.delete()]).await
    }

    /// Forget the sessions whose time was up this long ago, whatever became of them. Returns how many. Sessions hold
    /// what holders showed: call this regularly.
    pub async fn delete_expired(&self, ago: Duration) -> Result<usize> {
        let before = now_seconds().saturating_sub(ago.as_secs());
        let mut deleted = 0;
        for stored in self.agent.storage().select::<SessionRecord>(&vec![]).await? {
            if stored.value.expires_at <= before {
                match self.agent.storage().commit(vec![stored.delete()]).await {
                    Ok(()) => deleted += 1,
                    Err(AgentError::Conflict) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(deleted)
    }
}
