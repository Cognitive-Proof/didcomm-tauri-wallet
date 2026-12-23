//! Sessions: what is offered to one holder, once, and what became of it.

use std::time::Duration;

use owt_agent::error::problem;
use owt_agent::storage::{Entity, Stored, Tags, MAX_ATTEMPTS};
use owt_agent::{Agent, AgentError, Result};
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::now_seconds;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::credential::{Holder, Issuance, Issued};
use crate::openid::OpenIdSession;
use crate::{Inner, Issuer};

/// More than issuing takes, in seconds: key managers and DID documents are asked with time limits.
const ISSUE_TIME: u64 = 300;

/// A credential to issue: a [`CredentialKind`](crate::CredentialKind) and its claims, as its
/// [`Format`](crate::Format) says.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Order {
    pub kind: String,
    pub claims: Value,
}

impl Order {
    pub fn new(kind: impl Into<String>, claims: Value) -> Self {
        Self { kind: kind.into(), claims }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SessionState {
    /// The peer of a connection asks for this JSON-LD credential, which names a DID of theirs as its subject. For the
    /// service to answer: [`Issuer::offer_as_proposed`], or [`Issuer::withdraw`].
    Proposed { credential: Value },
    /// Waiting for the holder.
    Offered,
    /// The holder asked for it, and it is being made.
    Issuing,
    /// All that was offered was issued.
    Issued,
    /// And the holder's wallet says that it took it.
    Accepted,
    /// The holder didn't want it, or their wallet didn't take what was issued: then it is among [`Session::issuances`],
    /// and may be worth revoking.
    Declined { reason: String },
    /// Nothing more will be issued. A new try needs a new offer.
    Failed { reason: String },
    /// Nobody asked for it in time.
    Expired,
}

/// An offer and what became of it, as a service sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    /// The DIDComm connection it was made on. None: over OpenID4VCI.
    pub connection_id: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    /// The kinds of the credentials offered.
    pub kinds: Vec<String>,
    /// The [`Issuance`]s so far, by id.
    pub issuances: Vec<String>,
    #[serde(flatten)]
    pub state: SessionState,
}

impl Session {
    /// Whether everything was issued, or won't be.
    pub fn is_finished(&self) -> bool {
        !matches!(self.state, SessionState::Proposed { .. } | SessionState::Offered | SessionState::Issuing)
    }
}

/// An order in a session.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Line {
    /// Its claims are gone once it was issued.
    pub order: Order,
    /// Asked for: by one request only.
    pub taken: bool,
    /// The issued credential's, or that of the entries it is to have.
    pub issuance: Option<String>,
    pub issued: bool,
    /// Whether the wallet kept it, if it said so.
    pub kept: Option<bool>,
}

impl From<Order> for Line {
    fn from(order: Order) -> Self {
        Self { order, taken: false, issuance: None, issued: false, kept: None }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SessionRecord {
    pub id: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub lines: Vec<Line>,
    pub via: Via,
    pub state: SessionState,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Via {
    /// `nonce` is for the holder to sign.
    DidComm { connection_id: String, thread: String, nonce: String },
    OpenId(OpenIdSession),
}

impl Entity for SessionRecord {
    const KIND: &'static str = "issuance-session";
    fn id(&self) -> String {
        self.id.clone()
    }
    fn tags(&self) -> Tags {
        match &self.via {
            Via::DidComm { connection_id, thread, .. } => vec![("thread", format!("{connection_id} {thread}"))],
            Via::OpenId(openid) => openid.tags(),
        }
    }
}

impl SessionRecord {
    pub fn new(orders: Vec<Order>, via: Via, state: SessionState, lifetime: Duration) -> Self {
        let now = now_seconds();
        let lines = orders.into_iter().map(Line::from).collect();
        Self { id: uuid::Uuid::new_v4().to_string(), created_at: now, expires_at: now + lifetime.as_secs(), lines, via, state }
    }

    pub fn is_over(&self) -> bool {
        self.expires_at <= now_seconds()
    }

    pub fn session(&self) -> Session {
        let expired = match self.state {
            SessionState::Proposed { .. } | SessionState::Offered => self.is_over(),
            // Asked for in time: only what was cut short, by a restart say, never ends
            SessionState::Issuing => self.expires_at + ISSUE_TIME <= now_seconds(),
            _ => false,
        };
        Session {
            id: self.id.clone(),
            connection_id: match &self.via {
                Via::DidComm { connection_id, .. } => Some(connection_id.clone()),
                Via::OpenId(_) => None,
            },
            created_at: self.created_at,
            expires_at: self.expires_at,
            kinds: self.lines.iter().map(|line| line.order.kind.clone()).collect(),
            issuances: self.lines.iter().filter(|line| line.issued).filter_map(|line| line.issuance.clone()).collect(),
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
    /// Change a session, if `change` allows it as the session is then. Tells who listens when its state changed.
    pub async fn change<T>(&self, agent: &Agent, id: &str, change: impl Fn(&mut SessionRecord) -> Result<T>) -> Result<(SessionRecord, T)> {
        for _ in 0..MAX_ATTEMPTS {
            let mut stored: Stored<SessionRecord> =
                agent.storage().load(id).await?.ok_or_else(|| AgentError::NotFound(format!("issuance session {id}")))?;
            let before = stored.value.state.clone();
            let result = change(&mut stored.value)?;
            match agent.storage().commit(vec![stored.put()?]).await {
                Err(AgentError::Conflict) => continue,
                done => done?,
            }
            if stored.value.state != before {
                // No one listening is fine
                let _ = self.events.send(stored.value.session());
            }
            return Ok((stored.value, result));
        }
        Err(AgentError::Conflict)
    }

    /// Take a line of a session for the request that came in. Of several requests at once, one gets it.
    pub async fn take(&self, agent: &Agent, id: &str, line: usize) -> Result<SessionRecord> {
        let take = |record: &mut SessionRecord| {
            if record.lines[line].taken || !matches!(record.state, SessionState::Offered | SessionState::Issuing) {
                return Err(problem("this credential was already asked for, or is no longer offered"));
            }
            if record.is_over() {
                return Err(problem("this offer has expired"));
            }
            record.lines[line].taken = true;
            record.state = SessionState::Issuing;
            Ok(())
        };
        Ok(self.change(agent, id, take).await?.0)
    }

    /// Record that a taken line was issued.
    pub async fn issued(&self, agent: &Agent, id: &str, line: usize, issuance: &Issuance) -> Result<()> {
        let issued = |record: &mut SessionRecord| {
            let line = &mut record.lines[line];
            line.order.claims = Value::Null;
            line.issuance = Some(issuance.id.clone());
            line.issued = true;
            if record.lines.iter().all(|line| line.issued) {
                record.state = SessionState::Issued;
            } else if record.lines.iter().all(|line| line.issued || !line.taken) {
                record.state = SessionState::Offered;
            }
            Ok(())
        };
        self.change(agent, id, issued).await.map(drop)
    }

    /// Issue a taken line of a session to `holder`.
    pub async fn issue_line(&self, agent: &Agent, record: &SessionRecord, line: usize, holder: &Holder) -> Result<Issued> {
        let order = &record.lines[line].order;
        let issued = self.issue(agent, self.kind(&order.kind)?, &order.claims, Some(holder)).await?;
        self.issued(agent, &record.id, line, &issued.issuance).await?;
        Ok(issued)
    }

    pub async fn end(&self, agent: &Agent, id: &str, state: SessionState) -> Result<Session> {
        let end = |record: &mut SessionRecord| {
            record.state = state.clone();
            for line in &mut record.lines {
                line.order.claims = Value::Null;
            }
            Ok(())
        };
        Ok(self.change(agent, id, end).await?.0.session())
    }
}

impl Issuer {
    pub async fn session(&self, id: &str) -> Result<Session> {
        let stored: Option<Stored<SessionRecord>> = self.agent.storage().load(id).await?;
        stored.map(|s| s.value.session()).ok_or_else(|| AgentError::NotFound(format!("issuance session {id}")))
    }

    /// The session once everything was issued, or won't be. A wallet may still say whether it took it.
    pub async fn finished(&self, id: &str) -> Result<Session> {
        self.once(id, Session::is_finished).await
    }

    /// The session once `done` says so, or it has expired.
    pub async fn once(&self, id: &str, done: impl Fn(&Session) -> bool) -> Result<Session> {
        // Before looking, so that nothing is missed in between
        let mut events = self.subscribe();
        loop {
            let session = self.session(id).await?;
            if done(&session) || session.state == SessionState::Expired {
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

    /// Forget the sessions and sign-ins whose time was up this long ago, whatever became of them. Returns how many.
    /// Issuances stay. Call this regularly: anyone can begin a sign-in.
    pub async fn delete_expired(&self, ago: Duration) -> Result<usize> {
        let before = now_seconds().saturating_sub(ago.as_secs());
        let storage = self.agent.storage();
        let sessions = storage.select::<SessionRecord>(&vec![]).await?;
        let sign_ins = storage.select::<crate::openid::SignInRecord>(&vec![]).await?;
        let sessions = sessions.iter().filter(|s| s.value.expires_at <= before).map(Stored::delete);
        let sign_ins = sign_ins.iter().filter(|s| s.value.expires_at <= before).map(Stored::delete);
        let mut deleted = 0;
        for delete in sessions.chain(sign_ins) {
            match storage.commit(vec![delete]).await {
                Ok(()) => deleted += 1,
                Err(AgentError::Conflict) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(deleted)
    }
}
