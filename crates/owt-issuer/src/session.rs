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

use crate::credential::{Holder, Issued};
use crate::openid::OpenIdSession;
use crate::{Inner, Issuer};

/// More than issuing takes, in seconds: key managers and DID documents are asked with time limits.
const ISSUE_TIME: u64 = 300;

/// A credential to issue: a [`CredentialKind`](crate::CredentialKind) and its claims, as its
/// [`Format`](crate::Format) says.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Order {
    pub kind: String,
    /// None: to come, by [`Issuer::provide`].
    pub claims: Option<Value>,
}

impl Order {
    pub fn new(kind: impl Into<String>, claims: Value) -> Self {
        Self { kind: kind.into(), claims: Some(claims) }
    }

    /// For a credential whose claims aren't known yet: someone has to look into it first, say. Over OpenID4VCI only, where
    /// the wallet can come back for it.
    pub fn later(kind: impl Into<String>) -> Self {
        Self { kind: kind.into(), claims: None }
    }

    pub(crate) fn given(&self) -> Result<&Value> {
        self.claims.as_ref().ok_or_else(|| problem(format!("there are no claims for '{}' yet", self.kind)))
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
    /// The holder asked for something whose claims are to come ([`Order::later`]), and comes back for it: the service is to
    /// [`Issuer::provide`] them, or to [`Issuer::withdraw`]. It stays so until the wallet has got it.
    Deferred,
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
    /// Until when the holder can get what is offered. It moves when their wallet redeems an OpenID4VCI offer.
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
        !matches!(self.state, SessionState::Proposed { .. } | SessionState::Offered | SessionState::Issuing | SessionState::Deferred)
    }
}

/// An order in a session.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Line {
    /// Its claims are gone once it was issued.
    pub order: Order,
    /// Asked for, and issued or being made: for one request only.
    pub taken: bool,
    /// Asked for before there were claims, and not issued yet.
    pub deferred: Option<Deferred>,
    /// Those of the issued copies, or that of the entries it is to have.
    pub issuances: Vec<String>,
    pub issued: bool,
    /// Whether the wallet kept it, if it said so.
    pub kept: Option<bool>,
    /// The issued copies, for a wallet that asks again. Only if `OpenIdConfig::repeat` says so.
    #[serde(default)]
    pub handed_over: Vec<HandedOver>,
}

/// A credential that a wallet got.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct HandedOver {
    /// The thumbprint of the holder's key.
    pub key: String,
    pub credential: Value,
}

/// What a wallet waits for.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Deferred {
    /// What the wallet asks by.
    pub transaction: String,
    pub holders: Vec<Holder>,
}

/// What a request for a credential got.
pub(crate) enum Taken {
    /// The credential, for the request to issue.
    Now,
    /// A transaction, to ask again by.
    Later(String),
}

impl From<Order> for Line {
    fn from(order: Order) -> Self {
        Self { order, taken: false, deferred: None, issuances: vec![], issued: false, kept: None, handed_over: vec![] }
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

    /// The state that follows from the lines, while the session stands.
    pub fn settle(&mut self) {
        if !matches!(self.state, SessionState::Offered | SessionState::Issuing | SessionState::Deferred) {
            return;
        }
        self.state = if self.lines.iter().all(|line| line.issued) {
            SessionState::Issued
        } else if self.lines.iter().any(|line| line.taken && !line.issued) {
            SessionState::Issuing
        } else if self.lines.iter().any(|line| line.deferred.is_some()) {
            SessionState::Deferred
        } else {
            SessionState::Offered
        };
    }

    /// Once nothing more will be issued.
    pub fn forget_claims(&mut self) {
        for line in &mut self.lines {
            line.order.claims = None;
            line.handed_over.clear();
        }
    }

    fn stands(&self) -> Result<()> {
        match &self.state {
            _ if self.is_over() => Err(problem("this offer has expired")),
            SessionState::Offered | SessionState::Issuing | SessionState::Deferred => Ok(()),
            SessionState::Failed { reason } => Err(problem(format!("this is no longer offered: {reason}"))),
            _ => Err(problem("this was already asked for, or is no longer offered")),
        }
    }

    pub fn session(&self) -> Session {
        let expired = match self.state {
            SessionState::Proposed { .. } | SessionState::Offered | SessionState::Deferred => self.is_over(),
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
            issuances: self.lines.iter().filter(|line| line.issued).flat_map(|line| line.issuances.clone()).collect(),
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

    /// Take a line of a session for the request that came in, for `holders`. Of several requests at once, one gets it.
    pub async fn take(&self, agent: &Agent, id: &str, line: usize, holders: &[Holder]) -> Result<(SessionRecord, Taken)> {
        let take = |record: &mut SessionRecord| {
            record.stands()?;
            let line = &mut record.lines[line];
            if line.taken || line.deferred.is_some() {
                return Err(problem("this credential was already asked for"));
            }
            let taken = if line.order.claims.is_some() {
                line.taken = true;
                Taken::Now
            } else {
                let transaction = random();
                line.deferred = Some(Deferred { transaction: transaction.clone(), holders: holders.to_vec() });
                Taken::Later(transaction)
            };
            record.settle();
            Ok(taken)
        };
        self.change(agent, id, take).await
    }

    /// Take a deferred line, and for whom it is, if its claims came.
    pub async fn collect(&self, agent: &Agent, id: &str, line: usize) -> Result<Option<(SessionRecord, Vec<Holder>)>> {
        let collect = |record: &mut SessionRecord| {
            record.stands()?;
            let line = &mut record.lines[line];
            let deferred = line.deferred.as_ref().filter(|_| !line.taken).ok_or_else(|| problem("this credential is being handed over"))?;
            if line.order.claims.is_none() {
                return Ok(None);
            }
            let holders = deferred.holders.clone();
            line.taken = true;
            record.settle();
            Ok(Some(holders))
        };
        let (record, holders) = self.change(agent, id, collect).await?;
        Ok(holders.map(|holders| (record, holders)))
    }

    /// Record that a taken line was issued.
    pub async fn issued(&self, agent: &Agent, id: &str, line: usize, issuances: Vec<String>) -> Result<()> {
        let issued = |record: &mut SessionRecord| {
            let line = &mut record.lines[line];
            line.order.claims = None;
            line.deferred = None;
            line.issuances = issuances.clone();
            line.issued = true;
            record.settle();
            Ok(())
        };
        self.change(agent, id, issued).await.map(drop)
    }

    /// Issue a taken line of a session: a copy to each of `holders`.
    pub async fn issue_line(&self, agent: &Agent, record: &SessionRecord, line: usize, holders: &[Holder]) -> Result<Vec<Issued>> {
        let order = &record.lines[line].order;
        let holders: Vec<Option<&Holder>> = holders.iter().map(Some).collect();
        let issued = self.issue(agent, self.kind(&order.kind)?, order.given()?, &holders).await?;
        self.issued(agent, &record.id, line, issued.iter().map(|issued| issued.issuance.id.clone()).collect()).await?;
        Ok(issued)
    }

    pub async fn end(&self, agent: &Agent, id: &str, state: SessionState) -> Result<Session> {
        let end = |record: &mut SessionRecord| {
            record.state = state.clone();
            record.forget_claims();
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

    /// The claims for an [`Order::later`]. A wallet that waits gets the credential when it asks next; one that didn't ask yet
    /// gets it at once. Can't be changed afterwards.
    pub async fn provide(&self, id: &str, kind: &str, claims: Value) -> Result<Session> {
        let ours = self.inner.kind(kind)?;
        let provide = |record: &mut SessionRecord| {
            record.stands()?;
            let line = record.lines.iter_mut().find(|line| line.order.kind == kind).ok_or_else(|| problem(format!("'{kind}' is not offered here")))?;
            if line.issued || line.order.claims.is_some() {
                return Err(problem(format!("there are claims for '{kind}' already")));
            }
            match &line.deferred {
                None => self.inner.check_claims(ours, &claims)?,
                Some(Deferred { holders, .. }) => holders.iter().try_for_each(|holder| self.inner.check_claims_for(ours, &claims, Some(holder)))?,
            }
            line.order.claims = Some(claims.clone());
            Ok(())
        };
        Ok(self.inner.change(&self.agent, id, provide).await?.0.session())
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
        crate::openid::forget_used(&self.agent).await?;
        Ok(deleted)
    }
}
