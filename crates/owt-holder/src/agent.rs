//! The wallet agent: [`owt_agent::Agent`] over the encrypted wallet, with what a holder does on top.

use std::collections::HashSet;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

use async_trait::async_trait;
use owt_agent::hooks::{Hooks, SocketUse};
pub use owt_agent::OutOfBandInvitation;
use owt_agent::{BasicMessageRecord, Connection, Invitation};
use owt_didcomm::did::peer::peer4_short_form;
use owt_didcomm::Message;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::broadcast;

use crate::error::{AgentError, Result};
use crate::protocols::*;
use crate::storage::WalletStorage;
use crate::store::Store;
use crate::vault::{SlotKind, Unlock};

#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Where to keep the wallet, encrypted. None keeps it in memory.
    pub data_file: Option<PathBuf>,
    /// How to open (or create) the wallet file. None: the OS keychain.
    pub unlock: Option<Unlock>,
    /// The URL peers send messages to. None: set by `start_http_inbound`, or no endpoint (messages to us then
    /// need a mediator or return routing).
    pub endpoint: Option<String>,
    /// The base of invitation URLs we make (`<base>?_oob=…`).
    pub invitation_base_url: String,
    /// Published hosts served on this machine instead (local runs).
    pub hosts: crate::web::Hosts,
    /// CAs (PEM) to trust for https besides the public ones, for tests against services with certificates of their own.
    /// The app doesn't set it.
    pub test_roots: Vec<String>,
    /// Who vouches for this app towards issuers that take genuine wallets only.
    pub attester: crate::oid4vci::AttestedBy,
    /// The device's secure hardware, to keep the keys of credentials in ([`crate::chip`]). None: they are in the wallet file.
    pub chip: Option<Arc<dyn crate::chip::KeyChip>>,
    /// The transactions this app can ask the person about, and shows them all of ([`crate::OpenIdRequest::transactions`]):
    /// payments, say. Requests with others are refused; so with none, all are.
    pub transaction_types: Vec<owt_vc::transaction::TransactionType>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self { data_file: None, unlock: None, endpoint: None, invitation_base_url: "https://owt.invalid/".into(), hosts: Default::default(), test_roots: vec![], attester: Default::default(), chip: None, transaction_types: vec![] }
    }
}

/// What the agent tells the app: the framework's events, and the wallet's own.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AgentEvent {
    ConnectionCreated { connection: Connection },
    ConnectionUpdated { connection: Connection },
    BasicMessageReceived { message: BasicMessageRecord },
    TrustPingReceived { connection_id: String, id: String },
    TrustPingResponseReceived { connection_id: String, thid: String },
    FeaturesDisclosed { connection_id: String, disclosures: Value },
    ProblemReport { connection_id: Option<String>, body: Value },
    MediationGranted { routing_did: String },
    /// We moved a connection to a new DID of ours (`from_prior`).
    DidRotated { connection_id: String, from: String, to: String },
    ConnectionDeleted { connection_id: String },
    /// A credential offer waits for `accept_credential_offer` or `decline_credential_offer`.
    CredentialOffered { exchange: crate::store::CredentialExchange },
    CredentialExchangeUpdated { exchange: crate::store::CredentialExchange },
    CredentialReceived { credential: crate::credentials::CredentialSummary },
    /// A held credential's status changed (it was revoked, suspended, or valid again).
    CredentialStatusChanged { credential: crate::credentials::CredentialSummary },
    /// What trust registries say about a held credential's issuer changed (see [`crate::trqp`]).
    CredentialIssuerChecked { credential: crate::credentials::CredentialSummary },
    /// An OpenID4VCI offer came in or changed (as [`crate::oid4vci::OpenIdOffer::public`] shows it).
    OpenIdOfferUpdated { offer: Value },
    /// An OpenID4VP request came in or changed (as [`crate::oid4vp::OpenIdRequest::public`] shows it).
    OpenIdRequestUpdated { request: Value, can_answer: bool },
    /// A proof request waits for `accept_proof_request` or `decline_proof_request`; `can_answer` says whether the
    /// wallet holds what it asks for.
    ProofRequested { exchange: crate::store::ProofExchange, can_answer: bool },
    ProofExchangeUpdated { exchange: crate::store::ProofExchange },
    /// A CAWG certificate enrollment changed (as [`crate::cawg::Enrollment::public`] shows it).
    EnrollmentUpdated { enrollment: Value },
    /// A CAWG sign-off changed (as [`crate::signoff::Signoff::public`] shows it): a request to approve, or progress.
    SignoffUpdated { signoff: Value },
    /// A delegation we granted changed: a notice of an asset signed under it, or a revocation.
    GrantUpdated { grant: Value },
    /// An agent asks to act for the person, or something about the agents changed (see [`crate::agents`]).
    AgentsUpdated { asking: bool },
    /// Messages a mediator delivered (picked up or live).
    MessagesDelivered { count: usize },
    TransportClosed { uri: String },
    Unhandled { connection_id: Option<String>, message: Value },
    Error { error: String },
}

impl From<owt_agent::AgentEvent> for AgentEvent {
    fn from(event: owt_agent::AgentEvent) -> Self {
        use owt_agent::AgentEvent as E;
        match event {
            E::ConnectionCreated { connection } => Self::ConnectionCreated { connection },
            E::ConnectionUpdated { connection } => Self::ConnectionUpdated { connection },
            E::BasicMessageReceived { message } => Self::BasicMessageReceived { message },
            E::TrustPingReceived { connection_id, id } => Self::TrustPingReceived { connection_id, id },
            E::TrustPingResponseReceived { connection_id, thid } => Self::TrustPingResponseReceived { connection_id, thid },
            E::FeaturesDisclosed { connection_id, disclosures } => Self::FeaturesDisclosed { connection_id, disclosures },
            E::ProblemReport { connection_id, body } => Self::ProblemReport { connection_id, body },
            E::DidRotated { connection_id, from, to } => Self::DidRotated { connection_id, from, to },
            E::ConnectionDeleted { connection_id } => Self::ConnectionDeleted { connection_id },
            E::TransportClosed { uri } => Self::TransportClosed { uri },
            E::Unhandled { connection_id, message } => Self::Unhandled { connection_id, message },
            E::Error { error } => Self::Error { error },
        }
    }
}

pub(crate) struct Inner {
    pub(crate) base: owt_agent::Agent,
    store: Arc<Mutex<Store>>,
    events: broadcast::Sender<AgentEvent>,
    /// Whether a task is reopening live delivery.
    pub(crate) reconnecting: std::sync::atomic::AtomicBool,
    /// Credential status lists fetched lately.
    pub(crate) status_lists: crate::status::StatusListCache,
    /// Connections whose messages go only over the peer's WebSocket, which must stay open (CAWG enrollments).
    pub(crate) websocket_only: Mutex<HashSet<String>>,
    /// Held while asking an issuer for deferred credentials.
    pub(crate) collecting: tokio::sync::Mutex<()>,
    pub(crate) attester: crate::oid4vci::AttestedBy,
    pub(crate) chip: Option<Arc<dyn crate::chip::KeyChip>>,
    pub(crate) transaction_types: Vec<owt_vc::transaction::TransactionType>,
}

/// Dereferences to the framework's agent. Where both have a method (`connections`, `subscribe`), the wallet's is the
/// one called: it reads the open wallet, so it needs no `await`.
#[derive(Clone)]
pub struct Agent {
    pub(crate) inner: Arc<Inner>,
}

impl Deref for Agent {
    type Target = owt_agent::Agent;
    fn deref(&self) -> &owt_agent::Agent {
        &self.inner.base
    }
}

/// The wallet agent, for what the framework's agent holds (hooks and protocols): weak, as the wallet agent holds that.
#[derive(Clone, Default)]
pub(crate) struct Link(Arc<OnceLock<Weak<Inner>>>);

impl Link {
    pub fn agent(&self) -> Option<Agent> {
        Some(Agent { inner: self.0.get()?.upgrade()? })
    }
}

impl Agent {
    pub fn open(config: AgentConfig) -> Result<Self> {
        let store = match &config.data_file {
            Some(path) => Store::open(path, &config.unlock.clone().unwrap_or_else(Unlock::os_keychain))?,
            None => Store::in_memory(),
        };
        let store = Arc::new(Mutex::new(store));
        let link = Link::default();
        let base = owt_agent::Agent::new(owt_agent::AgentConfig {
            storage: Arc::new(WalletStorage::new(store.clone())),
            hooks: Arc::new(WalletHooks(link.clone())),
            endpoint: config.endpoint,
            invitation_base_url: config.invitation_base_url,
            hosts: config.hosts,
            test_roots: config.test_roots,
            ..Default::default()
        })?;
        for protocol in crate::wallet::protocols(&link) {
            base.register(protocol);
        }
        let inner = Arc::new(Inner {
            base,
            store,
            events: broadcast::channel(256).0,
            reconnecting: Default::default(),
            status_lists: Default::default(),
            websocket_only: Default::default(),
            collecting: Default::default(),
            attester: config.attester,
            chip: config.chip,
            transaction_types: config.transaction_types,
        });
        let _ = link.0.set(Arc::downgrade(&inner));
        let agent = Self { inner };
        agent.find_lost_keys()?;
        Ok(agent)
    }

    /// The ways the wallet file opens: the keychain, a passphrase, or both (none for a wallet in memory).
    pub fn unlock_methods(&self) -> Vec<SlotKind> {
        self.store().unlock_methods()
    }

    /// Lets `unlock` open the wallet too. With a passphrase this sets or changes it; with a key store (the OS
    /// keychain) it puts the wallet key there.
    pub fn add_unlock(&self, unlock: &Unlock) -> Result<()> {
        self.store().add_unlock(unlock)
    }

    /// Stops `kind` from opening the wallet: the other way must remain.
    pub fn remove_unlock(&self, kind: SlotKind) -> Result<()> {
        self.store().remove_unlock(kind)
    }

    /// Whether opening found a plaintext wallet from an earlier version and encrypted it.
    pub fn migrated_from_plaintext(&self) -> bool {
        self.store().migrated_from_plaintext()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AgentEvent> {
        self.inner.events.subscribe()
    }

    pub(crate) fn emit(&self, event: AgentEvent) {
        tracing::debug!(?event, "wallet event");
        let _ = self.inner.events.send(event);
    }

    pub(crate) fn store(&self) -> MutexGuard<'_, Store> {
        self.inner.store.lock().expect("store lock poisoned")
    }

    pub fn connections(&self) -> Vec<Connection> {
        self.store().data.connections.clone()
    }

    pub fn connection(&self, id: &str) -> Result<Connection> {
        self.store().connection(id).cloned()
    }

    pub fn basic_messages(&self, connection_id: Option<&str>) -> Vec<BasicMessageRecord> {
        self.store()
            .data
            .basic_messages
            .iter()
            .filter(|m| connection_id.is_none_or(|id| m.connection_id == id))
            .cloned()
            .collect()
    }

    pub fn invitations(&self) -> Vec<Invitation> {
        self.store().data.invitations.clone()
    }

    /// Accept an out-of-band 2.0 invitation (URL or JSON) to connect.
    pub async fn accept_invitation(&self, invitation: &str) -> Result<Connection> {
        // Connecting would use up the CA's single-use invitation
        let goal_code = OutOfBandInvitation::parse(invitation)?.goal_code;
        if goal_code.as_deref() == Some(crate::cawg::GOAL_CODE) {
            return Err(AgentError::Invitation("this is a CA's certificate enrollment invitation: enroll with it (Certificates) instead".into()));
        }
        if matches!(goal_code.as_deref(), Some(crate::signoff::GOAL_SIGNOFF | crate::signoff::GOAL_DELEGATE)) {
            return Err(AgentError::Invitation("this is a CAWG sign-off invitation: open it as a sign-off request instead".into()));
        }
        self.inner.base.accept_invitation(invitation).await
    }

    /// The short form of a did:peer:4, for display.
    pub fn short_did(did: &str) -> String {
        peer4_short_form(did).unwrap_or_else(|| did.to_string())
    }
}

/// How a wallet is reached: through its mediator, if it has one.
struct WalletHooks(Link);

#[async_trait]
impl Hooks for WalletHooks {
    fn event(&self, event: &owt_agent::AgentEvent) {
        if let Some(agent) = self.0.agent() {
            let _ = agent.inner.events.send(event.clone().into());
        }
    }

    fn service(&self) -> Option<String> {
        self.0.agent()?.mediation().map(|m| m.routing_did)
    }

    async fn did_created(&self, did: &str) -> Result<()> {
        match self.0.agent().filter(|agent| agent.mediation().is_some()) {
            Some(agent) => agent.mediator_keylist_add(did).await,
            None => Ok(()),
        }
    }

    async fn did_released(&self, did: &str) -> Result<()> {
        match self.0.agent() {
            Some(agent) => agent.release_did(did).await,
            None => Ok(()),
        }
    }

    fn websocket_only(&self, connection_id: &str) -> bool {
        self.0.agent().is_some_and(|agent| agent.websocket_only(connection_id))
    }

    /// Pickup goes over the live delivery socket while there is one.
    fn socket_use(&self, message: &Message) -> SocketUse {
        match message.type_.as_str() {
            PICKUP_STATUS_REQUEST | PICKUP_DELIVERY_REQUEST | PICKUP_MESSAGES_RECEIVED | PICKUP_LIVE_DELIVERY_CHANGE => {
                if message.body.get("socket_nonce").is_some() { SocketUse::Only } else { SocketUse::IfOpen }
            }
            _ => SocketUse::Never,
        }
    }

    fn replies_wait_at(&self, connection_id: &str) -> Option<String> {
        self.0.agent()?.polled_mediator_for(connection_id)
    }

    async fn fetch(&self, mediator: &str) -> Result<()> {
        match self.0.agent() {
            Some(agent) => agent.pickup_from(mediator).await.map(drop),
            None => Ok(()),
        }
    }

    fn socket_closed(&self, uri: &str) {
        if let Some(agent) = self.0.agent() {
            agent.enrollment_socket_closed(uri);
            agent.restart_live_delivery();
        }
    }

    fn connection_socket_lost(&self, connection_id: &str, uri: &str) {
        if let Some(agent) = self.0.agent().filter(|a| a.mediation().is_some_and(|m| m.connection_id == connection_id)) {
            agent.restart_live_delivery();
            agent.inner.base.emit(owt_agent::AgentEvent::TransportClosed { uri: uri.to_string() });
        }
    }
}
