//! The issuer's side: issue credentials, and revoke them.
//!
//! - Over DIDComm, on an [`Agent`]'s connections: Issue Credential 2.0, for SD-JWT VCs and JSON-LD credentials
//!   ([`Issuer::offer_by_didcomm`])
//! - Over OpenID4VCI 1.0, by a link or QR code: for SD-JWT VCs, JSON-LD credentials and mdocs, with a pre-authorized code
//!   (and a transaction code) or after the user signs in ([`Issuer::offer_by_openid`]), at once or later, one or several
//!   copies ([`openid`])
//! - Directly, to a holder's key or to nobody's: these, and W3C credentials as `vc+jwt` ([`Issuer::issue`])
//!
//! What can be issued is set up front, as [`CredentialKind`]s: the format, who signs, and whether it can be revoked. A
//! [`Signer`] is a name (a DID, or an X.509 certificate) and a key that a [`KeyManager`] keeps, which may be elsewhere.
//!
//! Each issued credential is an [`Issuance`]. A revocable one has an entry in a status list, or in two, given out in an
//! order that says nothing about when it was issued. [`Issuer::set_status`] changes its status and publishes the list
//! before it returns. Revoked is final: it can't be undone, nor can a list be published that would. Call
//! [`Issuer::refresh_lists`] regularly, at least a few times within a list's validity: it signs lists anew before they
//! expire, and publishes what couldn't be earlier.
//!
//! What is not kept: the credentials, and the claims once a credential was issued. Only its hash is. The keys for nonces and
//! for encrypted requests are in the agent's storage, and not with the [`KeyManager`].

mod credential;
mod issue_credential;
mod keys;
mod kinds;
pub mod lists;
pub mod openid;
mod session;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use owt_agent::error::problem;
use owt_agent::{Agent, AgentError, Result};
use owt_didcomm::PublicKey;
use owt_vc::jsonld::StaticLoader;
use tokio::sync::broadcast;

pub use credential::{Holder, Issuance, Issued, State};
pub use keys::{KeyManager, LocalKeys, Signer};
pub use kinds::{CredentialKind, Disclosable, Format, StatusPolicy};
pub use lists::{ListConfig, ListPublisher};
pub use openid::{Attester, Client, OpenIdConfig, OpenIdOffer, OpenIdOptions, SignIn};
pub use session::{Order, Session, SessionState};

pub struct IssuerConfig {
    pub keys: Arc<dyn KeyManager>,
    /// What we issue.
    pub kinds: Vec<CredentialKind>,
    /// Signers that issue no more, but have status lists to keep.
    pub retired: Vec<Signer>,
    /// The JSON-LD contexts of the credentials we issue: none is fetched.
    pub contexts: StaticLoader,
    /// For credentials that can be revoked.
    pub lists: Option<ListConfig>,
    /// How long an offer stands.
    pub lifetime: Duration,
    /// For [`Issuer::offer_by_openid`].
    pub openid: Option<OpenIdConfig>,
}

impl IssuerConfig {
    pub fn new(keys: impl KeyManager + 'static, kinds: Vec<CredentialKind>) -> Self {
        let contexts = StaticLoader::bundled();
        Self { keys: Arc::new(keys), kinds, retired: vec![], contexts, lists: None, lifetime: Duration::from_secs(10 * 60), openid: None }
    }
}

pub(crate) struct Inner {
    config: IssuerConfig,
    /// The public keys of our signers, by the key manager's names.
    publics: HashMap<String, PublicKey>,
    /// When a DID document last had our key, by its DID URL.
    confirmed: Mutex<HashMap<String, Instant>>,
    lists: Option<lists::Lists>,
    nonces: openid::Nonces,
    request_key: openid::RequestKey,
    events: broadcast::Sender<Session>,
}

#[derive(Clone)]
pub struct Issuer {
    agent: Agent,
    inner: Arc<Inner>,
}

impl Issuer {
    /// An issuer on `agent`: it keeps its records in the agent's storage, and takes the Issue Credential messages of the
    /// agent's connections. Fails if the keys, certificates and kinds don't fit each other.
    pub async fn new(agent: &Agent, config: IssuerConfig) -> Result<Self> {
        let mut publics = HashMap::new();
        for signer in config.kinds.iter().map(|kind| &kind.signer).chain(&config.retired) {
            let public = config.keys.public(&signer.key).await?;
            signer.check(&public)?;
            publics.insert(signer.key.clone(), public);
        }
        kinds::check(&config, &publics)?;
        let lists = config.lists.as_ref().map(|lists| lists::Lists::new(agent, lists)).transpose()?;
        let nonces = openid::Nonces::load(agent).await?;
        let request_key = openid::RequestKey::load(agent).await?;
        let inner = Arc::new(Inner { config, publics, confirmed: Default::default(), lists, nonces, request_key, events: broadcast::channel(256).0 });
        let issuer = Self { agent: agent.clone(), inner };
        agent.register(Arc::new(issue_credential::IssueCredential(issuer.inner.clone())));
        Ok(issuer)
    }

    /// Hears of each session when its state changes, but for those that expire.
    pub fn subscribe(&self) -> broadcast::Receiver<Session> {
        self.inner.events.subscribe()
    }
}

impl Inner {
    fn kind(&self, id: &str) -> Result<&CredentialKind> {
        self.config.kinds.iter().find(|kind| kind.id == id).ok_or_else(|| problem(format!("we issue no '{id}'")))
    }
}

pub(crate) fn invalid(error: owt_vc::Error) -> AgentError {
    problem(error.to_string())
}

/// What is wrong with us, not with what a peer sent: peers aren't told more than that.
pub(crate) fn fault(what: impl Into<String>) -> AgentError {
    AgentError::Io(std::io::Error::other(what.into()))
}

pub(crate) fn is_fault(error: &AgentError) -> bool {
    !matches!(error, AgentError::Protocol(_) | AgentError::DidComm(_) | AgentError::NotFound(_))
}
