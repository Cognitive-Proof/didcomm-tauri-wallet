//! The verifier's side: ask a holder for credentials, and check what comes back.
//!
//! - Over DIDComm, on an [`Agent`]'s connections: Present Proof 2.0, with DCQL for SD-JWT VCs and with DIF Presentation
//!   Exchange for JSON-LD credentials ([`Verifier::request_by_didcomm`])
//! - Over OpenID4VP 1.0, by a link or QR code: signed request objects, answered by `direct_post` or `direct_post.jwt`,
//!   with DCQL for SD-JWT VCs and mdocs ([`Verifier::request_by_openid`])
//!
//! Either way a request is a [`Session`]. It has a nonce of its own, expires, and takes one answer, good or bad. An answer
//! to it that is genuine gives [`PresentedCredential`]s: what was disclosed and by which issuer, and apart from that
//! whether the credential was revoked and whether the issuer is trusted. The service decides what to accept.
//!
//! JSON-LD contexts are never fetched: a service knows which credentials it asks for, and gives the contexts of those
//! that need more than the bundled ones ([`VerifierConfig::contexts`]). DID documents and status lists are, from where
//! credentials say, through [`owt_agent::web::Web`]: over https, and not from our own network.

mod check;
pub mod openid;
mod present_proof;
mod result;
mod session;
mod status;

use std::sync::Arc;
use std::time::Duration;

use owt_agent::{Agent, Result};
use owt_vc::jsonld::StaticLoader;
use tokio::sync::broadcast;

pub use openid::{OpenIdConfig, OpenIdOptions, OpenIdRequest, ResponseMode};
pub use result::{CredentialStatus, IssuerTrust, PresentedCredential, TrustedIssuer};
pub use session::{Question, Session, SessionState};
pub use status::credential_status;

#[derive(Clone)]
pub struct VerifierConfig {
    /// Issuers to report as trusted. None: every credential is reported as from an issuer that isn't.
    pub trusted_issuers: Vec<TrustedIssuer>,
    /// The JSON-LD contexts of the credentials we ask for.
    pub contexts: StaticLoader,
    /// How long a holder has to answer.
    pub lifetime: Duration,
    /// For [`Verifier::request_by_openid`].
    pub openid: Option<OpenIdConfig>,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self { trusted_issuers: vec![], contexts: StaticLoader::bundled(), lifetime: Duration::from_secs(10 * 60), openid: None }
    }
}

pub(crate) struct Inner {
    config: VerifierConfig,
    lists: status::Lists,
    events: broadcast::Sender<Session>,
}

#[derive(Clone)]
pub struct Verifier {
    agent: Agent,
    inner: Arc<Inner>,
}

impl Verifier {
    /// A verifier on `agent`: it keeps its sessions in the agent's storage, and takes the Present Proof messages of the
    /// agent's connections.
    pub fn new(agent: &Agent, config: VerifierConfig) -> Result<Self> {
        let inner = Arc::new(Inner { config, lists: Default::default(), events: broadcast::channel(256).0 });
        agent.register(Arc::new(present_proof::PresentProof(inner.clone())));
        Ok(Self { agent: agent.clone(), inner })
    }

    /// Hears of each session when it is finished, but for those that expire.
    pub fn subscribe(&self) -> broadcast::Receiver<Session> {
        self.inner.events.subscribe()
    }

    /// Read status lists anew, instead of those kept for as long as their issuers allow.
    pub fn forget_status_lists(&self) {
        self.inner.lists.clear();
    }
}
