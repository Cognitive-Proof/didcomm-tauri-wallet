//! Who asks for a sign-off. A requester writes from a pairwise did:peer and says in its `request` which did:web it is,
//! which anyone could say. So it signs the request with a key of that did:web, in a `requester-proof` attachment, and the
//! wallet checks that against the document its host publishes. A request without that is refused.

use owt_didcomm::Message;
use serde::{Deserialize, Serialize};

use crate::agent::Agent;
use crate::exchange::shown_host;
use crate::signoff::PIURI;

/// The attachment id.
pub const REQUESTER_PROOF: &str = "requester-proof";

/// Whether a requester has shown that it is the did:web it says it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum RequesterCheck {
    /// It holds a key of its did:web, which is at `host`: with its port and path, if it has them.
    Verified { host: String },
    /// Nothing shows who asks. Only in records from before such requests were refused.
    Unproven { reason: String },
}

/// Who may sign the list that a status entry points to.
const STATUS_ISSUER: &str = "statusListIssuer";

/// Why a status entry can't be relied on.
pub(crate) enum StatusFault {
    /// It breaks a rule.
    Wrong(String),
    /// Its documents couldn't be read.
    Unavailable(String),
}

impl Agent {
    /// Check a `request`'s proof. An error means that the request must be refused.
    pub(crate) async fn check_requester(&self, connection_id: &str, message: &Message) -> Result<RequesterCheck, String> {
        let requester = message.body_str("requester_did").unwrap_or_default();
        let host = self.check_web_proof(connection_id, message, PIURI, REQUESTER_PROOF, requester).await?;
        Ok(RequesterCheck::Verified { host })
    }

    /// Check who signs the status list of what we are about to sign: a did:web for that alone, on the requester's host,
    /// which shares no key with the requester. So neither can do what the other may.
    pub(crate) async fn check_status_authority(&self, requester: &str, entry: &serde_json::Value) -> Result<(), StatusFault> {
        let wrong = |why: &str| StatusFault::Wrong(why.into());
        let issuer = entry[STATUS_ISSUER].as_str().ok_or_else(|| wrong("the status entry doesn't say who signs its list"))?;
        let host = |did: &str| owt_agent::web::did_web_host(did).ok();
        if shown_host(issuer).is_none() || host(issuer) != host(requester) || issuer == requester {
            return Err(wrong("the status list must be signed by a did:web of its own, on the requester's host"));
        }
        let theirs = self.web_document(requester).await.map_err(StatusFault::Unavailable)?;
        let status = self.web_document(issuer).await.map_err(StatusFault::Unavailable)?;
        let signs = |id: &String| status.verification_method(id).is_some_and(|m| matches!(m.key, owt_didcomm::PublicKey::Ed25519(_)));
        if !status.assertion_method.iter().any(signs) {
            return Err(wrong("the status list's DID has no key to sign it with"));
        }
        if status.verification_methods.iter().any(|m| theirs.verification_methods.iter().any(|t| t.key == m.key)) {
            return Err(wrong("the requester and its status list have a key in common"));
        }
        Ok(())
    }
}
