//! Whether a credential still stands, from its issuer's status list.

use std::collections::HashMap;
use std::sync::Mutex;

use owt_agent::error::problem;
use owt_agent::{Agent, Result};
use owt_didcomm::message::now_seconds;
use owt_vc::status::{self, Status, StatusReference};
use owt_vc::w3c::verify_credential;
use owt_vc::x509::Certificate;
use serde_json::Value;

use crate::check::{invalid, Dids, Genuine};
use crate::result::CredentialStatus;
use crate::Inner;

/// How long a list is kept when its issuer doesn't say, and the longest that an issuer can have it kept.
const DEFAULT_TTL: u64 = 300;
const MAX_TTL: u64 = 24 * 60 * 60;
const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;
/// Lists are named by credentials that anyone may issue: keep few, and no large ones.
const MAX_KEPT: usize = 64;
const MAX_KEPT_BYTES: usize = 1024 * 1024;

/// Lists by URL: the body, and until when it may be used.
#[derive(Default)]
pub(crate) struct Lists(Mutex<HashMap<String, (Vec<u8>, u64)>>);

impl Lists {
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        self.0.lock().unwrap().get(url).filter(|(_, until)| *until > now_seconds()).map(|(body, _)| body.clone())
    }

    fn keep(&self, url: &str, body: Vec<u8>, until: u64) {
        let mut lists = self.0.lock().unwrap();
        if body.len() > MAX_KEPT_BYTES {
            return;
        }
        if lists.len() >= MAX_KEPT && !lists.contains_key(url) {
            let now = now_seconds();
            lists.retain(|_, (_, until)| *until > now);
            if lists.len() >= MAX_KEPT {
                lists.clear();
            }
        }
        lists.insert(url.to_string(), (body, until));
    }

    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

/// The lists that say whether a credential stands. An error if it has a status that isn't in a list we can read.
fn references(credential: &Genuine) -> Result<Vec<StatusReference>> {
    let (found, named) = match credential {
        Genuine::SdJwt(vc) => {
            let found: Vec<_> = status::sd_jwt_status(&vc.claims).map_err(invalid)?.into_iter().collect();
            (found, usize::from(vc.claims.contains_key("status")))
        }
        // An mdoc with another kind of status doesn't verify
        Genuine::Mdoc(doc) => (doc.status.iter().cloned().collect(), usize::from(doc.status.is_some())),
        Genuine::JsonLd(vc) => {
            let named = match vc.credential.get("credentialStatus") {
                None => 0,
                Some(Value::Array(several)) => several.len(),
                Some(_) => 1,
            };
            (status::ld_status(&vc.credential).map_err(invalid)?, named)
        }
    };
    if found.len() < named {
        return Err(problem("it has a status of a kind that we can't read"));
    }
    Ok(found)
}

/// How bad a status is, for the worst of several.
fn rank(status: &Status) -> u8 {
    match status {
        Status::Revoked => 3,
        Status::Suspended => 2,
        Status::Other { .. } => 1,
        Status::Valid => 0,
    }
}

/// The status of a W3C credential whose proof was checked elsewhere. Its list is read anew, and its issuer's keys are those
/// its did:web has now.
pub async fn credential_status(agent: &Agent, contexts: owt_vc::jsonld::StaticLoader, credential: &Value) -> CredentialStatus {
    let config = crate::VerifierConfig { contexts, ..Default::default() };
    let inner = Inner { config, lists: Lists::default(), events: tokio::sync::broadcast::channel(1).0 };
    let strings = |v: &Value| v.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    let genuine = Genuine::JsonLd(owt_vc::w3c::VerifiedLdCredential {
        issuer: owt_vc::w3c::issuer_id(credential).unwrap_or_default().to_string(),
        types: strings(&credential["type"]),
        credential: credential.clone(),
        subject_ids: vec![],
        proof_type: String::new(),
        verification_method: String::new(),
        issued: None,
        expires: None,
    });
    inner.status(agent, &genuine, &[]).await
}

impl Inner {
    /// The worst of a credential's statuses.
    pub async fn status(&self, agent: &Agent, credential: &Genuine, anchors: &[Certificate]) -> CredentialStatus {
        let unknown = |error: owt_agent::AgentError| CredentialStatus::Unknown { reason: error.to_string() };
        let references = match references(credential) {
            Ok(found) => found,
            Err(error) => return unknown(error),
        };
        let mut worst: Option<Status> = None;
        let mut failed = None;
        for reference in references {
            match self.read_status(agent, credential, &reference, anchors).await {
                Ok(status) if worst.as_ref().is_none_or(|w| rank(&status) > rank(w)) => worst = Some(status),
                Ok(_) => {}
                Err(error) => failed = Some(error),
            }
        }
        match (worst, failed) {
            // Revoked is revoked, whatever another list would have said
            (Some(status), Some(_)) if !status.is_usable() => CredentialStatus::Checked { status },
            (_, Some(error)) => unknown(error),
            (Some(status), None) => CredentialStatus::Checked { status },
            (None, None) => CredentialStatus::NotRevocable,
        }
    }

    async fn read_status(&self, agent: &Agent, credential: &Genuine, reference: &StatusReference, anchors: &[Certificate]) -> Result<Status> {
        let url = reference.list_url();
        let now = now_seconds();
        let kept = self.lists.get(url);
        let fetched = kept.is_none();
        let body = match (kept, credential) {
            (Some(body), _) => body,
            (None, Genuine::JsonLd(_)) => {
                agent.web().get(url, "application/vc+ld+json, application/vc+json, application/ld+json, application/json", MAX_LIST_BYTES).await?
            }
            (None, _) => agent.web().get(url, "application/statuslist+jwt, application/statuslist+cwt;q=0.9", MAX_LIST_BYTES).await?,
        };
        let (status, ttl) = match (credential, reference) {
            (Genuine::JsonLd(vc), StatusReference::Bitstring { .. }) => {
                let document: Value = serde_json::from_slice(&body).map_err(|_| problem(format!("the status list at {url} is not JSON")))?;
                let dids = Dids::fetch(agent, [vc.issuer.clone()]).await;
                let list = verify_credential(&document, &dids, &self.config.contexts, now).map_err(invalid)?;
                let status = status::read_bitstring_status(&list, reference, &vc.issuer).map_err(invalid)?;
                (status, status::bitstring_ttl(&list))
            }
            (Genuine::SdJwt(_) | Genuine::Mdoc(_), StatusReference::Token { index, .. }) => {
                let list = match credential {
                    Genuine::SdJwt(vc) => {
                        let dids = Dids::fetch(agent, [vc.iss.clone()]).await;
                        status::verify_list_for(&body, url, &vc.iss, &vc.issuer_x5c, &dids, anchors, now)
                    }
                    Genuine::Mdoc(doc) => status::verify_mdoc_list(&body, url, &doc.issuer_x5c, anchors, now),
                    Genuine::JsonLd(_) => unreachable!(),
                };
                let list = list.map_err(invalid)?;
                let status = list.status(*index).map_err(invalid)?;
                (status, list.ttl.or(list.expires_at.map(|at| at.saturating_sub(now))))
            }
            _ => return Err(problem("a status of a kind that doesn't fit the credential's format")),
        };
        if fetched {
            self.lists.keep(url, body, now + ttl.unwrap_or(DEFAULT_TTL).min(MAX_TTL));
        }
        Ok(status)
    }
}
