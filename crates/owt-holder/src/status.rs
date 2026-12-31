//! Credential status: whether a held credential has been revoked or suspended, from the status list its issuer
//! publishes (Token Status List for SD-JWT VCs, Bitstring Status List or StatusList2021 for JSON-LD credentials;
//! see [`owt_vc::status`]).
//!
//! A credential's status is checked when it arrives and on [`Agent::check_credential_status`] /
//! [`Agent::check_credential_statuses`], and kept with it (`CredentialRecord::status`). A credential known to be
//! revoked or suspended isn't offered for presentations. Lists are fetched over https (or http on loopback) and kept
//! in memory as long as the issuer says (`ttl`, else until `exp`, else five minutes). Fetching a whole list tells the
//! issuer nothing about which credential is being checked.

use std::collections::HashMap;
use std::sync::Mutex;

use owt_didcomm::message::now_seconds;
use owt_vc::status::{self, Status, StatusReference};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::{Agent, AgentEvent};
use crate::credentials::CredentialSummary;
use crate::credentials::problem;
use crate::error::Result;
use crate::ld::ld_loader;
use crate::oid4vci::checked_url;
use crate::store::{CredentialRecord, StoredCredential, WithIssuer};

/// How long a list is kept when its issuer doesn't say.
const DEFAULT_TTL: u64 = 300;
/// The most a list may weigh, compressed.
const MAX_FETCH_BYTES: usize = 8 * 1024 * 1024;

/// The last status check of a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialStatus {
    /// What the issuer's list said, at the last check that succeeded (`None` if none has).
    pub status: Option<Status>,
    /// When it was last checked (successfully or not).
    pub checked_at: u64,
    /// Why the last check failed, if it did.
    pub error: Option<String>,
}

impl CredentialStatus {
    /// Whether the credential may be presented: not known to be revoked or suspended.
    pub fn is_usable(&self) -> bool {
        self.status.as_ref().is_none_or(Status::is_usable)
    }
}

/// Fetched lists, by URL: the body, and until when it may be used.
#[derive(Default)]
pub(crate) struct StatusListCache(Mutex<HashMap<String, (Vec<u8>, u64)>>);

/// Verify an SD-JWT VC as issued, trusting X.509 issuers through `issuer_anchors`.
pub(crate) fn verify_issued(sd_jwt: &owt_vc::SdJwt, store: &crate::store::Store, issuer_anchors: &[owt_vc::x509::Certificate]) -> Result<owt_vc::sdjwt::VerifiedSdJwt> {
    sd_jwt.verify_with(store, issuer_anchors, now_seconds()).map_err(|e| {
        let advice = match owt_vc::sdjwt::x5c_chain(&sd_jwt.jwt.header) {
            Ok(chain) => format!(". If you trust this issuer, add the certificate of its CA ({}) under Settings → Trusted issuers", chain.last().unwrap().issuer()),
            Err(_) => String::new(),
        };
        problem(format!("{e}{advice}"))
    })
}

/// Where a credential's status is kept, if it says.
pub(crate) fn references(credential: &StoredCredential) -> Result<Vec<StatusReference>> {
    match credential {
        StoredCredential::Mdoc(doc) => Ok(doc.status.clone().into_iter().collect()),
        StoredCredential::SdJwt(vc) => Ok(status::sd_jwt_status(&vc.claims).map_err(|e| problem(e.to_string()))?.into_iter().collect()),
        StoredCredential::JsonLd(vc) => status::ld_status(&vc.credential).map_err(|e| problem(e.to_string())),
        StoredCredential::Sd(vc) => status::ld_status(&vc.base_credential).map_err(|e| problem(e.to_string())),
    }
}

/// The worst of several statuses: revoked, then suspended, then the issuer's own, then valid.
fn worst(statuses: Vec<Status>) -> Status {
    let rank = |s: &Status| match s {
        Status::Revoked => 3,
        Status::Suspended => 2,
        Status::Other { .. } => 1,
        Status::Valid => 0,
    };
    statuses.into_iter().max_by_key(rank).unwrap_or(Status::Valid)
}

impl Agent {
    /// Check a held credential's status with its issuer's list, keep the result with it, and return it. `None` for
    /// a credential without a status. A list that can't be fetched or verified keeps the last status known and
    /// records why.
    pub async fn check_credential_status(&self, id: &str) -> Result<Option<CredentialStatus>> {
        let record = self
            .store()
            .data
            .credentials
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .ok_or_else(|| problem(format!("no credential {id}")))?;
        let Some(checked) = self.status_of(&record).await else { return Ok(None) };
        // Copies have a status of their own
        let mut of_copies = Vec::new();
        for copy in &record.copies {
            of_copies.push((&copy.holder_key_id, self.status_of_copy(&copy.credential, copy.status.as_ref()).await));
        }
        let (checked, changed) = {
            let mut store = self.store();
            let Some(stored) = store.data.credentials.iter_mut().find(|c| c.id == id) else { return Ok(Some(checked)) };
            let before = stored.status.as_ref().map(|s| s.status.clone());
            // By key: another copy may have become the current one meanwhile
            of_copies.push((&record.holder_key_id, Some(checked)));
            for (key, status) in of_copies {
                if &stored.holder_key_id == key {
                    stored.status = status;
                } else if let Some(copy) = stored.copies.iter_mut().find(|c| &c.holder_key_id == key) {
                    copy.status = status;
                }
            }
            // One that is still good, if this one isn't
            stored.next_copy();
            let now = stored.status.clone();
            let changed = now.as_ref().map(|s| s.status.clone()) != before;
            let summary = changed.then(|| CredentialSummary::from(&*stored));
            store.save()?;
            (now, summary)
        };
        if let Some(credential) = changed {
            self.emit(AgentEvent::CredentialStatusChanged { credential });
        }
        Ok(checked)
    }

    /// Check every held credential that has a status; returns how many are now revoked or suspended.
    pub async fn check_credential_statuses(&self) -> Result<usize> {
        let ids: Vec<String> = self.store().data.credentials.iter().filter(|c| references(&c.credential).is_ok_and(|r| !r.is_empty())).map(|c| c.id.clone()).collect();
        let mut unusable = 0;
        for id in ids {
            if let Some(status) = self.check_credential_status(&id).await? {
                if !status.is_usable() {
                    unusable += 1;
                }
            }
        }
        Ok(unusable)
    }

    /// The status of a credential (not yet kept, or kept), from its issuer's lists; `None` if it names none.
    pub(crate) async fn status_of(&self, record: &CredentialRecord) -> Option<CredentialStatus> {
        self.status_of_copy(&record.credential, record.status.as_ref()).await
    }

    pub(crate) async fn status_of_copy(&self, credential: &StoredCredential, previous: Option<&CredentialStatus>) -> Option<CredentialStatus> {
        let previous = previous.and_then(|s| s.status.clone());
        let now = now_seconds();
        let references = match references(credential) {
            Ok(r) if r.is_empty() => return None,
            Ok(r) => r,
            Err(e) => return Some(CredentialStatus { status: previous, checked_at: now, error: Some(e.to_string()) }),
        };
        let mut statuses = Vec::new();
        for reference in &references {
            match self.read_status(credential, reference).await {
                Ok(status) => statuses.push(status),
                Err(e) => return Some(CredentialStatus { status: previous, checked_at: now, error: Some(e.to_string()) }),
            }
        }
        Some(CredentialStatus { status: Some(worst(statuses)), checked_at: now, error: None })
    }

    async fn read_status(&self, credential: &StoredCredential, reference: &StatusReference) -> Result<Status> {
        if let StoredCredential::Sd(vc) = credential {
            return self.read_sd_status(vc, reference).await;
        }
        let url = reference.list_url();
        checked_url(url, "status list")?;
        let now = now_seconds();
        match (credential, reference) {
            (StoredCredential::SdJwt(_) | StoredCredential::Mdoc(_), StatusReference::Token { uri, index }) => {
                let body = self.status_list_body(uri, "application/statuslist+jwt, application/statuslist+cwt;q=0.9").await?;
                let anchors = self.trust_anchors(crate::oid4vp::TrustUse::Issuers);
                let list = {
                    let store = self.store();
                    let list = match credential {
                        StoredCredential::Mdoc(doc) => status::verify_mdoc_list(&body, uri, &doc.issuer_x5c, &anchors, now),
                        StoredCredential::SdJwt(vc) => status::verify_list_for(&body, uri, &vc.iss, &vc.issuer_x5c, &*store, &anchors, now),
                        _ => unreachable!(),
                    };
                    list.map_err(|e| problem(format!("the status list at {uri}: {e}")))?
                };
                let fresh_until = list.ttl.map(|ttl| now + ttl).or(list.expires_at).unwrap_or(now + DEFAULT_TTL);
                self.keep_status_list(uri, body, fresh_until);
                list.status(*index).map_err(|e| problem(e.to_string()))
            }
            (StoredCredential::JsonLd(vc), StatusReference::Bitstring { list: uri, .. }) => {
                let body = self.status_list_body(uri, "application/vc+ld+json, application/vc+json, application/ld+json, application/json").await?;
                let document: Value = serde_json::from_slice(&body).map_err(|_| problem(format!("the status list at {uri} is not JSON")))?;
                self.ensure_contexts(&document).await?;
                // The list must be by the credential's issuer
                let issuer = self.issuer_document(&vc.issuer).await?;
                let list = {
                    let store = self.store();
                    owt_vc::w3c::verify_credential(&document, &WithIssuer(issuer.as_ref(), &store), &ld_loader(&store), now).map_err(|e| problem(format!("the status list at {uri}: {e}")))?
                };
                let fresh_until = now + status::bitstring_ttl(&list).unwrap_or(DEFAULT_TTL);
                self.keep_status_list(uri, body, fresh_until);
                status::read_bitstring_status(&list, reference, &vc.issuer).map_err(|e| problem(e.to_string()))
            }
            _ => Err(problem("a status of a kind that doesn't fit the credential's format")),
        }
    }

    /// Whether a CAWG delegation or consent still stands, by the list its status entry points to: signed now by the
    /// `statusListIssuer` that the entry names, whoever hosts it. Read again each time, as something depends on it.
    pub(crate) async fn authority_status(&self, credential: &Value) -> Result<Status> {
        let references = status::ld_status(credential).map_err(|e| problem(e.to_string()))?;
        let [reference @ StatusReference::Bitstring { list: url, purpose, .. }] = references.as_slice() else {
            return Err(problem("the credential has no status entry"));
        };
        if purpose != "revocation" {
            return Err(problem("the credential's status entry is not for revocation"));
        }
        let issuer = credential["credentialStatus"]["statusListIssuer"].as_str().ok_or_else(|| problem("the status entry doesn't say who signs its list"))?;
        checked_url(url, "status list")?;
        self.inner.status_lists.0.lock().unwrap().remove(url);
        let body = self.status_list_body(url, "application/vc+ld+json, application/vc+json, application/ld+json, application/json").await?;
        let list: Value = serde_json::from_slice(&body).map_err(|_| problem(format!("the status list at {url} is not JSON")))?;
        let document = self.web_document(issuer).await.map_err(problem)?;
        let proofs = owt_vc::cawg::verify_proofs_by(&list, |kid| {
            document.assertion_key(kid).map(|m| m.key.clone()).filter(|_| kid.starts_with(&format!("{issuer}#")))
        });
        if !matches!(proofs.as_deref(), Ok([p]) if p.valid) {
            return Err(problem(format!("the status list at {url} is not signed by {issuer}")));
        }
        let time = |name: &str| list[name].as_str().map(|t| owt_vc::time::parse_datetime(t).ok_or_else(|| problem("the status list's dates are malformed"))).transpose();
        let now = now_seconds() as i64;
        if time("validFrom")?.is_some_and(|t| t > now + 60) || time("validUntil")?.is_some_and(|t| t <= now) {
            return Err(problem(format!("the status list at {url} is not valid now")));
        }
        let list = owt_vc::w3c::VerifiedLdCredential {
            issuer: issuer.into(),
            types: list["type"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect(),
            subject_ids: vec![],
            proof_type: "DataIntegrityProof".into(),
            verification_method: String::new(),
            issued: None,
            expires: None,
            credential: list,
        };
        status::read_bitstring_status(&list, reference, issuer).map_err(|e| problem(e.to_string()))
    }

    /// A list's body: from the cache while it is fresh, else fetched.
    async fn status_list_body(&self, url: &str, accept: &str) -> Result<Vec<u8>> {
        if let Some(body) = self.kept_status_list(url) {
            return Ok(body);
        }
        self.fetch_list(url, "status list", accept).await
    }

    /// A list from an https URL, or an http one on this machine.
    pub(crate) async fn fetch_list(&self, url: &str, what: &str, accept: &str) -> Result<Vec<u8>> {
        // http is on this machine already (see `checked_url`)
        let place = if url.starts_with("http://") { checked_url(url, what)? } else { self.web().hosts.locate(url)? };
        let response = self.http().get(place).header("accept", accept).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(problem(format!("the {what} at {url} answered {status}")));
        }
        let bytes = response.bytes().await?;
        if bytes.len() > MAX_FETCH_BYTES {
            return Err(problem(format!("the {what} at {url} is too big")));
        }
        Ok(bytes.to_vec())
    }

    /// A list fetched before, while it is fresh.
    pub(crate) fn kept_status_list(&self, url: &str) -> Option<Vec<u8>> {
        self.inner.status_lists.0.lock().unwrap().get(url).filter(|(_, fresh_until)| *fresh_until > now_seconds()).map(|(body, _)| body.clone())
    }

    pub(crate) fn keep_status_list(&self, url: &str, body: Vec<u8>, fresh_until: u64) {
        self.inner.status_lists.0.lock().unwrap().insert(url.to_string(), (body, fresh_until));
    }

    /// Forget the lists fetched so far: the next check fetches them again.
    pub fn forget_status_lists(&self) {
        self.inner.status_lists.0.lock().unwrap().clear();
    }
}
