//! Trust registries (ToIP TRQP 2.0 over HTTPS, see [`owt_vc::trqp`]): the governance frameworks the user trusts,
//! and what their registries say about the issuers of held credentials and of consent credentials in sign-offs.
//!
//! A framework is added by its `authority_id`. For a did:web authority the registry is found in its DID document
//! (over https; http on loopback, for local registries), or it can be given. An issuer is asked about when a
//! credential arrives and on [`Agent::check_credential_issuers`]: if the credential names a governance framework,
//! only that framework's registry decides (and only if the user trusts it); otherwise each trusted framework is
//! asked, and one authorization is enough. The answer is advice, kept with the credential: it doesn't stop the
//! credential from being held or presented.

use owt_didcomm::message::now_seconds;
use owt_vc::trqp::{self, IssuerQuestion};
pub use owt_vc::trqp::{Answer, Query, QueryKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::{Agent, AgentEvent};
use crate::credentials::{problem, CredentialSummary};
use crate::error::Result;
use crate::oid4vci::checked_url;
use crate::store::{CredentialRecord, StoredCredential};

const MAX_ANSWER_BYTES: usize = 256 * 1024;

/// A governance framework whose trust registry the user trusts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustFramework {
    /// TRQP `authority_id`.
    pub authority_id: String,
    /// The registry's base URL (`/authorization` and `/recognition` go under it).
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The governance framework document, if the authority names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance: Option<String>,
    /// The action issuers are asked about.
    #[serde(default = "issue")]
    pub action: String,
    pub added_at: u64,
}

fn issue() -> String {
    trqp::ISSUE.to_string()
}

/// What trust registries say about an issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IssuerTrustState {
    /// A trusted framework's registry authorizes the issuer for this type of credential (at the time it issued).
    Authorized,
    /// The registries asked said no.
    NotAuthorized,
    /// The credential names a governance framework the user doesn't trust.
    UntrustedFramework,
    /// No registry could be asked, or none answered.
    Unavailable,
}

/// The last check of an issuer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerTrust {
    pub state: IssuerTrustState,
    /// The framework that authorized it, or the one the credential names.
    pub authority_id: Option<String>,
    pub issuer: String,
    pub action: String,
    pub resource: String,
    /// The moment asked about (when it was issued).
    pub time: Option<String>,
    /// What the registry said, or why it couldn't be asked.
    pub message: Option<String>,
    pub checked_at: u64,
}

impl Agent {
    pub fn trust_frameworks(&self) -> Vec<TrustFramework> {
        self.store().data.trust_frameworks.clone()
    }

    /// Trust a governance framework's registry. Without `endpoint`, a did:web authority's DID document must name it
    /// (a `TrustRegistryQueryProtocol` service). Adding the same authority again replaces it.
    pub async fn add_trust_framework(&self, authority_id: &str, endpoint: Option<&str>, label: Option<&str>) -> Result<TrustFramework> {
        let authority_id = authority_id.trim();
        Query::new("x:x", authority_id, "x", "x").validate(QueryKind::Authorization).map_err(|e| problem(e.to_string()))?;
        let document = if authority_id.starts_with("did:web:") { Some(self.did_web_document(authority_id).await.map_err(|e| e.to_string())) } else { None };
        let endpoint = match endpoint.map(str::trim).filter(|e| !e.is_empty()) {
            Some(e) => e.trim_end_matches('/').to_string(),
            None => {
                let document = document
                    .clone()
                    .ok_or_else(|| problem(format!("give the trust registry's URL: {authority_id} is not a did:web, so the wallet can't look it up")))?
                    .map_err(problem)?;
                let found = trqp::registry_endpoints(authority_id, &document).map_err(|e| problem(e.to_string()))?;
                found.into_iter().next().ok_or_else(|| problem(format!("{authority_id}'s DID document names no trust registry (a TrustRegistryQueryProtocol service); give its URL")))?.trim_end_matches('/').to_string()
            }
        };
        checked_url(&endpoint, "trust registry URL")?;
        let governance = document.and_then(|d| d.ok()).and_then(|d| trqp::governance_framework(&d));
        let framework = TrustFramework {
            authority_id: authority_id.to_string(),
            endpoint,
            label: label.map(str::trim).filter(|l| !l.is_empty()).map(str::to_string),
            governance,
            action: issue(),
            added_at: now_seconds(),
        };
        let mut store = self.store();
        store.data.trust_frameworks.retain(|f| f.authority_id != framework.authority_id);
        store.data.trust_frameworks.push(framework.clone());
        store.save()?;
        Ok(framework)
    }

    pub fn remove_trust_framework(&self, authority_id: &str) -> Result<()> {
        let mut store = self.store();
        let before = store.data.trust_frameworks.len();
        store.data.trust_frameworks.retain(|f| f.authority_id != authority_id);
        if store.data.trust_frameworks.len() == before {
            return Err(problem(format!("{authority_id} is not a trusted framework")));
        }
        store.save()
    }

    /// Ask a registry directly. Without `endpoint`, the registry of the query's `authority_id`: a trusted
    /// framework's, or one its did:web document names.
    pub async fn trqp_query(&self, kind: QueryKind, query: &Query, endpoint: Option<&str>) -> Result<Answer> {
        let endpoint = match endpoint {
            Some(e) => e.trim_end_matches('/').to_string(),
            None => match self.trust_frameworks().into_iter().find(|f| f.authority_id == query.authority_id) {
                Some(f) => f.endpoint,
                None if query.authority_id.starts_with("did:web:") => {
                    let doc = self.did_web_document(&query.authority_id).await?;
                    let found = trqp::registry_endpoints(&query.authority_id, &doc).map_err(|e| problem(e.to_string()))?;
                    found.into_iter().next().ok_or_else(|| problem(format!("{}'s DID document names no trust registry", query.authority_id)))?
                }
                None => return Err(problem(format!("no trust registry is known for {}", query.authority_id))),
            },
        };
        self.ask(&endpoint, kind, query).await.map_err(|(_, e)| problem(e))
    }

    /// POST a query. Errors carry the HTTP status, if there was an answer.
    async fn ask(&self, endpoint: &str, kind: QueryKind, query: &Query) -> std::result::Result<Answer, (Option<u16>, String)> {
        query.validate(kind).map_err(|e| (None, e.to_string()))?;
        let url = checked_url(&format!("{}{}", endpoint.trim_end_matches('/'), kind.path()), "trust registry URL").map_err(|e| (None, e.to_string()))?;
        let response = self
            .inner
            .http
            .post(url)
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .header("x-request-id", uuid::Uuid::new_v4().to_string())
            .body(serde_json::to_vec(query).expect("a query serializes"))
            .send()
            .await
            .map_err(|e| (None, format!("the trust registry could not be reached: {e}")))?;
        let status = response.status().as_u16();
        let body = response.bytes().await.map_err(|e| (Some(status), e.to_string()))?;
        if body.len() > MAX_ANSWER_BYTES {
            return Err((Some(status), "the trust registry's answer is too large".into()));
        }
        if status != 200 {
            return Err((Some(status), format!("the trust registry refused the query: {}", trqp::problem_text(status, &body))));
        }
        trqp::parse_answer(kind, query, &body).map_err(|e| (Some(status), e.to_string()))
    }

    /// A did:web document, over https (http for a loopback host).
    async fn did_web_document(&self, did: &str) -> Result<Value> {
        let mut url = trqp::did_web_document_url(did).map_err(|e| problem(e.to_string()))?;
        let host = url.trim_start_matches("https://").split(['/', ':']).next().unwrap_or_default().to_string();
        if matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
            url = url.replacen("https://", "http://", 1);
        }
        let response = self.inner.http.get(&url).send().await.map_err(|e| problem(format!("{did}'s DID document could not be fetched from {url}: {e}")))?;
        if !response.status().is_success() {
            return Err(problem(format!("{did}'s DID document could not be fetched from {url}: HTTP {}", response.status())));
        }
        let bytes = response.bytes().await.map_err(|e| problem(e.to_string()))?;
        if bytes.len() > MAX_ANSWER_BYTES {
            return Err(problem(format!("{did}'s DID document is too large")));
        }
        serde_json::from_slice(&bytes).map_err(|_| problem(format!("{did}'s DID document is not JSON")))
    }

    /// What registries say about the issuer of a question; `None` when no registry has a say (the credential names
    /// no framework and none is trusted).
    pub(crate) async fn issuer_trust(&self, question: &IssuerQuestion) -> Option<IssuerTrust> {
        let frameworks = self.trust_frameworks();
        let result = |state, authority_id: Option<&str>, action: &str, message: Option<String>| IssuerTrust {
            state,
            authority_id: authority_id.map(str::to_string),
            issuer: question.issuer.clone(),
            action: action.to_string(),
            resource: question.resource.clone(),
            time: question.time.clone(),
            message,
            checked_at: now_seconds(),
        };
        let candidates: Vec<&TrustFramework> = match &question.framework {
            Some(named) => match frameworks.iter().find(|f| &f.authority_id == named) {
                Some(f) => vec![f],
                None => {
                    let message = format!("it names the governance framework {named}, which you don't trust");
                    return Some(result(IssuerTrustState::UntrustedFramework, Some(named), trqp::ISSUE, Some(message)));
                }
            },
            None if frameworks.is_empty() => return None,
            None => frameworks.iter().collect(),
        };
        let mut refused = Vec::new();
        let mut failed = Vec::new();
        for f in candidates {
            let query = question.query(&f.authority_id, &f.action);
            match self.ask(&f.endpoint, QueryKind::Authorization, &query).await {
                Ok(answer) if answer.yes => return Some(result(IssuerTrustState::Authorized, Some(&f.authority_id), &f.action, answer.explanation())),
                Ok(answer) => refused.push((f, answer.explanation())),
                // TRQP: 404 means the registry doesn't know the entity, authority, action or resource
                Err((Some(404), message)) => refused.push((f, Some(message))),
                Err((_, message)) => failed.push((f, message)),
            }
        }
        let single = question.framework.as_deref();
        if failed.is_empty() {
            let message = match refused.as_slice() {
                [(f, why)] => format!("{} does not authorize {} to {} {}{}", f.authority_id, question.issuer, f.action, question.resource, why.as_ref().map(|w| format!(" ({w})")).unwrap_or_default()),
                _ => format!("none of your {} trusted frameworks authorizes {} to issue {}", refused.len(), question.issuer, question.resource),
            };
            Some(result(IssuerTrustState::NotAuthorized, single, trqp::ISSUE, Some(message)))
        } else {
            let message = failed.iter().map(|(f, e)| format!("{}: {e}", f.authority_id)).collect::<Vec<_>>().join("; ");
            Some(result(IssuerTrustState::Unavailable, single, trqp::ISSUE, Some(message)))
        }
    }

    /// The issuer check of a credential (not yet kept, or kept).
    pub(crate) async fn issuer_trust_of(&self, record: &CredentialRecord) -> Option<IssuerTrust> {
        let question = issuer_question(&record.credential)?;
        self.issuer_trust(&question).await
    }

    /// Ask the registries about every held credential's issuer again; returns how many are authorized.
    pub async fn check_credential_issuers(&self) -> Result<usize> {
        let records = self.store().data.credentials.clone();
        let mut authorized = 0;
        for record in records {
            let trust = self.issuer_trust_of(&record).await;
            authorized += usize::from(trust.as_ref().is_some_and(|t| t.state == IssuerTrustState::Authorized));
            let changed = {
                let mut store = self.store();
                let Some(stored) = store.data.credentials.iter_mut().find(|c| c.id == record.id) else { continue };
                let changed = stored.issuer_trust.as_ref().map(|t| t.state) != trust.as_ref().map(|t| t.state);
                stored.issuer_trust = trust;
                let summary = changed.then(|| CredentialSummary::from(&*stored));
                store.save()?;
                summary
            };
            if let Some(credential) = changed {
                self.emit(AgentEvent::CredentialIssuerChecked { credential });
            }
        }
        Ok(authorized)
    }
}

/// What to ask about a held credential's issuer. mdocs are left to their X.509 issuer trust.
pub(crate) fn issuer_question(credential: &StoredCredential) -> Option<IssuerQuestion> {
    match credential {
        StoredCredential::JsonLd(vc) => trqp::w3c_issuer_question(&vc.credential),
        StoredCredential::Sd(vc) => trqp::w3c_issuer_question(&vc.base_credential),
        StoredCredential::SdJwt(vc) => trqp::sd_jwt_issuer_question(&vc.iss, &vc.vct, &vc.claims),
        StoredCredential::Mdoc(_) => None,
    }
}
