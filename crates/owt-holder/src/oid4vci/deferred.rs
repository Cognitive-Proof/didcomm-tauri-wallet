//! Credentials an issuer gives later (OpenID4VCI 1.0, section 9). An offer that waits for some keeps, in the wallet
//! file, what it takes to come back for them: the transactions, the keys the credentials will be bound to, and the
//! token, with its refresh token if the issuer gave one.
//!
//! [`Agent::collect_openid_offers`] asks for all that are due: call it now and then. Errors that may pass (no
//! network, an issuer that is down) leave an offer waiting; declining it ends the wait.

use owt_didcomm::message::now_seconds;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{client_id, oauth_error, Grant, OpenIdOffer, OpenIdOfferState};
use crate::agent::Agent;
use crate::error::{problem, AgentError, Result};
use crate::store::HolderKey;

/// How long to wait when the issuer doesn't say, and at most.
const INTERVAL: u64 = 60;
const LONGEST_INTERVAL: u64 = 24 * 60 * 60;
/// How long to leave an issuer alone, at least, after an error.
const AFTER_ERROR: u64 = 30;

/// What it takes to come back for an offer's deferred credentials.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Collection {
    pub grant: Grant,
    pub waiting: Vec<Waiting>,
    /// Why the offer's other credentials won't come.
    #[serde(default)]
    pub refused: Vec<String>,
}

/// A credential the issuer will give later.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Waiting {
    /// Which of the offer's credentials.
    pub index: usize,
    pub transaction_id: String,
    /// The keys its copies will be bound to.
    pub keys: Vec<HolderKey>,
    interval: u64,
    next_at: u64,
}

fn interval(answer: &Value) -> u64 {
    answer.get("interval").and_then(Value::as_u64).unwrap_or(INTERVAL).clamp(1, LONGEST_INTERVAL)
}

/// The transaction, if an issuer's answer says it will give the credential later.
fn transaction(answer: &Value) -> Option<String> {
    answer.get("transaction_id").and_then(Value::as_str).filter(|_| answer.get("credentials").is_none()).map(str::to_string)
}

impl Waiting {
    /// If the issuer's answer to a credential request says so.
    pub fn from_answer(index: usize, keys: &[HolderKey], answer: &Value) -> Option<Self> {
        let interval = interval(answer);
        Some(Self { index, transaction_id: transaction(answer)?, keys: keys.to_vec(), interval, next_at: now_seconds() + interval })
    }
}

/// How asking for a deferred credential went.
enum Asked {
    Taken,
    /// Not yet.
    Later { transaction_id: String, interval: u64 },
    /// It went wrong, but may go right another time.
    Again(String),
    /// It is no use asking again.
    Over(String),
}

/// Whether an error answer says nothing about the request itself.
fn may_pass(status: StatusCode) -> bool {
    status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429)
}

/// Whether an error is not an answer's: no network, say.
fn is_ours(error: &AgentError) -> bool {
    !matches!(error, AgentError::Protocol(_))
}

impl Agent {
    /// Ask for the deferred credentials that are due, of every offer that waits for some; returns how many came.
    /// What went wrong is in the offers' `error`.
    pub async fn collect_openid_offers(&self) -> usize {
        let mut came = 0;
        for offer in self.openid_offers() {
            if offer.check_at.is_some_and(|at| at <= now_seconds()) {
                if let Ok(now) = self.collect_openid_offer(&offer.id).await {
                    came += now.credential_ids.len().saturating_sub(offer.credential_ids.len());
                }
            }
        }
        came
    }

    /// Ask for an offer's deferred credentials. Refused before the issuer wants to be asked again
    /// ([`OpenIdOffer::check_at`]). An offer that no longer waits is returned as it is.
    pub async fn collect_openid_offer(&self, id: &str) -> Result<OpenIdOffer> {
        // One at a time: a credential is handed over once, and so are some refresh tokens
        let _one = self.inner.collecting.lock().await;
        let offer = self.openid_offer(id)?;
        match offer.state {
            OpenIdOfferState::Waiting => {}
            OpenIdOfferState::Done => return Ok(offer),
            state => return Err(problem(format!("the offer is {state:?}"))),
        }
        let now = now_seconds();
        if let Some(at) = offer.check_at.filter(|at| *at > now) {
            return Err(problem(format!("the issuer wants to be left alone for another {} s", at - now)));
        }
        let mut renewed = false;
        let waiting = offer.collection.map(|c| c.waiting).unwrap_or_default();
        for one in waiting.into_iter().filter(|w| w.next_at <= now) {
            // As it is now: the last one may have renewed the token, and the user may have stopped waiting
            let mut offer = self.openid_offer(id)?;
            if offer.state != OpenIdOfferState::Waiting {
                return Ok(offer);
            }
            let asked = self.ask_for_deferred(&mut offer, &one, &mut renewed).await;
            self.update_openid_offer(id, |o| o.asked(&one, asked))?;
            self.forget_keys(&one.keys);
        }
        let offer = self.openid_offer(id)?;
        match (&offer.state, &offer.error) {
            (OpenIdOfferState::Failed, Some(error)) => Err(problem(error.clone())),
            _ => Ok(offer),
        }
    }

    async fn ask_for_deferred(&self, offer: &mut OpenIdOffer, one: &Waiting, renewed: &mut bool) -> Asked {
        let Some(mut grant) = offer.collection.as_ref().map(|c| c.grant.clone()) else { return Asked::Over("the token is gone".into()) };
        let Some(endpoint) = offer.deferred_credential_endpoint.clone() else { return Asked::Over("the issuer has no place to ask".into()) };
        loop {
            if grant.is_over() && !*renewed {
                match self.renew(offer, &grant).await {
                    Ok(Some(new)) => (grant, *renewed) = (new, true),
                    // Ask with what we have
                    Ok(None) => {}
                    Err(over) => return over,
                }
            }
            let request = json!({ "transaction_id": one.transaction_id });
            let (status, answer) = match self.credential_call(offer, &mut grant, &endpoint, request).await {
                Ok(answer) => answer,
                Err(error) => return Asked::Again(error.to_string()),
            };
            if status == StatusCode::UNAUTHORIZED && grant.refresh_token.is_some() && !*renewed {
                grant.expires_at = Some(0);
                continue;
            }
            if status.is_success() {
                if let Some(transaction_id) = transaction(&answer) {
                    return Asked::Later { transaction_id, interval: interval(&answer) };
                }
                let taken = self.take_credential(offer, one.index, one.keys.clone(), &answer).await;
                self.notify_issuer(offer, &mut grant, &answer, taken.is_ok()).await;
                return match taken {
                    Ok(()) => Asked::Taken,
                    Err(error) if is_ours(&error) => Asked::Again(error.to_string()),
                    Err(error) => Asked::Over(error.to_string()),
                };
            }
            // Earlier drafts refuse until it is there
            if answer["error"] == "issuance_pending" {
                return Asked::Later { transaction_id: one.transaction_id.clone(), interval: interval(&answer) };
            }
            let error = oauth_error("the issuer refused the deferred credential", &answer).to_string();
            return if may_pass(status) { Asked::Again(error) } else { Asked::Over(error) };
        }
    }

    /// A new token for the refresh token, kept with the offer at once; `None` if the issuer gave no refresh token.
    async fn renew(&self, offer: &OpenIdOffer, grant: &Grant) -> std::result::Result<Option<Grant>, Asked> {
        let Some(refresh_token) = grant.refresh_token.clone() else { return Ok(None) };
        let mut form = vec![("grant_type".to_string(), "refresh_token".to_string()), ("refresh_token".to_string(), refresh_token.clone())];
        if offer.sign_in {
            form.push(("client_id".to_string(), client_id(&grant.instance).to_string()));
        }
        let again = |error: AgentError| Asked::Again(error.to_string());
        let (mut dpop, mut instance) = (grant.dpop.clone(), grant.instance.clone());
        let (status, answer) = self.oauth_call(&mut dpop, &mut instance, reqwest::Method::POST, &offer.token_endpoint, None, super::Body::Form(form)).await.map_err(again)?;
        if !status.is_success() {
            let error = oauth_error("the issuer gave no new token", &answer).to_string();
            return Err(if may_pass(status) { Asked::Again(error) } else { Asked::Over(error) });
        }
        let mut new = Grant::parse(&answer, dpop, instance).map_err(again)?;
        new.refresh_token.get_or_insert(refresh_token);
        // Before it is used: the old refresh token may have ended with this
        self.update_openid_offer(&offer.id, |o| {
            if let Some(collection) = &mut o.collection {
                collection.grant = new.clone();
            }
        })
        .map_err(again)?;
        Ok(Some(new))
    }
}

impl OpenIdOffer {
    /// Record what came of asking for `one`. (One that was taken is off the list already.)
    fn asked(&mut self, one: &Waiting, asked: Asked) {
        // The user may have stopped waiting meanwhile
        let Some(collection) = self.collection.as_mut().filter(|_| self.state == OpenIdOfferState::Waiting) else { return };
        let mut may_pass = None;
        if let Some(at) = collection.waiting.iter().position(|w| w.transaction_id == one.transaction_id) {
            let waiting = &mut collection.waiting[at];
            match asked {
                Asked::Taken => {}
                Asked::Later { transaction_id, interval } => {
                    (waiting.transaction_id, waiting.interval, waiting.next_at) = (transaction_id, interval, now_seconds() + interval);
                }
                Asked::Again(error) => {
                    waiting.next_at = now_seconds() + waiting.interval.max(AFTER_ERROR);
                    may_pass = Some(error);
                }
                Asked::Over(error) => {
                    collection.waiting.remove(at);
                    collection.refused.push(error);
                }
            }
        }
        self.settle();
        if may_pass.is_some() {
            self.error = may_pass;
        }
    }

    /// The keys that the credentials still to come will be bound to.
    pub(crate) fn waiting_keys(&self) -> impl Iterator<Item = &HolderKey> {
        self.collection.iter().flat_map(|c| &c.waiting).flat_map(|w| &w.keys)
    }

    /// Take a credential that came off the list of those we wait for.
    pub(super) fn came(&mut self, index: usize, credential_id: String) {
        self.credential_ids.push(credential_id);
        if let Some(collection) = self.collection.as_mut().filter(|c| c.waiting.iter().any(|w| w.index == index)) {
            collection.waiting.retain(|w| w.index != index);
            self.settle();
        }
    }

    /// The state that follows from what came and what the offer still waits for.
    pub(super) fn settle(&mut self) {
        let collection = self.collection.as_ref();
        self.error = collection.map(|c| c.refused.join("; ")).filter(|error| !error.is_empty());
        self.check_at = collection.and_then(|c| c.waiting.iter().map(|w| w.next_at).min());
        self.state = match (self.check_at, self.credential_ids.is_empty()) {
            (Some(_), _) => OpenIdOfferState::Waiting,
            (None, false) => OpenIdOfferState::Done,
            (None, true) => OpenIdOfferState::Failed,
        };
        if self.state != OpenIdOfferState::Waiting {
            self.collection = None;
        }
    }
}
