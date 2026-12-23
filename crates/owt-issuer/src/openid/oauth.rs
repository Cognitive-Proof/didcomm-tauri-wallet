//! The authorization server: sign-ins and tokens.

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use owt_agent::error::problem;
use owt_agent::storage::{Entity, Stored};
use owt_agent::{AgentError, Result};
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::now_seconds;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use super::attestation::{attested, describe, Attested};
use super::{hash, proof, respond, Answer, OpenIdSession, Refusal, SignedIn, PRE_AUTHORIZED};
use crate::session::{random, Order, Session, SessionRecord, SessionState, Via};
use crate::{fault, Issuer};

/// How long a user has to sign in, and a wallet to use the code it got, in seconds.
/// From a wallet's request to the user's coming with it. Wallets send the user at once.
const REQUEST_TIME: u64 = 60;
/// For the user to sign in.
const SIGN_IN_TIME: u64 = 600;
/// For the wallet to redeem its code: FAPI 2.0 allows no more.
const CODE_TIME: u64 = 60;
/// How often a transaction code may be tried.
const MAX_TRIES: u32 = 5;
const REQUEST_URI: &str = "urn:ietf:params:oauth:request_uri:";

/// A wallet that waits for its user to sign in.
#[derive(Clone, Debug, PartialEq)]
pub struct SignIn {
    pub id: String,
    pub client_id: String,
    /// The kinds of credential it asks for.
    pub kinds: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SignInRecord {
    /// Not told to the wallet: only who comes with the request URI is sent on with it.
    id: String,
    /// A hash. None: the user came with it.
    request_uri: Option<String>,
    pub expires_at: u64,
    kinds: Vec<String>,
    state: Option<String>,
    client: SignedIn,
}

impl Entity for SignInRecord {
    const KIND: &'static str = "openid-sign-in";
    fn id(&self) -> String {
        self.id.clone()
    }
    fn tags(&self) -> owt_agent::storage::Tags {
        self.request_uri.iter().map(|uri| ("request-uri", uri.clone())).collect()
    }
}

type Parameters = HashMap<String, String>;

/// The parameters of a form: each at most once.
fn parameters(form: Vec<(String, String)>) -> std::result::Result<Parameters, Refusal> {
    let mut all = HashMap::new();
    for (name, value) in form {
        if all.contains_key(&name) {
            return Err(Refusal::new("invalid_request", format!("{} is given twice", crate::session::brief(&name))));
        }
        all.insert(name, value);
    }
    Ok(all)
}

fn required<'a>(parameters: &'a Parameters, name: &str) -> std::result::Result<&'a str, Refusal> {
    parameters.get(name).map(String::as_str).filter(|value| !value.is_empty()).ok_or_else(|| Refusal::new("invalid_request", format!("{name} is missing")))
}

/// Whether a client may be sent back to `asked`, having registered `registered`.
fn may_return(registered: &str, asked: &str) -> bool {
    let portless = |uri: &str| {
        let mut url = Url::parse(uri).ok().filter(|url| url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "[::1]")))?;
        url.set_port(None).ok()?;
        Some(url)
    };
    registered == asked || portless(registered).is_some_and(|url| Some(url) == portless(asked))
}

/// Who sent a request: what it says, or what was attested.
struct Sender {
    client_id: Option<String>,
    /// The thumbprint of the attested key.
    instance: Option<String>,
}

impl Sender {
    fn client_id(&self) -> std::result::Result<&str, Refusal> {
        self.client_id.as_deref().ok_or_else(|| Refusal::new("invalid_request", "client_id is missing"))
    }
}

impl SignedIn {
    /// Whether a request to redeem the code has all that goes with it.
    fn is_given(&self, form: &Parameters, sender: &Sender, jkt: &Option<String>) -> std::result::Result<(), Refusal> {
        let Some(verifier) = form.get("code_verifier") else { return Err(Refusal::new("invalid_grant", "code_verifier is missing")) };
        if sender.client_id()? != self.client_id
            || (self.instance.is_some() && self.instance != sender.instance)
            || required(form, "redirect_uri")? != self.redirect_uri
            || b64url_encode(Sha256::digest(verifier)) != self.code_challenge
        {
            return Err(Refusal::new("invalid_grant", "the code was given to another request"));
        }
        if self.jkt.is_some() && self.jkt != *jkt {
            return Err(Refusal::new("invalid_dpop_proof", "the code is bound to another key"));
        }
        Ok(())
    }
}

impl Issuer {
    fn sender(&self, headers: &HeaderMap, form: &Parameters) -> std::result::Result<Sender, Refusal> {
        let config = self.openid().map_err(Refusal::of("server_error"))?;
        let said = form.get("client_id").filter(|id| !id.is_empty()).cloned();
        if config.attesters.is_empty() {
            return Ok(Sender { client_id: said, instance: None });
        }
        let Attested { client_id, instance } = attested(&config.attesters, &self.inner.nonces, headers, config.issuer())?;
        if said.is_some_and(|said| said != client_id) {
            return Err(Refusal::client("invalid_client", "the client attestation is another client's"));
        }
        Ok(Sender { client_id: Some(client_id), instance: Some(instance) })
    }

    async fn push(&self, headers: &HeaderMap, form: Parameters) -> Answer {
        let config = self.openid().map_err(Refusal::of("server_error"))?;
        let invalid = |reason: &str| Refusal::new("invalid_request", reason);
        let sender = self.sender(headers, &form)?;
        let client_id = sender.client_id()?;
        let client = config.clients.iter().find(|client| client.id == client_id).ok_or_else(|| Refusal::new("invalid_client", "this client is not registered"))?;
        let redirect_uri = required(&form, "redirect_uri")?;
        if !client.redirect_uris.iter().any(|ours| may_return(ours, redirect_uri)) {
            return Err(invalid("this client is not registered with this redirect_uri"));
        }
        if required(&form, "response_type")? != "code" {
            return Err(Refusal::new("unsupported_response_type", "only code"));
        }
        let code_challenge = required(&form, "code_challenge")?;
        if form.get("code_challenge_method").map(String::as_str) != Some("S256") || code_challenge.len() != 43 {
            return Err(invalid("PKCE with S256 is required"));
        }
        if form.contains_key("request") || form.contains_key("request_uri") {
            return Err(invalid("request objects are not supported"));
        }
        if form.contains_key("authorization_details") {
            return Err(Refusal::new("invalid_authorization_details", "ask by scope"));
        }
        let mut kinds: Vec<String> = vec![];
        for scope in required(&form, "scope")?.split_ascii_whitespace() {
            self.openid_kind(scope).map_err(|_| Refusal::new("invalid_scope", format!("no credential is called {scope}")))?;
            if !kinds.iter().any(|kind| kind == scope) {
                kinds.push(scope.into());
            }
        }
        if kinds.is_empty() {
            return Err(Refusal::new("invalid_scope", "no credential is asked for"));
        }
        let shown = proof::dpop(&self.agent, &self.inner.nonces, headers, &config.at("par"), None).await?;
        let jkt = match (shown, form.get("dpop_jkt")) {
            (Some(shown), Some(said)) if shown != *said => return Err(Refusal::new("invalid_dpop_proof", "dpop_jkt is another key's")),
            (shown, said) => shown.or_else(|| said.cloned()),
        };
        let request_uri = random();
        let client = SignedIn {
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            code_challenge: code_challenge.into(),
            jkt,
            instance: sender.instance.clone(),
        };
        let record = SignInRecord {
            id: random(),
            request_uri: Some(hash(&request_uri)),
            expires_at: now_seconds() + REQUEST_TIME,
            kinds,
            state: form.get("state").cloned(),
            client,
        };
        self.agent.storage().insert(record).await.map_err(Refusal::of("server_error"))?;
        let body = json!({ "request_uri": format!("{REQUEST_URI}{request_uri}"), "expires_in": REQUEST_TIME });
        Ok((StatusCode::CREATED, Json(body)).into_response())
    }

    /// Send the user on to sign in.
    async fn authorize(&self, query: Parameters) -> Answer {
        let gone = || Refusal::new("invalid_request", "this request to sign in is not known, was used, or has expired: start again in the wallet");
        let request_uri = required(&query, "request_uri")?.strip_prefix(REQUEST_URI).ok_or_else(gone)?;
        let client_id = required(&query, "client_id")?;
        let storage = self.agent.storage();
        let found = storage.select::<SignInRecord>(&vec![("request-uri", hash(request_uri))]).await.map_err(Refusal::of("server_error"))?;
        let mut stored = found.into_iter().next().filter(|s| s.value.client.client_id == client_id && s.value.expires_at > now_seconds()).ok_or_else(gone)?;
        // Once
        stored.value.request_uri = None;
        stored.value.expires_at = now_seconds() + SIGN_IN_TIME;
        match storage.commit(vec![stored.put().map_err(Refusal::of("server_error"))?]).await {
            Err(AgentError::Conflict) => return Err(gone()),
            done => done.map_err(Refusal::of("server_error"))?,
        }
        let login = self.openid().ok().and_then(|config| config.login_url.clone());
        let mut login = login.ok_or_else(|| Refusal::of("server_error")(fault("no login_url")))?;
        login.query_pairs_mut().append_pair("sign_in", &stored.value.id);
        Ok((StatusCode::SEE_OTHER, [(header::LOCATION, login.to_string())]).into_response())
    }

    async fn sign_in_record(&self, id: &str) -> Result<Stored<SignInRecord>> {
        let stored: Option<Stored<SignInRecord>> = self.agent.storage().load(id).await?;
        // Not before the user came for it
        let stored = stored.filter(|s| s.value.request_uri.is_none() && s.value.expires_at > now_seconds());
        stored.ok_or_else(|| AgentError::NotFound("a wallet that waits for this sign-in: it was answered, or has expired".into()))
    }

    /// The sign-in that a user came to the `login_url` with: what to ask them about.
    pub async fn sign_in(&self, id: &str) -> Result<SignIn> {
        let SignInRecord { id, kinds, client, .. } = self.sign_in_record(id).await?.value;
        Ok(SignIn { id, client_id: client.client_id, kinds })
    }

    /// Give the wallet of a user who signed in, and agreed, credentials about them: of all the kinds it asked for or of
    /// some. Returns where to send the user.
    pub async fn approve_sign_in(&self, id: &str, orders: Vec<Order>) -> Result<(Session, String)> {
        let stored = self.sign_in_record(id).await?;
        self.check_orders(&orders)?;
        if let Some(order) = orders.iter().find(|order| !stored.value.kinds.contains(&order.kind)) {
            return Err(problem(format!("the wallet didn't ask for '{}'", order.kind)));
        }
        let code = random();
        let openid = OpenIdSession { code: Some(hash(&code)), signed_in: Some(Box::new(stored.value.client.clone())), ..Default::default() };
        let mut record = SessionRecord::new(orders, Via::OpenId(openid), SessionState::Offered, self.inner.config.lifetime);
        record.expires_at = record.expires_at.min(record.created_at + CODE_TIME);
        let session = record.session();
        let back = self.back(&stored.value, &[("code", &code)])?;
        self.agent.storage().commit(vec![stored.delete(), Stored::new(record).put()?]).await?;
        Ok((session, back))
    }

    /// Tell the wallet that the user didn't sign in, or gets nothing. Returns where to send the user.
    pub async fn refuse_sign_in(&self, id: &str) -> Result<String> {
        let stored = self.sign_in_record(id).await?;
        let back = self.back(&stored.value, &[("error", "access_denied")])?;
        self.agent.storage().commit(vec![stored.delete()]).await?;
        Ok(back)
    }

    fn back(&self, record: &SignInRecord, parameters: &[(&str, &str)]) -> Result<String> {
        let mut url = Url::parse(&record.client.redirect_uri).map_err(|_| problem("the wallet's redirect_uri is not a URL"))?;
        {
            let mut query = url.query_pairs_mut();
            query.extend_pairs(parameters);
            if let Some(state) = &record.state {
                query.append_pair("state", state);
            }
            query.append_pair("iss", self.openid()?.issuer());
        }
        Ok(url.to_string())
    }

    async fn token(&self, headers: &HeaderMap, form: Parameters) -> Answer {
        let config = self.openid().map_err(Refusal::of("server_error"))?;
        let sender = self.sender(headers, &form)?;
        let jkt = proof::dpop(&self.agent, &self.inner.nonces, headers, &config.at("token"), None).await?;
        if jkt.is_none() && !config.allow_bearer {
            return Err(Refusal::new("invalid_dpop_proof", "a DPoP proof is required"));
        }
        let grant = required(&form, "grant_type")?;
        if grant == "refresh_token" {
            return self.refresh(&form, &sender, jkt).await;
        }
        let code = match grant {
            PRE_AUTHORIZED => required(&form, "pre-authorized_code")?,
            "authorization_code" => required(&form, "code")?,
            _ => return Err(Refusal::new("unsupported_grant_type", "only an authorization code, a pre-authorized code or a refresh token")),
        };
        let bad = || Refusal::new("invalid_grant", "the code is not known, was used, or has expired");
        let found = self.agent.storage().select::<SessionRecord>(&vec![("code", hash(code))]).await.map_err(Refusal::of("server_error"))?;
        let record = found.into_iter().next().map(|s| s.value).filter(|s| s.state == SessionState::Offered && !s.is_over());
        let Some(record) = record else {
            self.used_again(code, &form, &sender, &jkt).await?;
            return Err(bad());
        };
        let Via::OpenId(openid) = &record.via else { return Err(bad()) };
        match (&openid.signed_in, grant == PRE_AUTHORIZED) {
            (None, true) => self.check_tx_code(&record.id, openid, form.get("tx_code").map(String::as_str)).await?,
            (Some(client), false) => {
                client.is_given(&form, &sender, &jkt)?;
            }
            _ => return Err(bad()),
        }
        let token = random();
        let lifetime = self.inner.config.lifetime.as_secs();
        let refresh = random();
        let exchange = |record: &mut SessionRecord| {
            let Via::OpenId(openid) = &mut record.via else { return Err(problem("not over OpenID4VCI")) };
            // Another request may have used it since, or used up the tries
            if openid.code.take() != Some(hash(code)) || record.state != SessionState::Offered {
                return Err(problem("the code is not known, was used, or has expired"));
            }
            if openid.signed_in.is_some() {
                openid.used_code = Some(hash(code));
            }
            openid.tx_code = None;
            openid.token = Some(hash(&token));
            openid.jkt = jkt.clone();
            openid.instance = sender.instance.clone();
            openid.token_until = now_seconds() + lifetime;
            record.expires_at = openid.token_until;
            // For who has to come back. Without a key that it is bound to, it would be good for whoever finds it
            let refreshes = jkt.is_some() && record.lines.iter().any(|line| line.order.claims.is_none());
            if refreshes {
                openid.refresh = Some(hash(&refresh));
                record.expires_at = now_seconds() + config.collect_within.as_secs().max(lifetime);
            }
            Ok(refreshes)
        };
        let refreshes = match self.inner.change(&self.agent, &record.id, exchange).await {
            Ok((_, refreshes)) => refreshes,
            Err(error) => {
                self.used_again(code, &form, &sender, &jkt).await?;
                return Err(Refusal::of("invalid_grant")(error));
            }
        };
        let mut answer = json!({ "access_token": token, "token_type": if jkt.is_some() { "DPoP" } else { "Bearer" }, "expires_in": lifetime });
        if refreshes {
            answer["refresh_token"] = json!(refresh);
        }
        Ok(Json(answer).into_response())
    }

    /// If this is the code of a sign-in that was used already, cancel what it gave (RFC 6749, 4.1.2): one of the two who had
    /// it is not the wallet. Only for who has all that goes with the code. Others got nothing for it, and could have seen it in
    /// a browser: they would only be in the wallet's way.
    async fn used_again(&self, code: &str, form: &Parameters, sender: &Sender, jkt: &Option<String>) -> std::result::Result<(), Refusal> {
        let found = self.agent.storage().select::<SessionRecord>(&vec![("used-code", hash(code))]).await.map_err(Refusal::of("server_error"))?;
        let Some(record) = found.into_iter().next().map(|s| s.value) else { return Ok(()) };
        let Via::OpenId(OpenIdSession { signed_in: Some(client), .. }) = &record.via else { return Ok(()) };
        if form.get("grant_type").map(String::as_str) != Some("authorization_code") || client.is_given(form, sender, jkt).is_err() {
            return Ok(());
        }
        let cancel = |record: &mut SessionRecord| {
            let over = record.is_over();
            let Via::OpenId(openid) = &mut record.via else { return Ok(()) };
            openid.token = None;
            openid.refresh = None;
            openid.token_until = 0;
            if !over && matches!(record.state, SessionState::Offered | SessionState::Issuing | SessionState::Deferred) {
                record.state = SessionState::Failed { reason: "the code of the sign-in was used twice".into() };
            }
            record.forget_claims();
            Ok(())
        };
        self.inner.change(&self.agent, &record.id, cancel).await.map_err(Refusal::of("server_error"))?;
        tracing::warn!(session = %record.id, "the code of a sign-in was used twice: its token is cancelled");
        Ok(())
    }

    /// A new access token, in place of the last one, for a wallet that waits for a credential.
    async fn refresh(&self, form: &Parameters, sender: &Sender, jkt: Option<String>) -> Answer {
        let given = required(form, "refresh_token")?;
        let bad = || problem("the refresh token is not known, has nothing left to get, or has expired");
        let found = self.agent.storage().select::<SessionRecord>(&vec![("refresh", hash(given))]).await.map_err(Refusal::of("server_error"))?;
        let record = found.into_iter().next().map(|s| s.value).ok_or_else(|| Refusal::of("invalid_grant")(bad()))?;
        if form.contains_key("scope") {
            return Err(Refusal::new("invalid_scope", "a refreshed token is good for what the last one was: leave out scope"));
        }
        let token = random();
        let lifetime = self.inner.config.lifetime.as_secs();
        let renew = |record: &mut SessionRecord| {
            // A session that was withdrawn is still told about
            let over = record.is_over() || record.lines.iter().all(|line| line.issued);
            let Via::OpenId(openid) = &mut record.via else { return Err(bad()) };
            if over || jkt.is_none() || openid.jkt != jkt {
                return Err(bad());
            }
            let another = |id: &String| openid.signed_in.as_ref().is_some_and(|client| client.client_id != *id);
            if sender.client_id.as_ref().is_some_and(another) || (openid.instance.is_some() && openid.instance != sender.instance) {
                return Err(problem("the refresh token was given to another client"));
            }
            openid.token = Some(hash(&token));
            openid.token_until = record.expires_at.min(now_seconds() + lifetime);
            Ok(openid.token_until.saturating_sub(now_seconds()))
        };
        let (_, expires_in) = self.inner.change(&self.agent, &record.id, renew).await.map_err(Refusal::of("invalid_grant"))?;
        // The same refresh token again: a new one could get lost on the way, and this one is of no use to others
        Ok(Json(json!({ "access_token": token, "token_type": "DPoP", "expires_in": expires_in, "refresh_token": given })).into_response())
    }

    async fn check_tx_code(&self, id: &str, openid: &OpenIdSession, given: Option<&str>) -> std::result::Result<(), Refusal> {
        let (given, ours) = match (given, &openid.tx_code) {
            (None, None) => return Ok(()),
            (Some(_), None) => return Err(Refusal::new("invalid_request", "this offer has no transaction code")),
            (None, Some(_)) => return Err(Refusal::new("invalid_request", "a transaction code is needed")),
            (Some(given), Some(ours)) => (given, ours),
        };
        // Counted before it is looked at, so that many tries at once are no more than one after another
        let count = |record: &mut SessionRecord| {
            let Via::OpenId(openid) = &mut record.via else { return Err(problem("not over OpenID4VCI")) };
            if openid.tries >= MAX_TRIES {
                return Err(problem("too many wrong transaction codes"));
            }
            openid.tries += 1;
            Ok(openid.tries)
        };
        let (_, tries) = self.inner.change(&self.agent, id, count).await.map_err(Refusal::of("invalid_grant"))?;
        if given == ours {
            return Ok(());
        }
        if tries == MAX_TRIES {
            let reason = "too many wrong transaction codes".to_string();
            self.inner.end(&self.agent, id, SessionState::Failed { reason }).await.map_err(Refusal::of("server_error"))?;
        }
        Err(Refusal::new("invalid_grant", "the transaction code is wrong"))
    }

    fn server_metadata(&self) -> Result<Value> {
        let config = self.openid()?;
        let mut grants = vec![PRE_AUTHORIZED, "refresh_token"];
        let mut metadata = json!({
            "issuer": config.issuer(),
            "token_endpoint": config.at("token"),
            "token_endpoint_auth_methods_supported": ["none"],
            // Without a sign-in there is nowhere to ask for one, but some wallets (walt.id's) refuse metadata that names none
            "response_types_supported": ["code"],
            "dpop_signing_alg_values_supported": super::HOLDER_ALGS,
            "pre-authorized_grant_anonymous_access_supported": config.attesters.is_empty(),
        });
        if !config.attesters.is_empty() {
            describe(&mut metadata, config.at("challenge"));
        }
        if self.signs_in() {
            grants.push("authorization_code");
            metadata["authorization_endpoint"] = json!(config.at("authorize"));
            metadata["pushed_authorization_request_endpoint"] = json!(config.at("par"));
            metadata["require_pushed_authorization_requests"] = json!(true);
            metadata["code_challenge_methods_supported"] = json!(["S256"]);
            metadata["authorization_response_iss_parameter_supported"] = json!(true);
            metadata["scopes_supported"] = json!(self.configurations().keys().collect::<Vec<_>>());
        }
        metadata["grant_types_supported"] = json!(grants);
        Ok(metadata)
    }
}

pub(super) async fn metadata(State(issuer): State<Issuer>) -> Response {
    match issuer.server_metadata() {
        Ok(metadata) => Json(metadata).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(super) async fn push(State(issuer): State<Issuer>, headers: HeaderMap, Form(form): Form<Vec<(String, String)>>) -> Response {
    let ours = issuer.clone();
    respond(issuer, async move { ours.push(&headers, parameters(form)?).await }).await
}

pub(super) async fn authorize(State(issuer): State<Issuer>, Query(query): Query<Vec<(String, String)>>) -> Response {
    let ours = issuer.clone();
    respond(issuer, async move { ours.authorize(parameters(query)?).await }).await
}

pub(super) async fn token(State(issuer): State<Issuer>, headers: HeaderMap, Form(form): Form<Vec<(String, String)>>) -> Response {
    let ours = issuer.clone();
    respond(issuer, async move { ours.token(&headers, parameters(form)?).await }).await
}

#[cfg(test)]
mod tests {
    use super::may_return;

    #[test]
    fn a_client_returns_where_it_is_registered() {
        assert!(may_return("https://wallet.example/cb", "https://wallet.example/cb"));
        assert!(may_return("http://127.0.0.1/cb", "http://127.0.0.1:49152/cb"));
        for (registered, asked) in [
            ("https://wallet.example/cb", "https://wallet.example:8443/cb"),
            ("https://wallet.example/cb", "https://wallet.example/cb?next=1"),
            ("http://127.0.0.1/cb", "http://127.0.0.1:49152/other"),
            ("http://127.0.0.1/cb", "https://127.0.0.1/cb"),
            ("http://127.0.0.1/cb", "http://127.0.0.1.evil.example/cb"),
            ("http://127.0.0.1/cb", "http://user@127.0.0.1/cb"),
            ("wallet:/cb", "wallet:/cb2"),
        ] {
            assert!(!may_return(registered, asked), "{asked}");
        }
    }
}
