//! OpenID4VP 1.0, as verifier: a link (or QR code) to a signed request object, which the wallet answers with an HTTP POST.
//!
//! What a wallet presents is bound to our client identifier and to the session's nonce (an mdoc also to the address it
//! answers to, and to the key it encrypts to).
//!
//! In a cross-device flow the one who answers need not be the one who was shown the link: OpenID4VP can't tell. In a
//! same-device flow, give a `redirect_uri` and take the result only from who comes back with its `response_code`
//! ([`Verifier::returned`]).

use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use owt_agent::error::problem;
use owt_agent::storage::Stored;
use owt_agent::{AgentError, Result};
use owt_didcomm::did::{did_of, resolve_local};
use owt_didcomm::jws::sign_jwt_with;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{P256KeyPair, SigningKey};
use owt_vc::dcql::DcqlQuery;
use owt_vc::transaction;
use owt_vc::x509::Certificate;
use serde_json::{json, Map, Value};
use url::Url;

use crate::check::invalid;
use crate::session::{brief, random, Question, Session, SessionRecord, SessionState, Via};
use crate::Verifier;

const REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";
/// An mdoc with a portrait takes a few hundred kilobytes.
const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024;

/// Who we are to wallets, and where they reach us.
#[derive(Clone)]
pub struct OpenIdConfig {
    /// Where [`Verifier::openid_router`] is mounted.
    url: Url,
    client_id: String,
    /// The request object's header: how to find the key.
    header: Map<String, Value>,
    key: SigningKey,
    name: Option<String>,
}

impl OpenIdConfig {
    /// A verifier known by its DID: `key` is its key `kid` (a DID URL), for authentication.
    pub fn with_did(url: &str, kid: &str, key: SigningKey) -> Result<Self> {
        let did = did_of(kid);
        if !did.starts_with("did:") || did == kid {
            return Err(problem(format!("{kid} is not a DID URL of a key")));
        }
        // Of a DID that takes no fetching we can tell now
        if let Ok(doc) = resolve_local(did) {
            if doc.authentication_key(kid).is_none_or(|method| method.key != key.public()) {
                return Err(problem(format!("the key is not {kid}")));
            }
        }
        Self::new(url, format!("decentralized_identifier:{did}"), json!({ "kid": kid }), key)
    }

    /// A verifier known by a DNS name, that its certificate vouches for: the host of `url`. `chain` is leaf first, and
    /// needs no root.
    pub fn with_dns_name(url: &str, chain: &[Certificate], key: SigningKey) -> Result<Self> {
        let host = Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_string)).unwrap_or_default();
        let leaf = Self::leaf(chain, &key)?;
        if !leaf.dns_names().iter().any(|name| name.eq_ignore_ascii_case(&host)) {
            return Err(problem(format!("the certificate of {} is not for {host}", leaf.subject())));
        }
        Self::new(url, format!("x509_san_dns:{host}"), x5c(chain), key)
    }

    /// A verifier known by its certificate.
    pub fn with_certificate(url: &str, chain: &[Certificate], key: SigningKey) -> Result<Self> {
        let leaf = Self::leaf(chain, &key)?;
        Self::new(url, format!("x509_hash:{}", leaf.sha256()), x5c(chain), key)
    }

    /// The name that wallets show, as our own claim.
    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    fn leaf<'a>(chain: &'a [Certificate], key: &SigningKey) -> Result<&'a Certificate> {
        let leaf = chain.first().ok_or_else(|| problem("no certificate"))?;
        if leaf.public_key().map_err(invalid)? != key.public() {
            return Err(problem(format!("the key is not that of the certificate of {}", leaf.subject())));
        }
        Ok(leaf)
    }

    fn new(url: &str, client_id: String, key_header: Value, key: SigningKey) -> Result<Self> {
        let url = Url::parse(url.trim_end_matches('/')).map_err(|_| problem(format!("{url} is not a URL")))?;
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if url.scheme() != "https" && !(url.scheme() == "http" && local) {
            return Err(problem(format!("{url}: wallets answer over https only")));
        }
        let mut header = Map::from_iter([("typ".to_string(), json!(REQUEST_OBJECT_TYP))]);
        header.extend(key_header.as_object().cloned().unwrap_or_default());
        Ok(Self { url, client_id, header, key, name: None })
    }

    fn place(&self, kind: &str, id: &str) -> String {
        format!("{}/{kind}/{id}", self.url.as_str().trim_end_matches('/'))
    }
}

fn x5c(chain: &[Certificate]) -> Value {
    json!({ "x5c": chain.iter().map(Certificate::to_base64).collect::<Vec<_>>() })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResponseMode {
    /// `direct_post.jwt`: encrypted to a key of the session.
    #[default]
    Encrypted,
    /// `direct_post`.
    Plain,
}

#[derive(Clone, Debug, Default)]
pub struct OpenIdOptions {
    pub response_mode: ResponseMode,
    /// Where the wallet sends the user after it answered, on the same device. It gets a `response_code` parameter.
    pub redirect_uri: Option<String>,
    /// What the holder is to agree to, such as a payment: objects with a `type`, the `credential_ids` of the Credential
    /// Queries whose credential may be used for it (SD-JWT VCs, and mdocs whose issuer lets them
    /// agree to that type, each to one transaction of it), and what else the type has. An answer that doesn't
    /// agree to each is refused; who agreed is in [`crate::PresentedCredential::agreed_to`]. Wallets refuse types they
    /// don't know.
    pub transaction_data: Vec<Value>,
}

/// A request for a wallet to pick up.
#[derive(Clone, Debug)]
pub struct OpenIdRequest {
    pub session: Session,
    /// To open on the wallet's device, or to show as a QR code.
    pub link: String,
}

impl Verifier {
    fn openid(&self) -> Result<&OpenIdConfig> {
        self.inner.config.openid.as_ref().ok_or_else(|| problem("this verifier has no OpenID4VP configuration"))
    }

    /// The endpoints wallets use, to nest at the URL of [`OpenIdConfig`].
    pub fn openid_router(&self) -> Router {
        Router::new()
            .route("/request/{id}", get(request_object).post(request_object_for))
            .route("/response/{id}", post(answer))
            .layer(axum::extract::DefaultBodyLimit::max(MAX_ANSWER_BYTES))
            .with_state(self.clone())
    }

    /// Ask whoever opens the link for credentials, with a DCQL query.
    pub async fn request_by_openid(&self, query: Value, options: OpenIdOptions) -> Result<OpenIdRequest> {
        let config = self.openid()?;
        let asked = DcqlQuery::to_ask(&query).map_err(invalid)?;
        let transaction_data = options.transaction_data.iter().map(|t| transaction::encode(t, &asked)).collect::<owt_vc::Result<Vec<_>>>().map_err(invalid)?;
        if let Some(uri) = &options.redirect_uri {
            Url::parse(uri).map_err(|_| problem(format!("{uri} is not a URL")))?;
        }
        let encrypted = options.response_mode == ResponseMode::Encrypted;
        let via = Via::OpenId {
            response_uri: String::new(),
            state: random(),
            encryption: encrypted.then(P256KeyPair::generate),
            encrypted,
            redirect_uri: options.redirect_uri,
            response_code: random(),
            transaction_data,
        };
        let mut record = SessionRecord::new(Question::Dcql(query), config.client_id.clone(), via, self.inner.config.lifetime);
        if let Via::OpenId { response_uri, .. } = &mut record.via {
            *response_uri = config.place("response", &record.id);
        }
        let mut link = Url::parse("openid4vp://").expect("a URL");
        link.query_pairs_mut().append_pair("client_id", &config.client_id).append_pair("request_uri", &config.place("request", &record.id));
        let session = record.session();
        self.agent.storage().insert(record).await?;
        Ok(OpenIdRequest { session, link: link.to_string() })
    }

    /// The session of a user who came back to `redirect_uri` with this `response_code`: that it is the one who answered.
    pub async fn returned(&self, id: &str, response_code: &str) -> Result<Session> {
        let record = self.openid_session(id).await?;
        match &record.via {
            Via::OpenId { response_code: ours, redirect_uri: Some(_), .. } if ours == response_code => Ok(record.session()),
            _ => Err(problem("not the response code of this session")),
        }
    }

    async fn openid_session(&self, id: &str) -> Result<SessionRecord> {
        let stored: Option<Stored<SessionRecord>> = self.agent.storage().load(id).await?;
        stored
            .map(|s| s.value)
            .filter(|s| matches!(s.via, Via::OpenId { .. }))
            .ok_or_else(|| AgentError::NotFound(format!("verification session {}", brief(id))))
    }

    /// The signed request of a session that still waits for its answer.
    async fn request_object(&self, id: &str, wallet_nonce: Option<&str>) -> Result<String> {
        let config = self.openid()?;
        let record = self.openid_session(id).await?;
        if record.state != SessionState::Requested || record.is_over() {
            return Err(problem("this request was already answered, or has expired"));
        }
        let (Via::OpenId { response_uri, state, encryption, encrypted, transaction_data, .. }, Question::Dcql(query)) = (&record.via, &record.question) else {
            return Err(problem("not an OpenID4VP request"));
        };
        let mut metadata = json!({
            "vp_formats_supported": {
                "dc+sd-jwt": { "sd-jwt_alg_values": ["EdDSA", "Ed25519", "ES256"], "kb-jwt_alg_values": ["EdDSA", "Ed25519", "ES256"] },
                "mso_mdoc": { "issuerauth_alg_values": [-7, -8, -35], "deviceauth_alg_values": [-7, -8] },
            },
        });
        if let Some(name) = &config.name {
            metadata["client_name"] = json!(name);
        }
        if let Some(key) = encryption {
            let mut jwk = key.public().to_jwk();
            jwk["use"] = json!("enc");
            jwk["alg"] = json!("ECDH-ES");
            jwk["kid"] = json!(record.id);
            metadata["jwks"] = json!({ "keys": [jwk] });
            metadata["encrypted_response_enc_values_supported"] = json!(["A128GCM", "A256GCM"]);
        }
        let mut claims = json!({
            // No `iss`: wallets are to ignore it, and Credo wants the bare DID there
            "aud": "https://self-issued.me/v2",
            "client_id": config.client_id,
            "response_type": "vp_token",
            "response_mode": if *encrypted { "direct_post.jwt" } else { "direct_post" },
            "response_uri": response_uri,
            "nonce": record.nonce,
            "state": state,
            "dcql_query": query,
            "client_metadata": metadata,
            "iat": now_seconds(),
            "exp": record.expires_at,
        });
        if !transaction_data.is_empty() {
            claims["transaction_data"] = json!(transaction_data);
        }
        if let Some(nonce) = wallet_nonce {
            claims["wallet_nonce"] = json!(nonce);
        }
        Ok(sign_jwt_with(&config.header, &claims, &config.key)?)
    }

    /// Take a wallet's answer. Returns where to send the user.
    async fn answer(&self, id: &str, form: &HashMap<String, String>) -> Result<Option<String>> {
        let record = self.openid_session(id).await?;
        let Via::OpenId { state, encryption, encrypted, redirect_uri, response_code, .. } = &record.via else { unreachable!("an OpenID4VP session") };
        let answer: Map<String, Value> = match (form.get("response"), encryption) {
            (Some(jwe), Some(key)) => serde_json::from_slice(&key.decrypt(jwe)?).map_err(|_| problem("the encrypted answer is not a JSON object"))?,
            // The key is gone, or there was none
            (Some(_), None) if *encrypted => return Err(problem("this request was already answered")),
            (Some(_), None) => return Err(problem("an encrypted answer, but we asked for a plain one")),
            (None, _) => {
                let mut answer: Map<String, Value> = form.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
                if let Some(vp_token) = form.get("vp_token") {
                    if *encrypted {
                        return Err(problem("we asked for an encrypted answer"));
                    }
                    answer.insert("vp_token".into(), serde_json::from_str(vp_token).map_err(|_| problem("the vp_token is not JSON"))?);
                }
                answer
            }
        };
        // Before the session is used up: who hasn't read the request can't answer it, nor spoil it
        if answer.get("state").and_then(Value::as_str) != Some(state.as_str()) {
            return Err(problem("the state is not that of the request"));
        }
        let vp_token = answer.get("vp_token");
        let error = answer.get("error").and_then(Value::as_str);
        if vp_token.is_none() && error.is_none() {
            return Err(problem("neither a vp_token nor an error"));
        }
        let taken = self.inner.take(&self.agent, id).await?;
        let session = match (error, vp_token) {
            (Some(error), _) => {
                let description = answer.get("error_description").and_then(Value::as_str);
                let reason = brief(&description.map_or(error.to_string(), |d| format!("{error}: {d}")));
                self.inner.finish(&self.agent, id, SessionState::Declined { reason }).await?
            }
            (None, vp_token) => {
                let checked = self.inner.check_vp_token(&self.agent, &taken, vp_token.unwrap_or(&Value::Null)).await;
                self.inner.settle(&self.agent, id, checked).await?
            }
        };
        if let SessionState::Failed { reason } = session.state {
            return Err(problem(reason));
        }
        Ok(redirect_uri.as_ref().and_then(|uri| {
            let mut uri = Url::parse(uri).ok()?;
            uri.query_pairs_mut().append_pair("response_code", response_code);
            Some(uri.to_string())
        }))
    }
}

fn refusal(error: AgentError) -> Response {
    let status = match error {
        AgentError::NotFound(_) => StatusCode::NOT_FOUND,
        AgentError::Protocol(_) | AgentError::DidComm(_) => StatusCode::BAD_REQUEST,
        _ => {
            tracing::error!(%error, "OpenID4VP");
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "server_error" }))).into_response();
        }
    };
    (status, Json(json!({ "error": "invalid_request", "error_description": error.to_string() }))).into_response()
}

async fn request_object(State(verifier): State<Verifier>, Path(id): Path<String>) -> Response {
    send_request_object(&verifier, &id, None).await
}

/// `request_uri_method=post`: the wallet may add a nonce of its own.
async fn request_object_for(State(verifier): State<Verifier>, Path(id): Path<String>, Form(form): Form<HashMap<String, String>>) -> Response {
    send_request_object(&verifier, &id, form.get("wallet_nonce").map(String::as_str)).await
}

async fn send_request_object(verifier: &Verifier, id: &str, wallet_nonce: Option<&str>) -> Response {
    match verifier.request_object(id, wallet_nonce).await {
        Ok(jwt) => ([(header::CONTENT_TYPE, format!("application/{REQUEST_OBJECT_TYP}")), (header::CACHE_CONTROL, "no-store".into())], jwt).into_response(),
        Err(error) => refusal(error),
    }
}

async fn answer(State(verifier): State<Verifier>, Path(id): Path<String>, Form(form): Form<HashMap<String, String>>) -> Response {
    // On its own task: a wallet that hangs up doesn't stop the check of the answer it gave
    let answered = tokio::spawn(async move { verifier.answer(&id, &form).await }).await;
    let headers = [(header::CACHE_CONTROL, "no-store")];
    match answered {
        Ok(Ok(Some(redirect_uri))) => (headers, Json(json!({ "redirect_uri": redirect_uri }))).into_response(),
        Ok(Ok(None)) => (headers, Json(json!({}))).into_response(),
        Ok(Err(error)) => refusal(error),
        Err(_) => refusal(AgentError::Storage("the check did not finish".into())),
    }
}
