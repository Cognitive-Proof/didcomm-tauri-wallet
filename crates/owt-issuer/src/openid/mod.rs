//! OpenID4VCI 1.0, as issuer and as its authorization server.
//!
//! - **An offer for someone** the service already knows ([`Issuer::offer_by_openid`]) carries a pre-authorized code: who has
//!   the link gets the credential. So ask for a transaction code too, and send it another way.
//! - **An offer for anyone** ([`Issuer::openid_invitation`]) says only what can be had. The wallet sends the user to
//!   [`OpenIdConfig::login_url`], where the service finds out who they are, and answers with the credentials' claims
//!   ([`Issuer::approve_sign_in`]).
//!
//! Tokens are bound to a key of the wallet (DPoP, RFC 9449), unless [`OpenIdConfig::allow_bearer`]. Authorization requests
//! are pushed (RFC 9126) with PKCE, by [`Client`]s that are registered. A DPoP proof is good once, and so is the code of a
//! sign-in: when its wallet uses it again, someone else may have been first, and the token it gave is cancelled.
//!
//! - **Batches**: a wallet may ask for several copies of a credential at once, each for another key, if
//!   [`OpenIdConfig::batch_size`] says so. It can then show each copy once, so that verifiers can't tell by its key and
//!   signature that it is the same holder's. Each copy is an [`Issuance`](crate::Issuance) of its own.
//! - **Deferred issuance**: an [`Order::later`] has no claims yet. The wallet is told to come back, the session becomes
//!   [`SessionState::Deferred`], and the service says what to issue with [`Issuer::provide`], or that it won't with
//!   [`Issuer::withdraw`].
//! - **Refresh tokens** let the wallet come back after its access token has expired, for up to
//!   [`OpenIdConfig::collect_within`]. So only who waits for a deferred credential gets one, and only with DPoP: it is good
//!   with the wallet's key alone. It is not for renewing a credential that was issued: that takes a new offer.
//! - **Encryption** of requests and responses, on top of TLS, is up to the wallet, unless
//!   [`OpenIdConfig::require_encryption`].
//!
//! Any wallet may ask, unless [`OpenIdConfig::attesters`] says who has to vouch for it: the high assurance profile (HAIP)
//! wants that.
//!
//! The endpoints are open to anyone: limit how often one address may call them, in front of the service.

mod attestation;
mod credential;
mod encryption;
mod oauth;
mod proof;

use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use owt_agent::error::problem;
use owt_agent::storage::{Entity, Stored, Tags};
use owt_agent::{Agent, AgentError, Result};
use owt_didcomm::encoding::b64url_encode;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use url::Url;

use crate::kinds::{all_types, CredentialKind, Format};
use crate::session::{random, Order, Session, SessionRecord, SessionState, Via};
use crate::{fault, is_fault, Issuer};

pub use attestation::Attester;
pub(crate) use encryption::RequestKey;
pub use oauth::SignIn;
pub(crate) use oauth::SignInRecord;
pub(crate) use proof::{forget_used, Nonces};

const PRE_AUTHORIZED: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
/// What wallets sign with, for DPoP and to prove that they hold a key.
const HOLDER_ALGS: [&str; 3] = ["EdDSA", "ES256", "Ed25519"];
const MAX_BODY_BYTES: usize = 64 * 1024;
const TX_CODE_LENGTH: u32 = 6;

/// A wallet that may ask users to sign in.
#[derive(Clone, Debug)]
pub struct Client {
    /// Its `client_id`: of a wallet that is attested, the `sub` of its attestation.
    pub id: String,
    /// Where it may be sent back to, exactly. For a loopback address (RFC 8252) the port may differ.
    pub redirect_uris: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct OpenIdConfig {
    /// The credential issuer identifier: where [`Issuer::openid_router`] is reached.
    url: Url,
    /// The name wallets show.
    pub name: Option<String>,
    /// Where the service signs users in. It gets the id of the [`SignIn`] as the parameter `sign_in`. None: nobody signs in.
    pub login_url: Option<Url>,
    pub clients: Vec<Client>,
    /// Who vouches for wallets. If there is any, then only wallets that one of them vouches for get credentials, be it with an
    /// offer or after signing in: no others can redeem a code.
    pub attesters: Vec<Attester>,
    /// Take wallets without DPoP. Whoever gets hold of a token can then use it.
    pub allow_bearer: bool,
    /// How many copies of a credential a wallet may ask for at once. 1: no batches.
    pub batch_size: usize,
    /// How long a wallet may take to come for a credential that was deferred, from when it got its first token. This is also
    /// the time the service has to provide the claims. Wallets without DPoP only have an access token's lifetime.
    pub collect_within: Duration,
    /// How often a wallet should ask whether a deferred credential is ready.
    pub poll_every: Duration,
    /// Give a wallet that asks again, with proofs of the same keys, the same credentials again while its access token is
    /// good, say because the first answer got lost. They are kept for that, with the session: until it is deleted. Off
    /// unless set: a credential is handed over once, and not kept.
    pub repeat: bool,
    /// Refuse to answer wallets that can't take credentials encrypted.
    pub require_encryption: bool,
}

impl OpenIdConfig {
    pub fn new(url: &str) -> Result<Self> {
        Ok(Self {
            url: our_url(url)?,
            name: None,
            login_url: None,
            clients: vec![],
            attesters: vec![],
            allow_bearer: false,
            batch_size: 1,
            collect_within: Duration::from_secs(30 * 24 * 60 * 60),
            poll_every: Duration::from_secs(60),
            repeat: false,
            require_encryption: false,
        })
    }

    /// The credential issuer identifier.
    pub fn issuer(&self) -> &str {
        self.url.as_str().trim_end_matches('/')
    }

    fn path(&self) -> &str {
        self.url.path().trim_end_matches('/')
    }

    fn at(&self, endpoint: &str) -> String {
        format!("{}/{endpoint}", self.issuer())
    }
}

/// An address of ours that others are to fetch from.
pub(crate) fn our_url(url: &str) -> Result<Url> {
    let url = Url::parse(url.trim_end_matches('/')).map_err(|_| problem(format!("{url} is not a URL")))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        return Err(problem(format!("{url} is not an https URL")));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(problem(format!("{url} has a query or a fragment")));
    }
    Ok(url)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIdOptions {
    /// Ask for a transaction code: six digits that the user types in, and got by another way than the link.
    pub tx_code: bool,
}

/// An offer for a wallet to pick up.
#[derive(Clone, Debug)]
pub struct OpenIdOffer {
    pub session: Session,
    /// To open on the wallet's device, or to show as a QR code. A secret: it is good for the credentials.
    pub link: String,
    pub tx_code: Option<String>,
}

/// What a session over OpenID4VCI goes by. Codes and tokens are kept as hashes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct OpenIdSession {
    code: Option<String>,
    /// The code of a sign-in, once it was used.
    #[serde(default)]
    used_code: Option<String>,
    token: Option<String>,
    /// When the access token expires.
    token_until: u64,
    refresh: Option<String>,
    tx_code: Option<String>,
    /// How often a transaction code was tried.
    tries: u32,
    /// The thumbprint of the key the token is bound to. None: a bearer token.
    jkt: Option<String>,
    /// The thumbprint of the key of the wallet that was attested, and got the token.
    #[serde(default)]
    instance: Option<String>,
    /// Of a session that began with a sign-in.
    signed_in: Option<Box<SignedIn>>,
}

/// What the wallet must show with the code of a sign-in.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct SignedIn {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    /// The key it said the token would be bound to.
    jkt: Option<String>,
    /// The thumbprint of the key of the wallet that was attested.
    #[serde(default)]
    instance: Option<String>,
}

impl OpenIdSession {
    pub fn tags(&self) -> Tags {
        let tag = |name, hash: &Option<String>| hash.clone().map(|hash| (name, hash));
        [tag("code", &self.code), tag("used-code", &self.used_code), tag("token", &self.token), tag("refresh", &self.refresh)].into_iter().flatten().collect()
    }
}

fn hash(secret: &str) -> String {
    b64url_encode(Sha256::digest(secret))
}

/// What is stored once for all processes with this storage: made now, if there is none.
async fn first_of<E: Entity>(agent: &Agent, make: impl Fn() -> E) -> Result<E> {
    for _ in 0..2 {
        let made = Stored::new(make());
        if let Some(stored) = agent.storage().load::<E>(&made.value.id()).await? {
            return Ok(stored.value);
        }
        match agent.storage().commit(vec![made.put()?]).await {
            // Another process was first: take its own
            Ok(()) | Err(AgentError::Conflict) => {}
            Err(error) => return Err(error),
        }
    }
    Err(fault(format!("no {}", E::KIND)))
}

impl Issuer {
    fn openid(&self) -> Result<&OpenIdConfig> {
        self.inner.config.openid.as_ref().ok_or_else(|| problem("this issuer has no OpenID4VCI configuration"))
    }

    /// Whether there is anything a user could sign in for.
    fn signs_in(&self) -> bool {
        self.openid().is_ok_and(|config| config.login_url.is_some() && !config.clients.is_empty())
    }

    /// Offer credentials to whoever has the link.
    pub async fn offer_by_openid(&self, orders: Vec<Order>, options: OpenIdOptions) -> Result<OpenIdOffer> {
        self.openid()?;
        self.check_orders(&orders)?;
        let code = random();
        let tx_code = options.tx_code.then(|| {
            // Below the largest multiple of the range, so that no code is likelier than another
            let range = 10u64.pow(TX_CODE_LENGTH);
            let number = std::iter::repeat_with(|| OsRng.next_u64()).find(|n| *n < u64::MAX - u64::MAX % range).expect("one in the end") % range;
            format!("{number:0width$}", width = TX_CODE_LENGTH as usize)
        });
        let ids: Vec<&str> = orders.iter().map(|order| order.kind.as_str()).collect();
        let mut grant = json!({ "pre-authorized_code": code });
        if tx_code.is_some() {
            grant["tx_code"] = json!({ "input_mode": "numeric", "length": TX_CODE_LENGTH });
        }
        let link = self.offer_link(&ids, json!({ PRE_AUTHORIZED: grant }))?;
        let via = Via::OpenId(OpenIdSession { code: Some(hash(&code)), tx_code: tx_code.clone(), ..Default::default() });
        let record = SessionRecord::new(orders, via, SessionState::Offered, self.inner.config.lifetime);
        let session = record.session();
        self.agent.storage().insert(record).await?;
        Ok(OpenIdOffer { session, link, tx_code })
    }

    /// A link that says which kinds can be had after signing in. It is the same for everyone, and doesn't expire.
    pub fn openid_invitation(&self, kinds: &[&str]) -> Result<String> {
        if !self.signs_in() {
            return Err(problem("nobody can sign in: there is no login_url, or no client"));
        }
        for id in kinds {
            self.openid_kind(id)?;
        }
        self.offer_link(kinds, json!({ "authorization_code": {} }))
    }

    fn offer_link(&self, kinds: &[&str], grants: Value) -> Result<String> {
        if kinds.is_empty() {
            return Err(problem("an offer of no credential"));
        }
        let offer = json!({ "credential_issuer": self.openid()?.issuer(), "credential_configuration_ids": kinds, "grants": grants });
        let mut link = Url::parse("openid-credential-offer://").expect("a URL");
        link.query_pairs_mut().append_pair("credential_offer", &offer.to_string());
        Ok(link.to_string())
    }

    fn openid_kind(&self, id: &str) -> Result<&CredentialKind> {
        let kind = self.inner.kind(id)?;
        if matches!(kind.format, Format::Jwt { .. }) {
            return Err(problem(format!("'{id}' can't be issued over OpenID4VCI, which has no vc+jwt")));
        }
        Ok(kind)
    }

    fn check_orders(&self, orders: &[Order]) -> Result<()> {
        if orders.is_empty() {
            return Err(problem("an offer of no credential"));
        }
        for (i, order) in orders.iter().enumerate() {
            if orders[..i].iter().any(|other| other.kind == order.kind) {
                return Err(problem(format!("'{}' is offered twice at once", order.kind)));
            }
            let kind = self.openid_kind(&order.kind)?;
            if let Some(claims) = &order.claims {
                self.inner.check_claims(kind, claims)?;
            }
        }
        Ok(())
    }

    /// The endpoints wallets use. Their paths are absolute, since the metadata belongs at the root of the host: merge this
    /// into the service's router, and don't nest it.
    pub fn openid_router(&self) -> Result<Router> {
        let path = self.openid()?.path();
        let issuer = "/.well-known/openid-credential-issuer";
        let server = "/.well-known/oauth-authorization-server";
        let mut router = Router::new()
            .route(&format!("{issuer}{path}"), get(credential::metadata))
            .route(&format!("{server}{path}"), get(oauth::metadata))
            .route(&format!("{path}/token"), post(oauth::token))
            .route(&format!("{path}/nonce"), post(credential::nonce))
            .route(&format!("{path}/credential"), post(credential::credential))
            .route(&format!("{path}/deferred_credential"), post(credential::deferred))
            .route(&format!("{path}/notification"), post(credential::notification));
        if !path.is_empty() {
            // Where drafts had it
            router = router.route(&format!("{path}{issuer}"), get(credential::metadata)).route(&format!("{path}{server}"), get(oauth::metadata));
        }
        if !self.openid()?.attesters.is_empty() {
            router = router.route(&format!("{path}/challenge"), post(attestation::challenge));
        }
        if self.signs_in() {
            router = router.route(&format!("{path}/par"), post(oauth::push)).route(&format!("{path}/authorize"), get(oauth::authorize));
        }
        Ok(router.layer(DefaultBodyLimit::max(MAX_BODY_BYTES)).with_state(self.clone()))
    }

    fn configurations(&self) -> Map<String, Value> {
        let mut all = Map::new();
        for kind in self.inner.config.kinds.iter().filter(|kind| !matches!(kind.format, Format::Jwt { .. })) {
            let alg = self.inner.alg(&kind.signer);
            let mut configuration = match &kind.format {
                Format::SdJwt { vct, .. } => json!({
                    "format": "dc+sd-jwt", "vct": vct,
                    "cryptographic_binding_methods_supported": ["did:key", "jwk"],
                    "credential_signing_alg_values_supported": [alg],
                }),
                Format::Mdoc { doc_type, .. } => json!({
                    "format": "mso_mdoc", "doctype": doc_type,
                    "cryptographic_binding_methods_supported": ["cose_key", "jwk"],
                    "credential_signing_alg_values_supported": [if alg == "ES256" { -7 } else { -8 }],
                }),
                Format::JsonLd { contexts, types, proof_type } => json!({
                    "format": "ldp_vc",
                    // Without contexts given inline: Credo leaves out a configuration that has one
                    "credential_definition": { "@context": contexts.iter().filter(|c| c.is_string()).collect::<Vec<_>>(), "type": all_types(types) },
                    "cryptographic_binding_methods_supported": ["did:key"],
                    "credential_signing_alg_values_supported": [proof_type],
                }),
                Format::Jwt { .. } => continue,
            };
            configuration["scope"] = json!(kind.id);
            let mut algs = HOLDER_ALGS.to_vec();
            if matches!(kind.format, Format::JsonLd { .. }) {
                // Not an algorithm, but the only name by which Credo finds that it can sign with Ed25519 for an ldp_vc
                algs.push("Ed25519Signature2018");
            }
            configuration["proof_types_supported"] = json!({ "jwt": { "proof_signing_alg_values_supported": algs } });
            if let Some(name) = &kind.name {
                configuration["credential_metadata"] = json!({ "display": [{ "name": name }] });
            }
            all.insert(kind.id.clone(), configuration);
        }
        all
    }
}

/// An error as OAuth has them.
#[derive(Debug)]
struct Refusal {
    status: StatusCode,
    error: &'static str,
    description: String,
    /// For `WWW-Authenticate`: the token was at fault.
    authenticate: bool,
}

impl Refusal {
    fn new(error: &'static str, description: impl Into<String>) -> Self {
        Self { status: StatusCode::BAD_REQUEST, error, description: description.into(), authenticate: false }
    }

    fn token(error: &'static str, description: impl Into<String>) -> Self {
        Self { status: StatusCode::UNAUTHORIZED, authenticate: true, ..Self::new(error, description) }
    }

    /// The wallet is not who it says.
    fn client(error: &'static str, description: impl Into<String>) -> Self {
        Self { status: StatusCode::UNAUTHORIZED, ..Self::new(error, description) }
    }

    /// `error` for what is wrong with a request; what is wrong with us is logged, and not told.
    fn of(error: &'static str) -> impl Fn(AgentError) -> Self {
        move |cause| {
            if is_fault(&cause) {
                tracing::error!(error = %cause, "OpenID4VCI");
                return Self { status: StatusCode::INTERNAL_SERVER_ERROR, ..Self::new("server_error", "try again later") };
            }
            Self::new(error, cause.to_string())
        }
    }
}

type Answer = std::result::Result<Response, Refusal>;

/// Run a request on its own task: a wallet that hangs up doesn't stop it halfway. Each answer carries a fresh DPoP nonce,
/// and a challenge for the next proof of an attestation.
async fn respond(issuer: Issuer, answer: impl std::future::Future<Output = Answer> + Send + 'static) -> Response {
    let answer = tokio::spawn(answer).await.unwrap_or_else(|_| Err(Refusal::of("server_error")(AgentError::Storage("a request did not finish".into()))));
    let mut response = answer.unwrap_or_else(|refusal| {
        let Refusal { status, error, description, authenticate } = refusal;
        let mut response = (status, Json(json!({ "error": error, "error_description": description }))).into_response();
        if authenticate {
            let challenge = format!("DPoP error=\"{error}\", algs=\"{}\"", HOLDER_ALGS.join(" "));
            response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_str(&challenge).expect("ASCII"));
        }
        response
    });
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(nonce) = HeaderValue::from_str(&issuer.inner.nonces.make(proof::Purpose::Dpop)) {
        headers.insert("DPoP-Nonce", nonce);
    }
    if issuer.openid().is_ok_and(|config| !config.attesters.is_empty()) {
        if let Ok(challenge) = HeaderValue::from_str(&issuer.inner.nonces.make(proof::Purpose::Attestation)) {
            headers.insert(attestation::CHALLENGE, challenge);
        }
    }
    response
}

fn one_header<'a>(headers: &'a HeaderMap, name: &str) -> std::result::Result<Option<&'a str>, Refusal> {
    let mut all = headers.get_all(name).iter();
    match (all.next(), all.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => value.to_str().map(Some).map_err(|_| Refusal::new("invalid_request", format!("the header {name} is not text"))),
        _ => Err(Refusal::new("invalid_request", format!("more than one header {name}"))),
    }
}
