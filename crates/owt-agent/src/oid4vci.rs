//! OpenID for Verifiable Credential Issuance (OpenID4VCI 1.0), as wallet: credential offers by value or by
//! reference, the pre-authorized code flow (with a transaction code when the issuer asks for one) and the
//! authorization code flow (the user signs in with the issuer), and SD-JWT VC (`dc+sd-jwt`) credentials bound to a
//! fresh key of their own (Ed25519, or P-256 for an issuer that takes ES256 only), proved with a `jwt` proof.
//!
//! [`Agent::receive_openid_offer`] reads an offer link (`openid-credential-offer://…`), fetches the issuer's metadata
//! and keeps the offer; nothing is requested until [`Agent::accept_openid_offer`], or for an offer that needs a
//! sign-in, [`Agent::begin_openid_sign_in`] and [`Agent::complete_openid_sign_in`] (PAR, PKCE with S256, and the
//! `iss` of the answer checked). Tokens are DPoP-bound (RFC 9449, with a fresh Ed25519 or P-256 key per offer) when
//! the authorization server supports it, as HAIP issuers require. Not yet: deferred issuance, encrypted credential
//! responses, and formats other than SD-JWT VC.
//!
//! Every URL must be https, except on the loopback interface (127.0.0.1, ::1, localhost), where test issuers run.

use owt_didcomm::did::key::did_key_url;
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{Ed25519KeyPair, P256KeyPair, PublicKey, SigningKey};
use owt_vc::sdjwt::SdJwt;
use reqwest::header::AUTHORIZATION;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use serde_json::{json, Map, Value};
use url::Url;

use crate::agent::{Agent, AgentEvent};
use crate::credentials::{problem, CredentialSummary};
use crate::error::Result;
use crate::store::{CredentialRecord, HolderKey, StoredCredential};

pub const OFFER_SCHEME: &str = "openid-credential-offer";
/// The link schemes of credential offers: OpenID4VCI's, and HAIP's.
pub const OFFER_SCHEMES: &[&str] = &[OFFER_SCHEME, "haip-vci"];
const PRE_AUTHORIZED_GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const AUTHORIZATION_CODE_GRANT: &str = "authorization_code";
const PROOF_TYP: &str = "openid4vci-proof+jwt";
/// Credential formats we take: SD-JWT VC, under its 1.0 name and the earlier one.
const SD_JWT_FORMATS: &[&str] = &["dc+sd-jwt", "vc+sd-jwt"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenIdOfferState {
    /// Waiting for the user.
    OfferReceived,
    Done,
    Declined,
    Failed,
}

/// A credential an offer names, as the issuer's metadata describes it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OfferedCredential {
    pub configuration_id: String,
    pub format: String,
    pub vct: Option<String>,
    /// The issuer's name for it, if it gives one.
    pub name: Option<String>,
    /// Why we can't take it, if we can't.
    pub unsupported: Option<String>,
}

/// What the issuer says the user must type: the transaction code it sent them another way (an email, a text).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxCode {
    /// `numeric` or `text`.
    pub input_mode: String,
    pub length: Option<u64>,
    pub description: Option<String>,
}

/// An OpenID4VCI credential offer we hold.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpenIdOffer {
    pub id: String,
    /// The Credential Issuer Identifier (an https URL).
    pub credential_issuer: String,
    /// The issuer's display name, if its metadata has one.
    pub issuer_name: Option<String>,
    pub credentials: Vec<OfferedCredential>,
    /// Set when the user must type a transaction code to accept.
    pub tx_code: Option<TxCode>,
    /// Set when the issuer wants the user to sign in with it first (the authorization code flow): see
    /// [`Agent::begin_openid_sign_in`].
    #[serde(default)]
    pub sign_in: bool,
    pub state: OpenIdOfferState,
    pub error: Option<String>,
    /// The credentials it brought.
    #[serde(default)]
    pub credential_ids: Vec<String>,
    pub created_at: u64,
    // How to redeem it: kept out of what the app shows
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pre_authorized_code: Option<String>,
    #[serde(default)]
    token_endpoint: String,
    #[serde(default)]
    credential_endpoint: String,
    #[serde(default)]
    nonce_endpoint: Option<String>,
    #[serde(default)]
    notification_endpoint: Option<String>,
    /// Each configuration's binding methods (`did:key`, `jwk`), in offer order.
    #[serde(default)]
    binding_methods: Vec<Vec<String>>,
    /// Each configuration's proof signing algorithms, in offer order.
    #[serde(default)]
    proof_algs: Vec<Vec<String>>,
    /// The algorithm to bind tokens with (DPoP), when the authorization server supports DPoP with one we have.
    #[serde(default)]
    dpop_alg: Option<String>,
    // For the sign-in: the issuer's state for the offer, the authorization server and its endpoints, and each
    // configuration's scope
    #[serde(default)]
    issuer_state: Option<String>,
    #[serde(default)]
    authorization_server: Option<String>,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    par_endpoint: Option<String>,
    #[serde(default)]
    iss_in_response: bool,
    #[serde(default)]
    scopes: Vec<Option<String>>,
    /// A sign-in under way: what the answer must match, and the key the token will be bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<PendingSignIn>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingSignIn {
    state: String,
    code_verifier: String,
    redirect_uri: String,
    dpop_key: Option<SigningKey>,
}

impl OpenIdOffer {
    /// What the app shows: everything but how to redeem it.
    pub fn public(&self) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or_default();
        if let Some(map) = value.as_object_mut() {
            for key in [
                "pre_authorized_code",
                "token_endpoint",
                "credential_endpoint",
                "nonce_endpoint",
                "notification_endpoint",
                "binding_methods",
                "proof_algs",
                "dpop_alg",
                "issuer_state",
                "authorization_server",
                "authorization_endpoint",
                "par_endpoint",
                "iss_in_response",
                "scopes",
                "pending",
            ] {
                map.remove(key);
            }
        }
        value
    }
}

/// Whether a link is an OpenID4VCI credential offer.
pub fn is_offer_link(link: &str) -> bool {
    let link = link.trim();
    OFFER_SCHEMES.iter().any(|s| link.starts_with(&format!("{s}:"))) || Url::parse(link).is_ok_and(|u| u.query_pairs().any(|(k, _)| k == "credential_offer" || k == "credential_offer_uri"))
}

/// https, or http on the loopback interface only.
pub(crate) fn checked_url(url: &str, what: &str) -> Result<Url> {
    let parsed = Url::parse(url).map_err(|_| problem(format!("the {what} is not a URL: {url}")))?;
    let loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if loopback => Ok(parsed),
        _ => Err(problem(format!("the {what} must be an https URL: {url}"))),
    }
}

/// A well-known URL for an identifier with a path: `/.well-known/<name>` goes between the host and the path.
fn well_known(identifier: &Url, name: &str) -> Url {
    let mut url = identifier.clone();
    let path = identifier.path().trim_end_matches('/');
    url.set_path(&format!("/.well-known/{name}{path}"));
    url.set_query(None);
    url
}

fn display_name(display: Option<&Value>) -> Option<String> {
    let list = display?.as_array()?;
    let pick = list.iter().find(|d| d.get("locale").and_then(Value::as_str).is_some_and(|l| l.starts_with("en"))).or(list.first())?;
    pick.get("name").and_then(Value::as_str).map(str::to_string)
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

impl Agent {
    async fn get_json(&self, url: &Url) -> Result<Value> {
        let response = self.inner.http.get(url.clone()).header("accept", "application/json").send().await?;
        if !response.status().is_success() {
            return Err(problem(format!("{url} answered {}", response.status())));
        }
        response.json().await.map_err(|e| problem(format!("{url} did not answer JSON: {e}")))
    }

    /// The issuer's metadata: at the 1.0 well-known location, else where earlier drafts put it.
    async fn issuer_metadata(&self, issuer: &Url) -> Result<Value> {
        let mut appended = issuer.clone();
        appended.set_path(&format!("{}/.well-known/openid-credential-issuer", issuer.path().trim_end_matches('/')));
        let mut last = None;
        for url in [well_known(issuer, "openid-credential-issuer"), appended] {
            match self.get_json(&url).await {
                Ok(metadata) => return Ok(metadata),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap())
    }

    /// The authorization server's metadata (RFC 8414, else OpenID Connect discovery).
    async fn authorization_server_metadata(&self, server: &Url) -> Result<Value> {
        let mut last = None;
        for name in ["oauth-authorization-server", "openid-configuration"] {
            match self.get_json(&well_known(server, name)).await {
                Ok(metadata) => return Ok(metadata),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap())
    }

    /// Read a credential offer link, fetch what it refers to and the issuer's metadata, and keep the offer for the
    /// user to accept or decline.
    pub async fn receive_openid_offer(&self, link: &str) -> Result<OpenIdOffer> {
        let link = link.trim();
        let url = Url::parse(link).map_err(|_| problem("not a credential offer link"))?;
        let query = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
        let offer: Value = match (query("credential_offer"), query("credential_offer_uri")) {
            (Some(by_value), None) => serde_json::from_str(&by_value).map_err(|_| problem("the credential offer is not JSON"))?,
            (None, Some(by_reference)) => self.get_json(&checked_url(&by_reference, "credential offer URI")?).await?,
            _ => return Err(problem("a credential offer link has either credential_offer or credential_offer_uri")),
        };

        let issuer = offer.get("credential_issuer").and_then(Value::as_str).ok_or_else(|| problem("the offer names no credential issuer"))?;
        let issuer_url = checked_url(issuer, "credential issuer")?;
        let metadata = self.issuer_metadata(&issuer_url).await?;
        if metadata.get("credential_issuer").and_then(Value::as_str) != Some(issuer) {
            return Err(problem("the issuer's metadata is for another issuer"));
        }
        let credential_endpoint = metadata.get("credential_endpoint").and_then(Value::as_str).ok_or_else(|| problem("the issuer has no credential endpoint"))?;
        checked_url(credential_endpoint, "credential endpoint")?;
        let nonce_endpoint = metadata.get("nonce_endpoint").and_then(Value::as_str).map(str::to_string);
        if let Some(endpoint) = &nonce_endpoint {
            checked_url(endpoint, "nonce endpoint")?;
        }
        let notification_endpoint = metadata.get("notification_endpoint").and_then(Value::as_str).map(str::to_string);

        // The grant: a pre-authorized code if there is one, else a sign-in (also when the offer names no grant)
        let grants = offer.get("grants").and_then(Value::as_object).cloned().unwrap_or_default();
        let empty = json!({});
        let (grant, sign_in) = match (grants.get(PRE_AUTHORIZED_GRANT), grants.get(AUTHORIZATION_CODE_GRANT)) {
            (Some(pre_authorized), _) => (pre_authorized, false),
            (None, Some(authorization_code)) => (authorization_code, true),
            (None, None) if grants.is_empty() => (&empty, true),
            (None, None) => return Err(problem("the offer has no grant this wallet knows")),
        };
        let code = if sign_in {
            None
        } else {
            Some(grant.get("pre-authorized_code").and_then(Value::as_str).ok_or_else(|| problem("the offer has no pre-authorized code"))?.to_string())
        };
        let tx_code = grant.get("tx_code").filter(|_| !sign_in).map(|t| TxCode {
            input_mode: t.get("input_mode").and_then(Value::as_str).unwrap_or("numeric").to_string(),
            length: t.get("length").and_then(Value::as_u64),
            description: t.get("description").and_then(Value::as_str).map(str::to_string),
        });
        let issuer_state = grant.get("issuer_state").and_then(Value::as_str).map(str::to_string);

        // The token endpoint: at the authorization server the grant names, else the first, else the issuer itself
        let servers = strings(metadata.get("authorization_servers"));
        let server = grant.get("authorization_server").and_then(Value::as_str).map(str::to_string).or_else(|| servers.first().cloned());
        let server_url = match &server {
            Some(s) => checked_url(s, "authorization server")?,
            None => issuer_url.clone(),
        };
        let server_metadata = self.authorization_server_metadata(&server_url).await;
        let token_endpoint = match &server_metadata {
            Ok(m) => m.get("token_endpoint").and_then(Value::as_str).map(str::to_string),
            // Earlier drafts put the token endpoint in the issuer's metadata
            Err(_) => metadata.get("token_endpoint").and_then(Value::as_str).map(str::to_string),
        }
        .ok_or_else(|| problem("the authorization server has no token endpoint"))?;
        let dpop_algs = server_metadata.as_ref().ok().and_then(|m| m.get("dpop_signing_alg_values_supported")).or(metadata.get("dpop_signing_alg_values_supported"));
        let dpop_alg = pick_alg(&strings(dpop_algs)).map(str::to_string);
        checked_url(&token_endpoint, "token endpoint")?;
        let server_metadata = server_metadata.ok();
        let server_str = |name: &str| server_metadata.as_ref().and_then(|m| m.get(name)).and_then(Value::as_str).map(str::to_string);
        let authorization_endpoint = server_str("authorization_endpoint");
        let par_endpoint = server_str("pushed_authorization_request_endpoint");
        if sign_in {
            let endpoint = authorization_endpoint.as_deref().ok_or_else(|| problem("the issuer wants you to sign in, but names no place to do it"))?;
            checked_url(endpoint, "authorization endpoint")?;
            if let Some(par) = &par_endpoint {
                checked_url(par, "pushed authorization request endpoint")?;
            }
            let methods = strings(server_metadata.as_ref().and_then(|m| m.get("code_challenge_methods_supported")));
            if !methods.is_empty() && !methods.iter().any(|m| m == "S256") {
                return Err(problem("the issuer's sign-in doesn't take PKCE with S256"));
            }
        }
        let iss_in_response = server_metadata.as_ref().and_then(|m| m.get("authorization_response_iss_parameter_supported")).and_then(Value::as_bool).unwrap_or(false);
        let authorization_server = server_str("issuer");

        let configurations = metadata.get("credential_configurations_supported").and_then(Value::as_object).ok_or_else(|| problem("the issuer lists no credential configurations"))?;
        let ids = strings(offer.get("credential_configuration_ids"));
        if ids.is_empty() {
            return Err(problem("the offer names no credentials"));
        }
        let mut credentials = Vec::new();
        let mut binding_methods = Vec::new();
        let mut proof_algs = Vec::new();
        let mut scopes = Vec::new();
        for id in ids {
            let config = configurations.get(&id).ok_or_else(|| problem(format!("the issuer doesn't describe credential {id}")))?;
            let format = config.get("format").and_then(Value::as_str).unwrap_or("").to_string();
            let methods = strings(config.get("cryptographic_binding_methods_supported"));
            let algs = strings(config.pointer("/proof_types_supported/jwt/proof_signing_alg_values_supported"));
            let mdoc = format == "mso_mdoc";
            let unsupported = if mdoc {
                if config["doctype"].as_str().is_none_or(str::is_empty) || (!methods.is_empty() && !methods.iter().any(|m| m == "cose_key" || m == "jwk"))
                    || (!algs.is_empty() && pick_alg(&algs).is_none()) {
                    Some("mdoc requires a doctype and a P-256 or Ed25519 device key".to_string())
                } else { None }
            } else if !SD_JWT_FORMATS.contains(&format.as_str()) {
                Some(format!("the {format} format is not supported yet"))
            } else if !methods.is_empty() && !methods.iter().any(|m| m == "did:key" || m == "jwk") {
                Some("the issuer binds credentials to keys this wallet can't make".to_string())
            } else if !methods.is_empty() && pick_alg(&algs).is_none() {
                Some(format!("the issuer takes key proofs signed with {} only; this wallet signs with EdDSA or ES256", algs.join(", ")))
            } else {
                None
            };
            credentials.push(OfferedCredential {
                configuration_id: id,
                format,
                vct: config.get(if mdoc { "doctype" } else { "vct" }).and_then(Value::as_str).map(str::to_string),
                name: display_name(config.pointer("/credential_metadata/display").or(config.get("display"))),
                unsupported,
            });
            binding_methods.push(methods);
            proof_algs.push(algs);
            scopes.push(config.get("scope").and_then(Value::as_str).map(str::to_string));
        }

        let record = OpenIdOffer {
            id: uuid::Uuid::new_v4().to_string(),
            credential_issuer: issuer.to_string(),
            issuer_name: display_name(metadata.get("display")),
            credentials,
            tx_code,
            state: OpenIdOfferState::OfferReceived,
            error: None,
            credential_ids: Vec::new(),
            created_at: now_seconds(),
            sign_in,
            pre_authorized_code: code,
            token_endpoint,
            credential_endpoint: credential_endpoint.to_string(),
            nonce_endpoint,
            notification_endpoint,
            binding_methods,
            proof_algs,
            dpop_alg,
            issuer_state,
            authorization_server,
            authorization_endpoint,
            par_endpoint,
            iss_in_response,
            scopes,
            pending: None,
        };
        {
            let mut store = self.store();
            store.data.openid_offers.push(record.clone());
            store.save()?;
        }
        self.emit(AgentEvent::OpenIdOfferUpdated { offer: record.public() });
        Ok(record)
    }

    pub fn openid_offers(&self) -> Vec<OpenIdOffer> {
        self.store().data.openid_offers.clone()
    }

    pub fn openid_offer(&self, id: &str) -> Result<OpenIdOffer> {
        self.store().data.openid_offers.iter().find(|o| o.id == id).cloned().ok_or_else(|| crate::error::AgentError::NotFound(format!("offer {id}")))
    }

    fn update_openid_offer(&self, id: &str, change: impl FnOnce(&mut OpenIdOffer)) -> Result<OpenIdOffer> {
        let updated = {
            let mut store = self.store();
            let offer = store.data.openid_offers.iter_mut().find(|o| o.id == id).ok_or_else(|| crate::error::AgentError::NotFound(format!("offer {id}")))?;
            change(offer);
            let updated = offer.clone();
            store.save()?;
            updated
        };
        self.emit(AgentEvent::OpenIdOfferUpdated { offer: updated.public() });
        Ok(updated)
    }

    /// Decline an offer: nothing is sent (the issuer learns nothing), and its code is forgotten.
    pub fn decline_openid_offer(&self, id: &str) -> Result<OpenIdOffer> {
        self.update_openid_offer(id, |o| {
            o.state = OpenIdOfferState::Declined;
            o.pre_authorized_code = None;
            o.pending = None;
        })
    }

    /// Start the sign-in an offer needs: returns the URL to open in the user's browser. The issuer sends the browser
    /// back to `redirect_uri` (a loopback URL, or a scheme the app handles), whose URL goes to
    /// [`Self::complete_openid_sign_in`]. Pushed (PAR) when the server takes it; PKCE (S256) always; the token is
    /// DPoP-bound when the server supports it.
    pub async fn begin_openid_sign_in(&self, id: &str, redirect_uri: &str) -> Result<String> {
        let offer = self.openid_offer(id)?;
        if offer.state != OpenIdOfferState::OfferReceived || !offer.sign_in {
            return Err(problem("this offer doesn't wait for a sign-in"));
        }
        let endpoint = offer.authorization_endpoint.clone().ok_or_else(|| problem("the issuer names no place to sign in"))?;
        let code_verifier = random_token(32);
        let state = random_token(16);
        let dpop_key = offer.dpop_alg.as_deref().map(new_key);
        let mut params = vec![
            ("response_type".to_string(), "code".to_string()),
            ("client_id".to_string(), CLIENT_ID.to_string()),
            ("redirect_uri".to_string(), redirect_uri.to_string()),
            ("code_challenge".to_string(), b64url_encode(Sha256::digest(code_verifier.as_bytes()))),
            ("code_challenge_method".to_string(), "S256".to_string()),
            ("state".to_string(), state.clone()),
        ];
        if let Some(issuer_state) = &offer.issuer_state {
            params.push(("issuer_state".into(), issuer_state.clone()));
        }
        // What to authorize: each credential's scope, else an authorization_details entry for it
        let wanted: Vec<(usize, &OfferedCredential)> = offer.credentials.iter().enumerate().filter(|(_, c)| c.unsupported.is_none()).collect();
        let scopes: Vec<String> = wanted.iter().filter_map(|(i, _)| offer.scopes.get(*i).cloned().flatten()).collect();
        let details: Vec<Value> = wanted
            .iter()
            .filter(|(i, _)| offer.scopes.get(*i).cloned().flatten().is_none())
            .map(|(_, c)| json!({ "type": "openid_credential", "credential_configuration_id": c.configuration_id }))
            .collect();
        if !scopes.is_empty() {
            params.push(("scope".into(), scopes.join(" ")));
        }
        if !details.is_empty() {
            params.push(("authorization_details".into(), Value::Array(details).to_string()));
        }

        let mut url = Url::parse(&endpoint).map_err(|_| problem("the authorization endpoint is not a URL"))?;
        if let Some(par) = &offer.par_endpoint {
            let mut dpop = dpop_key.clone().map(|key| Dpop { key, nonce: None });
            let (status, body) = self.oauth_call(&mut dpop, Method::POST, par, None, Body::Form(params)).await?;
            if !status.is_success() {
                return Err(oauth_error("the issuer refused the sign-in request", &body));
            }
            let request_uri = body.get("request_uri").and_then(Value::as_str).ok_or_else(|| problem("the issuer's answer has no request_uri"))?;
            url.query_pairs_mut().append_pair("client_id", CLIENT_ID).append_pair("request_uri", request_uri);
        } else {
            url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        self.update_openid_offer(id, |o| {
            o.pending = Some(PendingSignIn { state, code_verifier, redirect_uri: redirect_uri.to_string(), dpop_key });
            o.error = None;
        })?;
        Ok(url.to_string())
    }

    /// Finish a sign-in with the URL the issuer sent the browser back to: redeem its code and fetch the
    /// credentials. Matched to its offer by `state`; a mix-up (`iss` of another server) is refused.
    pub async fn complete_openid_sign_in(&self, redirected: &str) -> Result<OpenIdOffer> {
        let url = Url::parse(redirected.trim()).map_err(|_| problem("not the URL the issuer sent you back to"))?;
        let param = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
        let state = param("state").ok_or_else(|| problem("the issuer's answer has no state"))?;
        let offer = self
            .openid_offers()
            .into_iter()
            .find(|o| o.pending.as_ref().is_some_and(|p| p.state == state))
            .ok_or_else(|| problem("no sign-in waits for this answer (it was finished, or started elsewhere)"))?;
        let pending = offer.pending.clone().unwrap();
        if let Some(error) = param("error") {
            let description = param("error_description").map(|d| format!(": {d}")).unwrap_or_default();
            let reason = format!("the sign-in ended with {error}{description}");
            // The user may try again
            self.update_openid_offer(&offer.id, |o| {
                o.pending = None;
                o.error = Some(reason.clone());
            })?;
            return Err(problem(reason));
        }
        match (param("iss"), &offer.authorization_server) {
            (Some(iss), Some(server)) if &iss != server => return Err(problem(format!("the answer is from {iss}, not the issuer's sign-in {server}"))),
            (None, Some(_)) if offer.iss_in_response => return Err(problem("the answer doesn't say which server it is from")),
            _ => {}
        }
        let code = param("code").ok_or_else(|| problem("the issuer's answer has no code"))?;
        let form = vec![
            ("grant_type".to_string(), AUTHORIZATION_CODE_GRANT.to_string()),
            ("code".to_string(), code),
            ("redirect_uri".to_string(), pending.redirect_uri.clone()),
            ("code_verifier".to_string(), pending.code_verifier.clone()),
            ("client_id".to_string(), CLIENT_ID.to_string()),
        ];
        let dpop = pending.dpop_key.map(|key| Dpop { key, nonce: None });
        let outcome = self.redeem_openid_offer(&offer, form, dpop).await;
        self.finish_openid_offer(&offer, outcome, false)
    }

    /// Accept an offer: redeem its pre-authorized code (with the transaction code, if it needs one), and fetch each
    /// credential it names that this wallet can take, bound to a fresh Ed25519 key of its own.
    pub async fn accept_openid_offer(&self, id: &str, tx_code: Option<&str>) -> Result<OpenIdOffer> {
        let offer = self.openid_offer(id)?;
        if offer.state != OpenIdOfferState::OfferReceived {
            return Err(problem(format!("the offer is {:?}", offer.state)));
        }
        if offer.sign_in {
            return Err(problem("this offer needs you to sign in with the issuer first"));
        }
        let tx_code = tx_code.map(str::trim).filter(|c| !c.is_empty());
        if offer.tx_code.is_some() && tx_code.is_none() {
            return Err(problem("this offer needs the transaction code the issuer sent you"));
        }
        let code = offer.pre_authorized_code.clone().ok_or_else(|| problem("the offer has no code left"))?;
        let mut form = vec![("grant_type".to_string(), PRE_AUTHORIZED_GRANT.to_string()), ("pre-authorized_code".to_string(), code)];
        if let Some(tx_code) = tx_code {
            form.push(("tx_code".to_string(), tx_code.to_string()));
        }
        let dpop = offer.dpop_alg.as_deref().map(|alg| Dpop { key: new_key(alg), nonce: None });
        let outcome = self.redeem_openid_offer(&offer, form, dpop).await;
        // A wrong transaction code may be retried; the issuer decides how often
        self.finish_openid_offer(&offer, outcome, offer.tx_code.is_some())
    }

    /// Record how redeeming an offer went.
    fn finish_openid_offer(&self, offer: &OpenIdOffer, outcome: Result<Vec<String>>, retry_invalid_grant: bool) -> Result<OpenIdOffer> {
        match outcome {
            Ok(credential_ids) => self.update_openid_offer(&offer.id, |o| {
                o.state = OpenIdOfferState::Done;
                o.pre_authorized_code = None;
                o.pending = None;
                o.error = None;
                o.credential_ids = credential_ids;
            }),
            Err(error) => {
                let retry = retry_invalid_grant && matches!(&error, crate::error::AgentError::Protocol(m) if m.contains("invalid_grant"));
                if !retry {
                    let reason = error.to_string();
                    self.update_openid_offer(&offer.id, |o| {
                        o.state = OpenIdOfferState::Failed;
                        o.error = Some(reason);
                        o.pre_authorized_code = None;
                        o.pending = None;
                    })?;
                }
                Err(error)
            }
        }
    }

    /// A request to the issuer or its authorization server, with a DPoP proof when tokens are DPoP-bound. A server
    /// that wants a DPoP nonce says so (`use_dpop_nonce`) and gets the request again with it.
    async fn oauth_call(&self, dpop: &mut Option<Dpop>, method: Method, url: &str, access_token: Option<&str>, body: Body) -> Result<(StatusCode, Value)> {
        for attempt in 0..2 {
            let mut request = self.inner.http.request(method.clone(), url).header("accept", "application/json");
            if let Some(dpop) = dpop.as_ref() {
                request = request.header("DPoP", dpop.proof(&method, url, access_token)?);
            }
            if let Some(token) = access_token {
                let scheme = if dpop.is_some() { "DPoP" } else { "Bearer" };
                request = request.header(AUTHORIZATION, format!("{scheme} {token}"));
            }
            request = match &body {
                Body::Empty => request,
                Body::Form(form) => request.form(form),
                Body::Json(json) => request.json(json),
            };
            let response = request.send().await?;
            let status = response.status();
            let nonce = response.headers().get("DPoP-Nonce").and_then(|v| v.to_str().ok()).map(str::to_string);
            let challenge = response.headers().get("WWW-Authenticate").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let text = response.text().await?;
            let value: Value = if text.trim().is_empty() { Value::Null } else { serde_json::from_str(&text).map_err(|_| problem(format!("{url} answered {status}, not JSON")))? };
            if let (Some(dpop), Some(nonce)) = (dpop.as_mut(), nonce) {
                dpop.nonce = Some(nonce);
                let wants_nonce = value.get("error").and_then(Value::as_str) == Some("use_dpop_nonce") || challenge.contains("use_dpop_nonce");
                if wants_nonce && attempt == 0 {
                    continue;
                }
            }
            return Ok((status, value));
        }
        unreachable!()
    }

    /// Trade a grant (`form`) for a token, and the token for the offer's credentials.
    async fn redeem_openid_offer(&self, offer: &OpenIdOffer, form: Vec<(String, String)>, mut dpop: Option<Dpop>) -> Result<Vec<String>> {
        let (status, token) = self.oauth_call(&mut dpop, Method::POST, &offer.token_endpoint, None, Body::Form(form)).await?;
        if !status.is_success() {
            return Err(oauth_error("the issuer refused the code", &token));
        }
        let access_token = token.get("access_token").and_then(Value::as_str).ok_or_else(|| problem("no access token"))?.to_string();
        let token_type = token.get("token_type").and_then(Value::as_str).unwrap_or("Bearer");
        match (token_type.to_ascii_lowercase().as_str(), dpop.is_some()) {
            ("bearer", _) => dpop = None,
            ("dpop", true) => {}
            _ => return Err(problem(format!("the issuer gave a {token_type} token, which this wallet can't use"))),
        }
        let mut c_nonce = token.get("c_nonce").and_then(Value::as_str).map(str::to_string);

        let mut credential_ids = Vec::new();
        let mut errors = Vec::new();
        for (index, offered) in offer.credentials.iter().enumerate() {
            if let Some(reason) = &offered.unsupported {
                errors.push(format!("{}: {reason}", offered.configuration_id));
                continue;
            }
            if let Some(endpoint) = &offer.nonce_endpoint {
                let (status, body) = self.oauth_call(&mut None, Method::POST, endpoint, None, Body::Empty).await?;
                if !status.is_success() {
                    return Err(oauth_error("the issuer gave no nonce", &body));
                }
                c_nonce = body.get("c_nonce").and_then(Value::as_str).map(str::to_string);
            }
            match self.fetch_openid_credential(offer, index, &access_token, &mut dpop, c_nonce.as_deref()).await {
                Ok((id, notification_id)) => {
                    credential_ids.push(id);
                    if let (Some(endpoint), Some(notification_id)) = (&offer.notification_endpoint, notification_id) {
                        // Best effort: the credential is ours whether or not the issuer hears back
                        let body = json!({ "notification_id": notification_id, "event": "credential_accepted" });
                        let _ = self.oauth_call(&mut dpop, Method::POST, endpoint, Some(&access_token), Body::Json(body)).await;
                    }
                }
                Err(error) => errors.push(format!("{}: {error}", offered.configuration_id)),
            }
        }
        if credential_ids.is_empty() {
            return Err(problem(errors.join("; ")));
        }
        Ok(credential_ids)
    }

    async fn fetch_openid_credential(
        &self,
        offer: &OpenIdOffer,
        index: usize,
        access_token: &str,
        dpop: &mut Option<Dpop>,
        c_nonce: Option<&str>,
    ) -> Result<(String, Option<String>)> {
        let offered = &offer.credentials[index];
        let methods = offer.binding_methods.get(index).map(Vec::as_slice).unwrap_or_default();
        let algs = offer.proof_algs.get(index).map(Vec::as_slice).unwrap_or_default();
        // The proof of possession: a fresh key (Ed25519 if the issuer takes it, else P-256), named by did:key when
        // the issuer takes it, else as a JWK
        let mdoc = offered.format == "mso_mdoc";
        // An mdoc's device key: P-256 (HAIP) if the issuer takes it, else Ed25519
        let key = new_key(if mdoc {
            if algs.is_empty() || algs.iter().any(|a| a == "ES256") { "ES256" } else { "EdDSA" }
        } else {
            pick_alg(algs).unwrap_or("EdDSA")
        });
        let by_did = !mdoc && (methods.is_empty() || methods.iter().any(|m| m == "did:key"));
        let (kid, jwk) = if by_did { (Some(did_key_url(&key.public())), None) } else { (None, Some(key.public().to_jwk())) };
        let mut header = json!({ "typ": PROOF_TYP, "alg": key.alg() });
        match (&kid, &jwk) {
            (Some(kid), _) => header["kid"] = json!(kid),
            (_, Some(jwk)) => header["jwk"] = jwk.clone(),
            _ => unreachable!(),
        }
        let mut claims = json!({ "aud": offer.credential_issuer, "iat": now_seconds() });
        // The client the token was issued to; a pre-authorized code is anonymous, so it names none
        if offer.sign_in {
            claims["iss"] = json!(CLIENT_ID);
        }
        if let Some(nonce) = c_nonce {
            claims["nonce"] = json!(nonce);
        }
        let proof = sign_jwt(&key, &header, &claims);

        let request = json!({ "credential_configuration_id": offered.configuration_id, "proofs": { "jwt": [proof] } });
        let (status, body) = self.oauth_call(dpop, Method::POST, &offer.credential_endpoint, Some(access_token), Body::Json(request)).await?;
        if !status.is_success() {
            return Err(oauth_error("the issuer refused the credential request", &body));
        }
        if body.get("transaction_id").is_some() {
            return Err(problem("the issuer will issue later (deferred issuance), which this wallet can't do yet"));
        }
        // 1.0: credentials[].credential; earlier drafts: credential
        let compact = body
            .pointer("/credentials/0/credential")
            .or(body.get("credential"))
            .and_then(Value::as_str)
            .ok_or_else(|| problem("the issuer's answer has no credential"))?
            .to_string();

        let holder = HolderKey { id: uuid::Uuid::new_v4().to_string(), kid, jwk, key, created_at: now_seconds() };
        let issuer_anchors = self.trust_anchors(crate::oid4vp::TrustUse::Issuers);
        let credential = if mdoc {
            StoredCredential::Mdoc(owt_vc::mdoc::VerifiedMdoc::verify(&compact, offered.vct.as_deref().unwrap_or_default(),
                &holder.key.public(), &issuer_anchors, now_seconds()).map_err(|e| problem(e.to_string()))?)
        } else {
            let vc = {
                let store = self.store();
                let sd_jwt = SdJwt::parse(&compact).map_err(|e| problem(e.to_string()))?;
                if sd_jwt.kb_jwt.is_some() {
                    return Err(problem("an issued credential must not have a Key Binding JWT"));
                }
                crate::status::verify_issued(&sd_jwt, &store, &issuer_anchors)?
            };
            if let Some(vct) = &offered.vct {
                if &vc.vct != vct {
                    return Err(problem(format!("the issuer sent a {} credential, not the {vct} offered", vc.vct)));
                }
            }
            check_bound(vc.cnf(), &holder)?;
            StoredCredential::SdJwt(vc)
        };

        let mut record = CredentialRecord {
            id: uuid::Uuid::new_v4().to_string(),
            connection_id: None,
            exchange_id: Some(offer.id.clone()),
            holder_key_id: Some(holder.id.clone()),
            credential,
            received_at: now_seconds(),
            status: None,
            issuer_trust: None,
        };
        record.status = self.status_of(&record).await;
        record.issuer_trust = self.issuer_trust_of(&record).await;
        {
            let mut store = self.store();
            store.data.holder_keys.push(holder);
            store.data.credentials.push(record.clone());
            store.save()?;
        }
        self.emit(AgentEvent::CredentialReceived { credential: CredentialSummary::from(&record) });
        let notification_id = body.get("notification_id").and_then(Value::as_str).map(str::to_string);
        Ok((record.id, notification_id))
    }
}

enum Body {
    Empty,
    Form(Vec<(String, String)>),
    Json(Value),
}

/// A DPoP key (RFC 9449) for one offer's token, and the nonce the server last gave.
struct Dpop {
    key: SigningKey,
    nonce: Option<String>,
}

impl Dpop {
    /// A proof for one request: the method and URL (without query or fragment), and the token's hash when it carries
    /// one.
    fn proof(&self, method: &Method, url: &str, access_token: Option<&str>) -> Result<String> {
        let mut htu = Url::parse(url).map_err(|_| problem(format!("not a URL: {url}")))?;
        htu.set_query(None);
        htu.set_fragment(None);
        let header = json!({ "typ": "dpop+jwt", "alg": self.key.alg(), "jwk": self.key.public().to_jwk() });
        let mut claims = json!({ "jti": uuid::Uuid::new_v4().to_string(), "htm": method.as_str(), "htu": htu.as_str(), "iat": now_seconds() });
        if let Some(token) = access_token {
            claims["ath"] = json!(b64url_encode(Sha256::digest(token.as_bytes())));
        }
        if let Some(nonce) = &self.nonce {
            claims["nonce"] = json!(nonce);
        }
        Ok(sign_jwt(&self.key, &header, &claims))
    }
}

/// Where the browser comes back to after a sign-in, on a desktop: a one-off HTTP listener on the loopback interface
/// (RFC 8252, section 7.3). [`Self::redirect_uri`] goes to [`Agent::begin_openid_sign_in`]; [`Self::wait`] gives
/// the URL to pass to [`Agent::complete_openid_sign_in`].
pub struct LoopbackRedirect {
    listener: tokio::net::TcpListener,
    port: u16,
}

impl LoopbackRedirect {
    pub async fn bind() -> Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        Ok(Self { listener, port })
    }

    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}/sign-in", self.port)
    }

    /// Serve the address until the browser asks for `/sign-in…`, answering it with a page that sends the user back
    /// to the wallet; returns the full URL it asked for.
    pub async fn wait(self) -> Result<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let (mut stream, _) = self.listener.accept().await?;
            let mut buf = vec![0u8; 16 * 1024];
            let mut len = 0;
            while len < buf.len() {
                let n = stream.read(&mut buf[len..]).await?;
                if n == 0 {
                    break;
                }
                len += n;
                if buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&buf[..len]);
            let target = head.lines().next().and_then(|line| line.strip_prefix("GET ")).and_then(|rest| rest.split(' ').next()).unwrap_or("").to_string();
            if !target.starts_with("/sign-in") {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                continue;
            }
            let page = "<!doctype html><meta charset=utf-8><title>Wallet sign-in</title>\
                <body style=\"font:16px system-ui;margin:3em\"><h1>You can close this tab</h1>\
                <p>Go back to your wallet: it is fetching your credential.</p></body>";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n{page}",
                page.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
            return Ok(format!("http://127.0.0.1:{}{target}", self.port));
        }
    }
}

/// The client identifier the wallet gives authorization servers (a public client: no secret).
pub const CLIENT_ID: &str = "open-wallet";

fn random_token(bytes: usize) -> String {
    use rand_core::RngCore;
    let mut buf = vec![0u8; bytes];
    rand_core::OsRng.fill_bytes(&mut buf);
    b64url_encode(buf)
}

/// The algorithm to sign with, of those offered: EdDSA first, else ES256.
fn pick_alg(offered: &[String]) -> Option<&'static str> {
    if offered.iter().any(|a| a == "EdDSA" || a == "Ed25519") {
        Some("EdDSA")
    } else if offered.iter().any(|a| a == "ES256") {
        Some("ES256")
    } else {
        None
    }
}

fn new_key(alg: &str) -> SigningKey {
    match alg {
        "ES256" => P256KeyPair::generate().into(),
        _ => Ed25519KeyPair::generate().into(),
    }
}

fn sign_jwt(key: &SigningKey, header: &Value, claims: &Value) -> String {
    let signing_input = format!("{}.{}", b64url_encode(serde_json::to_vec(header).unwrap()), b64url_encode(serde_json::to_vec(claims).unwrap()));
    format!("{signing_input}.{}", b64url_encode(key.sign(signing_input.as_bytes())))
}

/// The credential must be bound (`cnf`) to the key we proved.
fn check_bound(cnf: Option<&Map<String, Value>>, holder: &HolderKey) -> Result<()> {
    let cnf = cnf.ok_or_else(|| problem("the credential is not bound to our key"))?;
    let bound = match (&holder.kid, &holder.jwk) {
        (Some(kid), _) => {
            cnf.get("kid").and_then(Value::as_str) == Some(kid.as_str())
                || cnf.get("jwk").and_then(|j| PublicKey::from_jwk(j).ok()) == Some(holder.key.public())
        }
        (None, Some(jwk)) => cnf.get("jwk").and_then(|c| PublicKey::from_jwk(c).ok()).is_some_and(|c| PublicKey::from_jwk(jwk).ok() == Some(c)),
        (None, None) => false,
    };
    if bound {
        Ok(())
    } else {
        Err(problem("the credential is bound to another key than ours"))
    }
}

/// An OAuth error answer (RFC 6749 §5.2) as one line: `error: description`.
fn oauth_error(context: &str, body: &Value) -> crate::error::AgentError {
    let code = body.get("error").and_then(Value::as_str).unwrap_or("unknown_error");
    match body.get("error_description").and_then(Value::as_str) {
        Some(description) => problem(format!("{context}: {code}: {description}")),
        None => problem(format!("{context}: {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_https_or_loopback() {
        assert!(checked_url("https://issuer.example/x", "issuer").is_ok());
        assert!(checked_url("http://127.0.0.1:8080/x", "issuer").is_ok());
        assert!(checked_url("http://localhost/x", "issuer").is_ok());
        assert!(checked_url("http://issuer.example/x", "issuer").is_err());
        assert!(checked_url("http://127.0.0.1.evil.example/x", "issuer").is_err());
        assert!(checked_url("file:///etc/passwd", "issuer").is_err());
    }

    #[test]
    fn well_known_goes_before_the_path() {
        let issuer = Url::parse("https://issuer.example/tenant/1").unwrap();
        assert_eq!(well_known(&issuer, "openid-credential-issuer").as_str(), "https://issuer.example/.well-known/openid-credential-issuer/tenant/1");
        let bare = Url::parse("https://issuer.example").unwrap();
        assert_eq!(well_known(&bare, "oauth-authorization-server").as_str(), "https://issuer.example/.well-known/oauth-authorization-server");
    }

    #[test]
    fn offer_links() {
        assert!(is_offer_link("openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fi.example%2Fo"));
        assert!(is_offer_link("https://wallet.example/offer?credential_offer=%7B%7D"));
        assert!(!is_offer_link("https://example.org/?oob=abc"));
    }
}
