//! OpenID for Verifiable Credential Issuance (OpenID4VCI 1.0), as wallet: credential offers by value or by
//! reference, the pre-authorized code flow (with a transaction code when the issuer asks for one), and SD-JWT VC
//! (`dc+sd-jwt`) credentials bound to a fresh key of their own, proved with a `jwt` proof.
//!
//! [`Agent::receive_openid_offer`] reads an offer link (`openid-credential-offer://…`), fetches the issuer's metadata
//! and keeps the offer; nothing is requested until [`Agent::accept_openid_offer`]. Tokens are DPoP-bound (RFC 9449,
//! with a fresh Ed25519 key per offer) when the authorization server supports it, as HAIP issuers require. Not yet:
//! the authorization code flow (an offer that needs a sign-in at the issuer), deferred issuance, encrypted credential
//! responses, and formats other than SD-JWT VC.
//!
//! Every URL must be https, except on the loopback interface (127.0.0.1, ::1, localhost), where test issuers run.

use owt_didcomm::did::key::did_key_url;
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::now_seconds;
use owt_didcomm::Ed25519KeyPair;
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
    /// Whether the authorization server binds tokens with DPoP and takes EdDSA proofs.
    #[serde(default)]
    dpop: bool,
}

impl OpenIdOffer {
    /// What the app shows: everything but how to redeem it.
    pub fn public(&self) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or_default();
        if let Some(map) = value.as_object_mut() {
            for key in ["pre_authorized_code", "token_endpoint", "credential_endpoint", "nonce_endpoint", "notification_endpoint", "binding_methods", "dpop"] {
                map.remove(key);
            }
        }
        value
    }
}

/// Whether a link is an OpenID4VCI credential offer.
pub fn is_offer_link(link: &str) -> bool {
    let link = link.trim();
    link.starts_with(&format!("{OFFER_SCHEME}:")) || Url::parse(link).is_ok_and(|u| u.query_pairs().any(|(k, _)| k == "credential_offer" || k == "credential_offer_uri"))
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

        let grants = offer.get("grants").and_then(Value::as_object).cloned().unwrap_or_default();
        let Some(pre_authorized) = grants.get(PRE_AUTHORIZED_GRANT) else {
            return Err(problem(if grants.contains_key(AUTHORIZATION_CODE_GRANT) || grants.is_empty() {
                "this offer needs a sign-in at the issuer (the authorization code flow), which this wallet can't do yet"
            } else {
                "the offer has no grant this wallet knows"
            }));
        };
        let code = pre_authorized.get("pre-authorized_code").and_then(Value::as_str).ok_or_else(|| problem("the offer has no pre-authorized code"))?;
        let tx_code = pre_authorized.get("tx_code").map(|t| TxCode {
            input_mode: t.get("input_mode").and_then(Value::as_str).unwrap_or("numeric").to_string(),
            length: t.get("length").and_then(Value::as_u64),
            description: t.get("description").and_then(Value::as_str).map(str::to_string),
        });

        // The token endpoint: at the authorization server the grant names, else the first, else the issuer itself
        let servers = strings(metadata.get("authorization_servers"));
        let server = pre_authorized.get("authorization_server").and_then(Value::as_str).map(str::to_string).or_else(|| servers.first().cloned());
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
        let dpop = strings(dpop_algs).iter().any(|a| a == "EdDSA" || a == "Ed25519");
        checked_url(&token_endpoint, "token endpoint")?;

        let configurations = metadata.get("credential_configurations_supported").and_then(Value::as_object).ok_or_else(|| problem("the issuer lists no credential configurations"))?;
        let ids = strings(offer.get("credential_configuration_ids"));
        if ids.is_empty() {
            return Err(problem("the offer names no credentials"));
        }
        let mut credentials = Vec::new();
        let mut binding_methods = Vec::new();
        for id in ids {
            let config = configurations.get(&id).ok_or_else(|| problem(format!("the issuer doesn't describe credential {id}")))?;
            let format = config.get("format").and_then(Value::as_str).unwrap_or("").to_string();
            let methods = strings(config.get("cryptographic_binding_methods_supported"));
            let algs = strings(config.pointer("/proof_types_supported/jwt/proof_signing_alg_values_supported"));
            let unsupported = if !SD_JWT_FORMATS.contains(&format.as_str()) {
                Some(format!("the {format} format is not supported yet"))
            } else if !methods.is_empty() && !methods.iter().any(|m| m == "did:key" || m == "jwk") {
                Some("the issuer binds credentials to keys this wallet can't make".to_string())
            } else if !methods.is_empty() && !algs.iter().any(|a| a == "EdDSA" || a == "Ed25519") {
                Some("the issuer takes no Ed25519 key proof (only P-256 and others, not supported yet)".to_string())
            } else {
                None
            };
            credentials.push(OfferedCredential {
                configuration_id: id,
                format,
                vct: config.get("vct").and_then(Value::as_str).map(str::to_string),
                name: display_name(config.pointer("/credential_metadata/display").or(config.get("display"))),
                unsupported,
            });
            binding_methods.push(methods);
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
            pre_authorized_code: Some(code.to_string()),
            token_endpoint,
            credential_endpoint: credential_endpoint.to_string(),
            nonce_endpoint,
            notification_endpoint,
            binding_methods,
            dpop,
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
        })
    }

    /// Accept an offer: redeem its pre-authorized code (with the transaction code, if it needs one), and fetch each
    /// credential it names that this wallet can take, bound to a fresh Ed25519 key of its own.
    pub async fn accept_openid_offer(&self, id: &str, tx_code: Option<&str>) -> Result<OpenIdOffer> {
        let offer = self.openid_offer(id)?;
        if offer.state != OpenIdOfferState::OfferReceived {
            return Err(problem(format!("the offer is {:?}", offer.state)));
        }
        let tx_code = tx_code.map(str::trim).filter(|c| !c.is_empty());
        if offer.tx_code.is_some() && tx_code.is_none() {
            return Err(problem("this offer needs the transaction code the issuer sent you"));
        }
        match self.redeem_openid_offer(&offer, tx_code).await {
            Ok(credential_ids) => self.update_openid_offer(id, |o| {
                o.state = OpenIdOfferState::Done;
                o.pre_authorized_code = None;
                o.credential_ids = credential_ids;
            }),
            Err(error) => {
                // A wrong transaction code may be retried; the issuer decides how often
                let retry = matches!(&error, crate::error::AgentError::Protocol(m) if m.contains("invalid_grant") && offer.tx_code.is_some());
                if !retry {
                    let reason = error.to_string();
                    self.update_openid_offer(id, |o| {
                        o.state = OpenIdOfferState::Failed;
                        o.error = Some(reason);
                        o.pre_authorized_code = None;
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

    async fn redeem_openid_offer(&self, offer: &OpenIdOffer, tx_code: Option<&str>) -> Result<Vec<String>> {
        let code = offer.pre_authorized_code.as_deref().ok_or_else(|| problem("the offer has no code left"))?;
        let mut form = vec![("grant_type".to_string(), PRE_AUTHORIZED_GRANT.to_string()), ("pre-authorized_code".to_string(), code.to_string())];
        if let Some(tx_code) = tx_code {
            form.push(("tx_code".to_string(), tx_code.to_string()));
        }
        let mut dpop = offer.dpop.then(|| Dpop { key: Ed25519KeyPair::generate(), nonce: None });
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
            let methods = offer.binding_methods.get(index).cloned().unwrap_or_default();
            match self.fetch_openid_credential(offer, offered, &methods, &access_token, &mut dpop, c_nonce.as_deref()).await {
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
        offered: &OfferedCredential,
        methods: &[String],
        access_token: &str,
        dpop: &mut Option<Dpop>,
        c_nonce: Option<&str>,
    ) -> Result<(String, Option<String>)> {
        // The proof of possession: a fresh key, named by did:key when the issuer takes it, else as a JWK
        let key = Ed25519KeyPair::generate();
        let by_did = methods.is_empty() || methods.iter().any(|m| m == "did:key");
        let (kid, jwk) = if by_did { (Some(did_key_url(&key.public())), None) } else { (None, Some(key.public().to_jwk())) };
        let mut header = json!({ "typ": PROOF_TYP, "alg": "EdDSA" });
        match (&kid, &jwk) {
            (Some(kid), _) => header["kid"] = json!(kid),
            (_, Some(jwk)) => header["jwk"] = jwk.clone(),
            _ => unreachable!(),
        }
        let mut claims = json!({ "aud": offer.credential_issuer, "iat": now_seconds() });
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
        let vc = {
            let store = self.store();
            let sd_jwt = SdJwt::parse(&compact).map_err(|e| problem(e.to_string()))?;
            if sd_jwt.kb_jwt.is_some() {
                return Err(problem("an issued credential must not have a Key Binding JWT"));
            }
            sd_jwt.verify(&*store).map_err(|e| problem(e.to_string()))?
        };
        if let Some(vct) = &offered.vct {
            if &vc.vct != vct {
                return Err(problem(format!("the issuer sent a {} credential, not the {vct} offered", vc.vct)));
            }
        }
        check_bound(vc.cnf(), &holder)?;

        let record = CredentialRecord {
            id: uuid::Uuid::new_v4().to_string(),
            connection_id: None,
            exchange_id: Some(offer.id.clone()),
            holder_key_id: Some(holder.id.clone()),
            credential: StoredCredential::SdJwt(vc),
            received_at: now_seconds(),
        };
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
    key: Ed25519KeyPair,
    nonce: Option<String>,
}

impl Dpop {
    /// A proof for one request: the method and URL (without query or fragment), and the token's hash when it carries
    /// one.
    fn proof(&self, method: &Method, url: &str, access_token: Option<&str>) -> Result<String> {
        let mut htu = Url::parse(url).map_err(|_| problem(format!("not a URL: {url}")))?;
        htu.set_query(None);
        htu.set_fragment(None);
        let header = json!({ "typ": "dpop+jwt", "alg": "EdDSA", "jwk": self.key.public().to_jwk() });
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

fn sign_jwt(key: &Ed25519KeyPair, header: &Value, claims: &Value) -> String {
    let signing_input = format!("{}.{}", b64url_encode(serde_json::to_vec(header).unwrap()), b64url_encode(serde_json::to_vec(claims).unwrap()));
    format!("{signing_input}.{}", b64url_encode(key.sign(signing_input.as_bytes())))
}

/// The credential must be bound (`cnf`) to the key we proved.
fn check_bound(cnf: Option<&Map<String, Value>>, holder: &HolderKey) -> Result<()> {
    let cnf = cnf.ok_or_else(|| problem("the credential is not bound to our key"))?;
    let bound = match (&holder.kid, &holder.jwk) {
        (Some(kid), _) => {
            cnf.get("kid").and_then(Value::as_str) == Some(kid.as_str())
                || cnf.get("jwk").and_then(|j| j.get("x")) == holder.key.public().to_jwk().get("x")
        }
        (None, Some(jwk)) => cnf.get("jwk").is_some_and(|c| c.get("x") == jwk.get("x") && c.get("crv") == jwk.get("crv")),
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
