//! OpenID for Verifiable Credential Issuance (OpenID4VCI 1.0), as wallet: credential offers by value or by
//! reference, the pre-authorized code flow (with a transaction code when the issuer asks for one) and the
//! authorization code flow (the user signs in with the issuer), and SD-JWT VC (`dc+sd-jwt`) and mdoc credentials
//! bound to fresh keys of their own (P-256, or Ed25519 for an issuer that doesn't take ES256), proved with `jwt` proofs.
//!
//! [`Agent::receive_openid_offer`] reads an offer link (`openid-credential-offer://…`), fetches the issuer's metadata
//! and keeps the offer; nothing is requested until [`Agent::accept_openid_offer`], or for an offer that needs a
//! sign-in, [`Agent::begin_openid_sign_in`] and [`Agent::complete_openid_sign_in`] (PAR, PKCE with S256, and the
//! `iss` of the answer checked). Tokens are DPoP-bound (RFC 9449, with a fresh key per offer) when
//! the authorization server supports it, as HAIP issuers require. An issuer that gives batches is asked for copies of
//! each credential, to show verifiers a different one each time ([`CredentialRecord::copies`]). One that issues
//! later leaves the offer waiting: [`Agent::collect_openid_offers`] asks again. Requests and answers are encrypted
//! when the issuer can. An issuer that wants to know that the wallet is genuine is shown that, if somebody vouches for
//! it: see [`Attester`]. Not yet: JSON-LD and JWT credentials, and key attestations.
//!
//! Every URL must be https, except on the loopback interface (127.0.0.1, ::1, localhost), where test issuers run.

use owt_didcomm::did::key::did_key_url;
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{Ed25519KeyPair, P256KeyPair, PublicKey, SigningKey};
use owt_vc::sdjwt::SdJwt;
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use serde_json::{json, Map, Value};
use url::Url;

use crate::agent::{Agent, AgentEvent};
use crate::credentials::{problem, CredentialSummary};
use crate::error::Result;
use crate::store::{CredentialCopy, CredentialRecord, HolderKey, StoredCredential};

mod attestation;
mod deferred;
mod encryption;

pub use attestation::{AttestedBy, Attester};
use attestation::{Attestations, Instance};
use deferred::{Collection, Waiting};
use encryption::{Encryption, Reply};

pub const OFFER_SCHEME: &str = "openid-credential-offer";
/// The link schemes of credential offers: OpenID4VCI's, and HAIP's.
pub const OFFER_SCHEMES: &[&str] = &[OFFER_SCHEME, "haip-vci"];
const PRE_AUTHORIZED_GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const AUTHORIZATION_CODE_GRANT: &str = "authorization_code";
const PROOF_TYP: &str = "openid4vci-proof+jwt";
/// Credential formats we take: SD-JWT VC, under its 1.0 name and the earlier one.
const SD_JWT_FORMATS: &[&str] = &["dc+sd-jwt", "vc+sd-jwt"];
/// How many copies of a credential we ask for, at most.
const MAX_COPIES: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenIdOfferState {
    /// Waiting for the user.
    OfferReceived,
    /// Accepted, and the issuer will give some of its credentials later: see [`Agent::collect_openid_offers`].
    Waiting,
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
    /// When the issuer may be asked again for what it gives later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_at: Option<u64>,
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
    #[serde(default)]
    deferred_credential_endpoint: Option<String>,
    /// How to encrypt what we send, and how the issuer can encrypt what it answers.
    #[serde(default)]
    encryption: Option<Encryption>,
    /// How many copies of a credential the issuer gives at once.
    #[serde(default)]
    batch_size: u64,
    /// Each configuration's binding methods (`did:key`, `jwk`), in offer order.
    #[serde(default)]
    binding_methods: Vec<Vec<String>>,
    /// Each configuration's proof signing algorithms, in offer order.
    #[serde(default)]
    proof_algs: Vec<Vec<String>>,
    /// The algorithm to bind tokens with (DPoP), when the authorization server supports DPoP with one we have.
    #[serde(default)]
    dpop_alg: Option<String>,
    /// How to show the authorization server that we are a genuine wallet, if it takes that and we can.
    #[serde(default)]
    attestations: Option<Attestations>,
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
    /// While it waits: what it takes to come back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    collection: Option<Collection>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingSignIn {
    state: String,
    code_verifier: String,
    redirect_uri: String,
    dpop_key: Option<SigningKey>,
    #[serde(default)]
    instance: Option<Instance>,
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
                "deferred_credential_endpoint",
                "encryption",
                "batch_size",
                "binding_methods",
                "proof_algs",
                "dpop_alg",
                "attestations",
                "issuer_state",
                "authorization_server",
                "authorization_endpoint",
                "par_endpoint",
                "iss_in_response",
                "scopes",
                "pending",
                "collection",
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
        let response = self.http().get(url.clone()).header("accept", "application/json").send().await?;
        if !response.status().is_success() {
            return Err(problem(format!("{url} answered {}", response.status())));
        }
        response.json().await.map_err(|e| problem(format!("{url} did not answer JSON: {e}")))
    }

    /// The issuer's metadata: at the 1.0 well-known location, else where earlier drafts put it.
    async fn issuer_metadata(&self, issuer: &Url) -> Result<Value> {
        let without = well_known(issuer, "openid-credential-issuer");
        let mut urls = vec![without.clone()];
        if issuer.path().len() > 1 && issuer.path().ends_with('/') {
            // OpenID4VCI, unlike RFC 8414, keeps the slash that a path ends with. Not every issuer does
            let mut with = without;
            with.set_path(&format!("{}/", with.path()));
            urls.insert(0, with);
        }
        let mut appended = issuer.clone();
        appended.set_path(&format!("{}/.well-known/openid-credential-issuer", issuer.path().trim_end_matches('/')));
        urls.push(appended);
        let mut last = None;
        for url in urls {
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
        let deferred_credential_endpoint = metadata.get("deferred_credential_endpoint").and_then(Value::as_str).map(str::to_string);
        if let Some(endpoint) = &deferred_credential_endpoint {
            checked_url(endpoint, "deferred credential endpoint")?;
        }
        let (encryption, no_encryption) = match Encryption::from_metadata(&metadata) {
            Ok(encryption) => (encryption, None),
            Err(error) => (None, Some(error.to_string())),
        };
        let batch_size = metadata.pointer("/batch_credential_issuance/batch_size").and_then(Value::as_u64).unwrap_or(1);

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
        if let Ok(metadata) = &server_metadata {
            // RFC 8414, section 3.3: else one server could pass for another. A slash at the end makes no other server
            let bare = |name: &str| name.trim_end_matches('/').to_string();
            if metadata["issuer"].as_str().map(bare) != Some(bare(server.as_deref().unwrap_or(issuer))) {
                return Err(problem("the authorization server's metadata is for another server"));
            }
        }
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
        let anonymous = !sign_in && server_metadata.as_ref().is_some_and(|m| m["pre-authorized_grant_anonymous_access_supported"] == true);
        let attestations = server_metadata.as_ref().map(|m| Attestations::from_metadata(m, anonymous, &self.inner.attester)).transpose()?.flatten();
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
                } else { no_encryption.clone() }
            } else if !SD_JWT_FORMATS.contains(&format.as_str()) {
                Some(format!("the {format} format is not supported yet"))
            } else if !methods.is_empty() && !methods.iter().any(|m| m == "did:key" || m == "jwk") {
                Some("the issuer binds credentials to keys this wallet can't make".to_string())
            } else if !methods.is_empty() && pick_alg(&algs).is_none() {
                Some(format!("the issuer takes key proofs signed with {} only; this wallet signs with EdDSA or ES256", algs.join(", ")))
            } else {
                no_encryption.clone()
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
            check_at: None,
            created_at: now_seconds(),
            sign_in,
            pre_authorized_code: code,
            token_endpoint,
            credential_endpoint: credential_endpoint.to_string(),
            nonce_endpoint,
            notification_endpoint,
            deferred_credential_endpoint,
            encryption,
            batch_size,
            binding_methods,
            proof_algs,
            dpop_alg,
            attestations,
            issuer_state,
            authorization_server,
            authorization_endpoint,
            par_endpoint,
            iss_in_response,
            scopes,
            pending: None,
            collection: None,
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

    /// Decline an offer: nothing is sent (the issuer learns nothing), and its code is forgotten. One that waits for
    /// credentials stops waiting: they won't come, and what came already stays.
    pub fn decline_openid_offer(&self, id: &str) -> Result<OpenIdOffer> {
        let keys: Vec<HolderKey> = self.openid_offer(id)?.waiting_keys().cloned().collect();
        let declined = self.update_openid_offer(id, |o| {
            o.collection = None;
            o.check_at = None;
            o.state = OpenIdOfferState::Declined;
            o.pre_authorized_code = None;
            o.pending = None;
        })?;
        self.forget_keys(&keys);
        Ok(declined)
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
        let mut instance = self.new_instance(&offer.attestations).await?;
        let client_id = client_id(&instance).to_string();
        let mut params = vec![
            ("response_type".to_string(), "code".to_string()),
            ("client_id".to_string(), client_id.clone()),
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
            let mut dpop = dpop_key.clone().map(|key| Dpop::new(key, offer.dpop_alg.as_deref()));
            let (status, body) = self.oauth_call(&mut dpop, &mut instance, Method::POST, par, None, Body::Form(params)).await?;
            if !status.is_success() {
                return Err(oauth_error("the issuer refused the sign-in request", &body));
            }
            let request_uri = body.get("request_uri").and_then(Value::as_str).ok_or_else(|| problem("the issuer's answer has no request_uri"))?;
            url.query_pairs_mut().append_pair("client_id", &client_id).append_pair("request_uri", request_uri);
        } else {
            url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        self.update_openid_offer(id, |o| {
            o.pending = Some(PendingSignIn { state, code_verifier, redirect_uri: redirect_uri.to_string(), dpop_key, instance });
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
            ("client_id".to_string(), client_id(&pending.instance).to_string()),
        ];
        let dpop = pending.dpop_key.map(|key| Dpop::new(key, offer.dpop_alg.as_deref()));
        let outcome = self.redeem_openid_offer(&offer, form, dpop, pending.instance).await;
        self.finish_openid_offer(&offer, outcome, false)
    }

    /// Accept an offer: redeem its pre-authorized code (with the transaction code, if it needs one), and fetch each
    /// credential it names that this wallet can take, bound to a fresh key of its own.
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
        let dpop = offer.dpop_alg.as_deref().map(|alg| Dpop::new(new_key(alg), Some(alg)));
        let instance = self.new_instance(&offer.attestations).await?;
        let outcome = self.redeem_openid_offer(&offer, form, dpop, instance).await;
        // A wrong transaction code may be retried; the issuer decides how often
        self.finish_openid_offer(&offer, outcome, offer.tx_code.is_some())
    }

    /// Record how redeeming an offer went.
    fn finish_openid_offer(&self, offer: &OpenIdOffer, outcome: Result<()>, retry_invalid_grant: bool) -> Result<OpenIdOffer> {
        match outcome {
            Ok(()) => self.openid_offer(&offer.id),
            Err(error) => {
                let retry = retry_invalid_grant && matches!(&error, crate::error::AgentError::Protocol(m) if m.contains("invalid_grant"));
                if !retry {
                    let reason = error.to_string();
                    self.update_openid_offer(&offer.id, |o| {
                        // What was declined meanwhile stays so
                        if o.state == OpenIdOfferState::OfferReceived {
                            o.state = OpenIdOfferState::Failed;
                            o.error = Some(reason);
                        }
                        o.pre_authorized_code = None;
                        o.pending = None;
                    })?;
                }
                Err(error)
            }
        }
    }

    /// A request to the issuer or its authorization server, with a DPoP proof when tokens are DPoP-bound, and with who
    /// we are when the authorization server wants to know. A server that wants a DPoP nonce or a challenge says so
    /// (`use_dpop_nonce`, `use_attestation_challenge`) and gets the request again with it. An encrypted answer is
    /// returned as a string: the JWE.
    async fn oauth_call(&self, dpop: &mut Option<Dpop>, instance: &mut Option<Instance>, method: Method, url: &str, access_token: Option<&str>, body: Body) -> Result<(StatusCode, Value)> {
        // Once more for each of the two
        for attempt in 0..3 {
            let mut request = self.http().request(method.clone(), url).header("accept", "application/json");
            if let Some(dpop) = dpop.as_ref() {
                request = request.header("DPoP", dpop.proof(&method, url, access_token)?);
            }
            if let Some(token) = access_token {
                let scheme = if dpop.is_some() { "DPoP" } else { "Bearer" };
                request = request.header(AUTHORIZATION, format!("{scheme} {token}"));
            }
            if let Some(instance) = instance.as_mut() {
                request = self.show_instance(instance, request).await?;
            }
            request = match &body {
                // It isn't sent by itself, and some servers want it (Google's answer 411 without)
                Body::Empty => request.header(CONTENT_LENGTH, 0),
                Body::Form(form) => request.form(form),
                Body::Json(json) => request.json(json),
                Body::Jwt(jwt) => request.header(CONTENT_TYPE, "application/jwt").body(jwt.clone()),
            };
            let response = request.send().await?;
            let status = response.status();
            if let Some(instance) = instance.as_mut() {
                instance.heard(response.headers());
            }
            let nonce = response.headers().get("DPoP-Nonce").and_then(|v| v.to_str().ok()).map(str::to_string);
            let challenge = response.headers().get("WWW-Authenticate").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let encrypted = response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|t| t.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("application/jwt"));
            let text = response.text().await?;
            let value: Value = match serde_json::from_str(&text) {
                _ if text.trim().is_empty() => Value::Null,
                _ if encrypted => Value::String(text),
                Ok(value) => value,
                // A proxy's error page, say
                Err(_) if !status.is_success() => json!({ "error": status.to_string() }),
                Err(_) => return Err(problem(format!("{url} answered {status}, not JSON"))),
            };
            let error = value.get("error").and_then(Value::as_str);
            let mut again = instance.is_some() && error == Some("use_attestation_challenge");
            if let (Some(dpop), Some(nonce)) = (dpop.as_mut(), nonce) {
                dpop.nonce = Some(nonce);
                again |= error == Some("use_dpop_nonce") || challenge.contains("use_dpop_nonce");
            }
            if again && attempt < 2 {
                continue;
            }
            return Ok((status, value));
        }
        unreachable!()
    }

    /// Trade a grant (`form`) for a token, and the token for the offer's credentials: what comes, or is to come
    /// later, is recorded with the offer as it happens.
    async fn redeem_openid_offer(&self, offer: &OpenIdOffer, form: Vec<(String, String)>, mut dpop: Option<Dpop>, mut instance: Option<Instance>) -> Result<()> {
        // Not while deferred credentials are asked for: those of this offer may be due before we are done here
        let _one = self.inner.collecting.lock().await;
        if self.openid_offer(&offer.id)?.state != OpenIdOfferState::OfferReceived {
            return Err(problem("the offer was answered meanwhile"));
        }
        let (status, token) = self.oauth_call(&mut dpop, &mut instance, Method::POST, &offer.token_endpoint, None, Body::Form(form)).await?;
        if !status.is_success() {
            return Err(oauth_error("the issuer refused the code", &token));
        }
        let mut grant = Grant::parse(&token, dpop, instance)?;
        let mut c_nonce = token.get("c_nonce").and_then(Value::as_str).map(str::to_string);

        let mut offer = offer.clone();
        let mut unsupported = Vec::new();
        let mut errors = Vec::new();
        for (index, offered) in offer.credentials.clone().iter().enumerate() {
            if let Some(reason) = &offered.unsupported {
                unsupported.push(format!("{}: {reason}", offered.configuration_id));
                continue;
            }
            if let Some(endpoint) = &offer.nonce_endpoint {
                match self.oauth_call(&mut None, &mut None, Method::POST, endpoint, None, Body::Empty).await {
                    Ok((status, body)) if status.is_success() => c_nonce = body.get("c_nonce").and_then(Value::as_str).map(str::to_string),
                    Ok((_, body)) => {
                        errors.push(oauth_error("the issuer gave no nonce", &body).to_string());
                        break;
                    }
                    Err(error) => {
                        errors.push(error.to_string());
                        break;
                    }
                }
            }
            if let Err(error) = self.request_credential(&mut offer, index, &mut grant, c_nonce.as_deref()).await {
                errors.push(format!("{}: {error}", offered.configuration_id));
            }
        }
        let after = self.update_openid_offer(&offer.id, |o| {
            o.pre_authorized_code = None;
            o.pending = None;
            if matches!(o.state, OpenIdOfferState::OfferReceived | OpenIdOfferState::Waiting) {
                // Kept with what we wait for, if anything
                o.collection.get_or_insert_with(|| Collection { grant, waiting: Vec::new(), refused: Vec::new() }).refused.extend(errors.clone());
                o.settle();
            }
        })?;
        if after.state == OpenIdOfferState::Failed {
            errors.splice(0..0, unsupported);
            let reason = errors.join("; ");
            self.update_openid_offer(&offer.id, |o| o.error = Some(reason.clone()))?;
            return Err(problem(reason));
        }
        Ok(())
    }

    /// Ask for one of an offer's credentials: as many copies as the issuer gives at once, up to [`MAX_COPIES`].
    async fn request_credential(&self, offer: &mut OpenIdOffer, index: usize, grant: &mut Grant, c_nonce: Option<&str>) -> Result<()> {
        let mut keys = Vec::new();
        let result = self.request_with_new_keys(offer, index, grant, c_nonce, &mut keys).await;
        self.forget_keys(&keys);
        result
    }

    /// Leaves in `keys` the keys that it made, used or not.
    async fn request_with_new_keys(&self, offer: &mut OpenIdOffer, index: usize, grant: &mut Grant, c_nonce: Option<&str>, keys: &mut Vec<HolderKey>) -> Result<()> {
        let offered = offer.credentials[index].clone();
        let methods = offer.binding_methods.get(index).map(Vec::as_slice).unwrap_or_default();
        let algs = offer.proof_algs.get(index).map(Vec::as_slice).unwrap_or_default();
        // The proofs of possession: fresh keys (P-256 if the issuer takes it, else Ed25519), as JWKs when the issuer
        // takes them, which verifiers expect in a credential (HAIP), else named by did:key
        let mdoc = offered.format == "mso_mdoc";
        let alg = pick_alg(algs).unwrap_or(if mdoc { "ES256" } else { "EdDSA" });
        let takes = |method: &str| methods.iter().any(|m| m == method);
        let by_did = !mdoc && (methods.is_empty() || takes("did:key") && !takes("jwk"));
        let mut claims = json!({ "aud": offer.credential_issuer, "iat": now_seconds() });
        // The client the token was issued to; one that redeemed a pre-authorized code may be anonymous, and names none
        if offer.sign_in || grant.instance.is_some() {
            claims["iss"] = json!(client_id(&grant.instance));
        }
        if let Some(nonce) = c_nonce {
            claims["nonce"] = json!(nonce);
        }
        let mut proofs = Vec::new();
        for _ in 0..offer.batch_size.clamp(1, MAX_COPIES) {
            let key = self.new_credential_key(alg).await?;
            let mut header = Map::from_iter([("typ".to_string(), json!(PROOF_TYP))]);
            let (kid, jwk) = if by_did { (Some(did_key_url(&key.public())), None) } else { (None, Some(key.public().to_jwk())) };
            match &kid {
                Some(kid) => header.insert("kid".into(), json!(kid)),
                None => header.insert("jwk".into(), json!(jwk)),
            };
            let proof = owt_vc::signing::jwt(&header, &claims, alg).map_err(|e| problem(e.to_string()))?;
            keys.push(HolderKey { id: uuid::Uuid::new_v4().to_string(), kid, jwk, key: key.clone(), created_at: now_seconds() });
            proofs.push(self.sign_with(&key, proof).await?);
        }

        let request = json!({ "credential_configuration_id": offered.configuration_id, "proofs": { "jwt": proofs } });
        let endpoint = offer.credential_endpoint.clone();
        let (status, answer) = self.credential_call(offer, grant, &endpoint, request).await?;
        if !status.is_success() {
            return Err(oauth_error("the issuer refused the credential request", &answer));
        }
        if let Some(waiting) = Waiting::from_answer(index, keys, &answer) {
            if offer.deferred_credential_endpoint.is_none() {
                return Err(problem("the issuer will issue later (deferred issuance), but names no place to ask"));
            }
            self.update_openid_offer(&offer.id, |o| {
                if matches!(o.state, OpenIdOfferState::OfferReceived | OpenIdOfferState::Waiting) {
                    o.collection.get_or_insert_with(|| Collection { grant: grant.clone(), waiting: Vec::new(), refused: Vec::new() }).waiting.push(waiting);
                    o.settle();
                }
            })?;
            return Ok(());
        }
        let taken = self.take_credential(offer, index, keys.clone(), &answer).await;
        self.notify_issuer(offer, grant, &answer, taken.is_ok()).await;
        taken
    }

    /// Tell the issuer whether we took the credential of an answer, if it wants to know. Best effort: the credential
    /// is ours whether or not the issuer hears back.
    async fn notify_issuer(&self, offer: &OpenIdOffer, grant: &mut Grant, answer: &Value, taken: bool) {
        if let (Some(endpoint), Some(notification_id)) = (&offer.notification_endpoint, answer.get("notification_id").and_then(Value::as_str)) {
            let body = json!({ "notification_id": notification_id, "event": if taken { "credential_accepted" } else { "credential_failure" } });
            let _ = self.oauth_call(&mut grant.dpop, &mut None, Method::POST, endpoint, Some(&grant.access_token), Body::Json(body)).await;
        }
    }

    /// A request to the (deferred) credential endpoint, encrypted if the issuer can, and the answer, decrypted. An
    /// issuer whose key changed since we read its metadata gets the request again with the new one.
    async fn credential_call(&self, offer: &mut OpenIdOffer, grant: &mut Grant, endpoint: &str, request: Value) -> Result<(StatusCode, Value)> {
        for attempt in 0..2 {
            let (body, reply) = match &offer.encryption {
                Some(encryption) => encryption.seal(request.clone())?,
                None => (Body::Json(request.clone()), Reply::PLAIN),
            };
            let (status, answer) = self.oauth_call(&mut grant.dpop, &mut None, Method::POST, endpoint, Some(&grant.access_token), body).await?;
            if status.is_success() {
                return Ok((status, reply.open(answer)?));
            }
            if attempt == 0 && answer["error"] == "invalid_encryption_parameters" {
                let metadata = self.issuer_metadata(&checked_url(&offer.credential_issuer, "credential issuer")?).await?;
                let encryption = Encryption::from_metadata(&metadata)?;
                if encryption != offer.encryption {
                    offer.encryption = encryption.clone();
                    self.update_openid_offer(&offer.id, |o| o.encryption = encryption)?;
                    continue;
                }
            }
            return Ok((status, answer));
        }
        unreachable!()
    }

    /// Check the credential an issuer answered with, in as many copies as it gave, and keep it: each copy must be
    /// bound to another of `keys`, and all must say the same.
    async fn take_credential(&self, offer: &OpenIdOffer, index: usize, mut keys: Vec<HolderKey>, answer: &Value) -> Result<()> {
        let offered = &offer.credentials[index];
        // 1.0: credentials[].credential; earlier drafts: credential
        let given: Vec<&str> = match answer.get("credentials").and_then(Value::as_array) {
            Some(all) => all.iter().map(|one| one.get("credential").and_then(Value::as_str)).collect::<Option<_>>(),
            None => answer.get("credential").and_then(Value::as_str).map(|one| vec![one]),
        }
        .filter(|all| !all.is_empty())
        .ok_or_else(|| problem("the issuer's answer has no credential"))?;
        if given.len() > keys.len() {
            return Err(problem(format!("the issuer gave {} copies of the credential, of the {} asked for", given.len(), keys.len())));
        }
        let mut copies: Vec<CredentialCopy> = Vec::new();
        let mut used = Vec::new();
        for compact in given {
            // They come in the order of the proofs, as a rule
            let mut first_error = None;
            let found = keys.iter().enumerate().find_map(|(at, key)| match self.verify_issued_copy(offered, compact, key) {
                Ok(credential) => Some((at, credential)),
                Err(error) => {
                    first_error.get_or_insert(error);
                    None
                }
            });
            let (at, credential) = match (found, first_error) {
                (Some(found), _) => found,
                (None, error) => return Err(error.unwrap_or_else(|| problem("the credential is bound to another key than ours"))),
            };
            if copies.first().is_some_and(|first| !same_credential(&first.credential, &credential)) {
                return Err(problem("the issuer's copies of the credential don't say the same"));
            }
            let key = keys.remove(at);
            copies.push(CredentialCopy { holder_key_id: Some(key.id.clone()), credential, status: None, uses: 0 });
            used.push(key);
        }
        for copy in &mut copies {
            copy.status = self.status_of_copy(&copy.credential, None).await;
        }
        let CredentialCopy { holder_key_id, credential, status, uses } = copies.remove(0);
        let mut record = CredentialRecord {
            id: uuid::Uuid::new_v4().to_string(),
            connection_id: None,
            exchange_id: Some(offer.id.clone()),
            holder_key_id,
            credential,
            received_at: now_seconds(),
            status,
            issuer_trust: None,
            copies,
            uses,
            key_lost: false,
        };
        record.next_copy();
        record.issuer_trust = self.issuer_trust_of(&record).await;
        {
            let mut store = self.store();
            let kept = store.data.openid_offers.iter_mut().find(|o| o.id == offer.id);
            let Some(kept) = kept.filter(|o| matches!(o.state, OpenIdOfferState::OfferReceived | OpenIdOfferState::Waiting)) else {
                return Err(problem("the offer was declined meanwhile"));
            };
            kept.came(index, record.id.clone());
            store.data.holder_keys.extend(used);
            store.data.credentials.push(record.clone());
            store.save()?;
        }
        self.emit(AgentEvent::CredentialReceived { credential: CredentialSummary::from(&record) });
        Ok(())
    }

    /// A credential an issuer gave, checked: its signature, that it is what was offered, and bound to `holder`.
    fn verify_issued_copy(&self, offered: &OfferedCredential, compact: &str, holder: &HolderKey) -> Result<StoredCredential> {
        let issuer_anchors = self.trust_anchors(crate::oid4vp::TrustUse::Issuers);
        if offered.format == "mso_mdoc" {
            let doc = owt_vc::mdoc::VerifiedMdoc::verify(compact, offered.vct.as_deref().unwrap_or_default(), &holder.key.public(), &issuer_anchors, now_seconds());
            return Ok(StoredCredential::Mdoc(doc.map_err(|e| problem(e.to_string()))?));
        }
        let sd_jwt = SdJwt::parse(compact).map_err(|e| problem(e.to_string()))?;
        if sd_jwt.kb_jwt.is_some() {
            return Err(problem("an issued credential must not have a Key Binding JWT"));
        }
        let vc = crate::status::verify_issued(&sd_jwt, &self.store(), &issuer_anchors)?;
        if let Some(vct) = &offered.vct {
            if &vc.vct != vct {
                return Err(problem(format!("the issuer sent a {} credential, not the {vct} offered", vc.vct)));
            }
        }
        check_bound(vc.cnf(), holder)?;
        Ok(StoredCredential::SdJwt(vc))
    }
}

/// Whether two copies say the same, but for what is each copy's own.
fn same_credential(a: &StoredCredential, b: &StoredCredential) -> bool {
    let said = |credential: &StoredCredential| {
        let mut claims = credential.claims();
        if matches!(credential, StoredCredential::SdJwt(_)) {
            claims.retain(|name, _| !["cnf", "status", "iat", "nbf", "exp", "jti"].contains(&name.as_str()));
        }
        (credential.issuer().to_string(), credential.credential_type(), claims)
    };
    said(a) == said(b)
}

enum Body {
    Empty,
    Form(Vec<(String, String)>),
    Json(Value),
    /// An encrypted request.
    Jwt(String),
}

/// A token, and what it takes to use and renew it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Grant {
    access_token: String,
    expires_at: Option<u64>,
    refresh_token: Option<String>,
    /// The key the token is bound to, unless it is a bearer token.
    dpop: Option<Dpop>,
    /// Who we said we are.
    #[serde(default)]
    instance: Option<Instance>,
}

impl Grant {
    /// From a token endpoint's answer to a request with this DPoP key.
    fn parse(token: &Value, dpop: Option<Dpop>, instance: Option<Instance>) -> Result<Self> {
        let string = |name: &str| token.get(name).and_then(Value::as_str).map(str::to_string);
        let access_token = string("access_token").ok_or_else(|| problem("no access token"))?;
        let token_type = string("token_type").unwrap_or_else(|| "Bearer".into());
        let dpop = match (token_type.to_ascii_lowercase().as_str(), dpop) {
            ("bearer", _) => None,
            ("dpop", Some(dpop)) => Some(dpop),
            _ => return Err(problem(format!("the issuer gave a {token_type} token, which this wallet can't use"))),
        };
        let expires_at = token.get("expires_in").and_then(Value::as_u64).map(|seconds| now_seconds().saturating_add(seconds));
        Ok(Self { access_token, expires_at, refresh_token: string("refresh_token"), dpop, instance })
    }

    /// Whether the token has ended, or is about to.
    fn is_over(&self) -> bool {
        self.expires_at.is_some_and(|at| at <= now_seconds() + 5)
    }
}

/// A DPoP key (RFC 9449) for one offer's token, and the nonce the server last gave.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Dpop {
    key: SigningKey,
    /// What the server calls the key's algorithm, if not by the usual name.
    #[serde(default)]
    alg: Option<String>,
    nonce: Option<String>,
}

impl Dpop {
    fn new(key: SigningKey, alg: Option<&str>) -> Self {
        Self { key, alg: alg.map(str::to_string), nonce: None }
    }

    /// A proof for one request: the method and URL (without query or fragment), and the token's hash when it carries
    /// one.
    fn proof(&self, method: &Method, url: &str, access_token: Option<&str>) -> Result<String> {
        let mut htu = Url::parse(url).map_err(|_| problem(format!("not a URL: {url}")))?;
        htu.set_query(None);
        htu.set_fragment(None);
        let header = json!({ "typ": "dpop+jwt", "alg": self.alg.as_deref().unwrap_or(self.key.alg()), "jwk": self.key.public().to_jwk() });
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

/// The client identifier the wallet gives authorization servers (a public client: no secret), unless somebody vouches for
/// it: then it is the one that they give it.
pub const CLIENT_ID: &str = "open-wallet";

fn client_id(instance: &Option<Instance>) -> &str {
    instance.as_ref().map_or(CLIENT_ID, |instance| &instance.client_id)
}

fn random_token(bytes: usize) -> String {
    use rand_core::RngCore;
    let mut buf = vec![0u8; bytes];
    rand_core::OsRng.fill_bytes(&mut buf);
    b64url_encode(buf)
}

/// The algorithm to sign with, of those offered and as named there: ES256 first, as credentials are bound to the key, and it
/// is the one that all verifiers of the high assurance profile (HAIP) take. Else Ed25519, also known as EdDSA.
fn pick_alg(offered: &[String]) -> Option<&'static str> {
    ["ES256", "Ed25519", "EdDSA"].into_iter().find(|alg| offered.iter().any(|a| a == alg))
}

pub(crate) fn new_key(alg: &str) -> SigningKey {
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
