//! OpenID for Verifiable Presentations (OpenID4VP 1.0), as wallet: same-device or cross-device requests by link
//! (`openid4vp://…`), DCQL queries answered with SD-JWT VC presentations, and the `direct_post` and `direct_post.jwt`
//! response modes (the latter encrypted to the verifier's P-256 key with ECDH-ES, as HAIP requires).
//!
//! [`Agent::receive_openid_request`] fetches and checks the request and keeps it; [`Agent::openid_request_preview`]
//! says what answering would share, and nothing is sent until [`Agent::accept_openid_request`] (or
//! [`Agent::decline_openid_request`]).
//!
//! Verifiers are identified by their client identifier prefix:
//! - `decentralized_identifier:<did>` (and the earlier bare `did:…`): the request object must be signed with a key
//!   of that DID (did:key and did:peer for now).
//! - `x509_san_dns:<name>` and `x509_hash:<sha256>`: the request object is signed with the key of the certificate
//!   in its `x5c`, whose chain must lead to a certificate the wallet trusts ([`Agent::trust_certificate`]); the
//!   certificate must name that DNS name (and the answer go to that host), or be the one with that hash.
//! - `redirect_uri:<uri>`: an unsigned request that names no one; the response goes back to that URI only.
//!
//! A request may ask the user to agree to something with a credential, such as a payment (transaction data). The wallet
//! takes those types its app can show ([`AgentConfig::transaction_types`](crate::AgentConfig::transaction_types)), all of
//! which is in [`OpenIdRequest::transactions`], and signs them with the presentation.
//!
//! Not yet: verifier attestations, trust lists (LoTL), certificate revocation, Presentation Exchange over
//! OpenID4VP, the Digital Credentials API, and formats other than SD-JWT VC.

use std::collections::{BTreeMap, BTreeSet};

use owt_didcomm::did::{did_of, same_did, DidResolver};
use owt_didcomm::jwe::ecdh_es_compact;
use owt_didcomm::jws::Jwt;
use owt_didcomm::message::now_seconds;
use owt_vc::dcql::DcqlQuery;
use owt_vc::transaction::Transaction;
use owt_vc::x509::{verify_chain, Certificate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use url::Url;

use crate::agent::{Agent, AgentEvent};
use crate::credentials::{as_chosen, problem, Binding, SharedCredential};
use crate::error::{AgentError, Result};
use crate::oid4vci::checked_url;
use crate::store::StoredCredential;

/// Schemes a request link may use: the generic one and the profiles' own.
/// The link schemes of presentation requests.
pub const SCHEMES: &[&str] = &["openid4vp", "haip-vp", "eudi-openid4vp", "mdoc-openid4vp"];
const DID_PREFIX: &str = "decentralized_identifier:";
const REDIRECT_URI_PREFIX: &str = "redirect_uri:";
const REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";
const X509_SAN_DNS_PREFIX: &str = "x509_san_dns:";
/// How a request names a wallet that isn't known (OpenID4VP, 5.8).
const STATIC_WALLET: &str = "https://self-issued.me/v2";
const X509_HASH_PREFIX: &str = "x509_hash:";
const CLOCK_SKEW: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenIdRequestState {
    /// Waiting for the user.
    RequestReceived,
    PresentationSent,
    Declined,
    Failed,
}

/// An OpenID4VP authorization request we hold.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpenIdRequest {
    pub id: String,
    /// The verifier's client identifier, with its prefix.
    pub client_id: String,
    /// Who the wallet checked the verifier to be: its DID, or the host the answer goes to for an unsigned request.
    pub verifier: String,
    /// Whether the request was signed by `verifier` (false: anyone could have made it).
    pub signed: bool,
    /// The name the verifier gives itself (`client_metadata.client_name`): its claim, not checked.
    pub verifier_name: Option<String>,
    /// For a verifier identified by X.509: its certificate, and the trusted certificate it chains to.
    #[serde(default)]
    pub certificate: Option<VerifierCertificate>,
    pub dcql_query: Value,
    /// What answering agrees to, besides sharing: the user must have seen all of it.
    #[serde(default)]
    pub transactions: Vec<Transaction>,
    pub state: OpenIdRequestState,
    /// What was shared, by Credential Query, once sent.
    pub shared: Option<Value>,
    pub error: Option<String>,
    /// Where the verifier sends the user after a same-device presentation.
    pub redirect_uri: Option<String>,
    pub created_at: u64,
    // How to answer: kept out of what the app shows
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    response_uri: String,
    #[serde(default)]
    response_mode: String,
    #[serde(default)]
    request_state: Option<String>,
    /// The verifier's key to encrypt the response to, and the content encryption, for `direct_post.jwt`.
    #[serde(default)]
    encryption: Option<(Value, String)>,
    /// The algorithms the verifier takes for Key Binding JWTs, if it says.
    #[serde(default)]
    kb_algs: Vec<String>,
}

impl OpenIdRequest {
    /// What the app shows: everything but how to answer.
    pub fn public(&self) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or_default();
        if let Some(map) = value.as_object_mut() {
            for key in ["nonce", "response_uri", "response_mode", "request_state", "encryption", "kb_algs"] {
                map.remove(key);
            }
        }
        value
    }
}

/// The certificate a verifier signed its request with, as the wallet checked it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifierCertificate {
    pub subject: String,
    /// SHA-256 of the certificate, base64url.
    pub sha256: String,
    /// The subject of the trusted certificate its chain leads to.
    pub trusted_via: String,
}

/// What a trusted certificate vouches for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustUse {
    /// Verifiers (OpenID4VP requests signed with `x5c`).
    Verifiers,
    /// Credential issuers named by X.509 certificates, and the status lists they sign.
    Issuers,
    /// CAs that certify the wallet's own signing keys (CAWG Certificate Enrollment).
    Signing,
}

fn verifiers_only() -> Vec<TrustUse> {
    vec![TrustUse::Verifiers]
}

/// A certificate the wallet trusts to vouch for verifiers or issuers (a registrar's or trust list's CA, or a
/// verifier's or issuer's own certificate).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustedCertificate {
    pub subject: String,
    pub sha256: String,
    /// Expiry, as Unix seconds.
    pub not_after: u64,
    pub is_ca: bool,
    pub added_at: u64,
    /// The certificate, base64 DER.
    pub certificate: String,
    /// What it vouches for (certificates trusted before issuers could be are trusted for verifiers).
    #[serde(default = "verifiers_only")]
    pub uses: Vec<TrustUse>,
}

/// A DER certificate as the base64 text [`Agent::trust_certificate`] reads.
pub fn der_to_base64(der: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(der)
}

/// Whether a link is an OpenID4VP request.
pub fn is_request_link(link: &str) -> bool {
    let Ok(url) = Url::parse(link.trim()) else { return false };
    let has = |name: &str| url.query_pairs().any(|(k, _)| k == name);
    SCHEMES.contains(&url.scheme()) || (has("client_id") && (has("request_uri") || has("request") || has("dcql_query")))
}

impl Agent {
    /// Read a request link: fetch the request object if it is by reference, check who signed it, and keep the
    /// request for the user.
    pub async fn receive_openid_request(&self, link: &str) -> Result<OpenIdRequest> {
        let url = Url::parse(link.trim()).map_err(|_| problem("not a presentation request link"))?;
        let query: BTreeMap<String, String> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
        let outer_client_id = query.get("client_id").cloned().ok_or_else(|| problem("the request names no client_id"))?;

        // The request: a request object by reference or by value, or (unsigned) the link's own parameters
        let request_jwt = match (query.get("request_uri"), query.get("request")) {
            (Some(uri), None) => {
                let uri = checked_url(uri, "request URI")?;
                let post = query.get("request_uri_method").is_some_and(|m| m == "post");
                let request = if post { self.http().post(uri.clone()).form(&[("wallet_metadata", wallet_metadata().to_string())]) } else { self.http().get(uri.clone()) };
                let response = request.header("accept", "application/oauth-authz-req+jwt").send().await?;
                if !response.status().is_success() {
                    return Err(problem(format!("{uri} answered {}", response.status())));
                }
                Some(response.text().await?.trim().to_string())
            }
            (None, Some(by_value)) => Some(by_value.clone()),
            (None, None) => None,
            _ => return Err(problem("a request has request_uri or request, not both")),
        };
        let (params, signed_by): (Map<String, Value>, Option<Signer>) = match &request_jwt {
            Some(compact) => {
                let jwt = Jwt::parse(compact).map_err(|e| problem(format!("the request object: {e}")))?;
                let alg = jwt.header.get("alg").and_then(Value::as_str).unwrap_or("none");
                // Else something the verifier signed for another purpose could pass for a request (OpenID4VP, 5). Unsigned
                // ones tend to come without
                let typ = jwt.header.get("typ").and_then(Value::as_str);
                if typ != Some(REQUEST_OBJECT_TYP) && (alg != "none" || typ.is_some()) {
                    return Err(problem(format!("the request object's typ is not {REQUEST_OBJECT_TYP}, but {}", typ.unwrap_or("missing"))));
                }
                let signer = if alg == "none" { None } else { Some(self.verify_request_object(&jwt, &outer_client_id)?) };
                (jwt.claims, signer)
            }
            None => {
                let mut params = Map::new();
                for (k, v) in &query {
                    // Objects arrive as JSON strings
                    let value = if matches!(k.as_str(), "dcql_query" | "client_metadata" | "transaction_data") { serde_json::from_str(v).unwrap_or(json!(v)) } else { json!(v) };
                    params.insert(k.clone(), value);
                }
                (params, None)
            }
        };
        let text = |name: &str| params.get(name).and_then(Value::as_str);
        let client_id = text("client_id").unwrap_or(&outer_client_id).to_string();
        if client_id != outer_client_id {
            return Err(problem("the request object is for another client_id than the link"));
        }
        if let Some(exp) = params.get("exp").and_then(Value::as_u64) {
            if exp + CLOCK_SKEW < now_seconds() {
                return Err(problem("the request has expired"));
            }
        }
        if text("response_type") != Some("vp_token") {
            return Err(problem(format!("response_type {:?}: this wallet answers vp_token only", text("response_type"))));
        }
        let nonce = text("nonce").filter(|n| !n.is_empty()).ok_or_else(|| problem("the request has no nonce"))?.to_string();
        let response_mode = text("response_mode").unwrap_or("fragment").to_string();
        if !matches!(response_mode.as_str(), "direct_post" | "direct_post.jwt") {
            return Err(problem(format!("response mode {response_mode}: this wallet answers by direct_post or direct_post.jwt only")));
        }
        if params.contains_key("redirect_uri") {
            return Err(problem(format!("the request has a redirect_uri, which {response_mode} does not go with")));
        }
        // A verifier known by the address it is answered at need not say it twice (5.9.3)
        let response_uri = text("response_uri")
            .or_else(|| client_id.strip_prefix(REDIRECT_URI_PREFIX))
            .ok_or_else(|| problem("the request has no response_uri"))?
            .to_string();
        checked_url(&response_uri, "response URI")?;
        if params.contains_key("presentation_definition") && !params.contains_key("dcql_query") {
            return Err(problem("the request uses Presentation Exchange, which this wallet answers over DIDComm only; OpenID4VP needs DCQL"));
        }
        let dcql_query = params.get("dcql_query").cloned().ok_or_else(|| problem("the request has no dcql_query"))?;
        let query = DcqlQuery::parse(&dcql_query).map_err(|e| problem(e.to_string()))?;

        // Who the verifier is
        let verifier = match (&signed_by, client_id.strip_prefix(REDIRECT_URI_PREFIX)) {
            (Some(Signer::Did(did)), _) => did.clone(),
            (Some(Signer::Certificate { name, dns, .. }), _) => {
                // A DNS name vouched for by the certificate: the answer must go to that host
                if let Some(dns) = dns {
                    let host = checked_url(&response_uri, "response URI")?.host_str().unwrap_or_default().to_string();
                    if &host != dns {
                        return Err(problem(format!("the verifier's certificate names {dns}, but the answer would go to {host}")));
                    }
                }
                name.clone()
            }
            (None, Some(redirect)) => {
                if redirect != response_uri {
                    return Err(problem("an unsigned request must send the answer to its own client_id URI"));
                }
                checked_url(redirect, "client_id")?.host_str().unwrap_or_default().to_string()
            }
            (None, None) => return Err(problem(format!("an unsigned request from {client_id}: only redirect_uri verifiers may send one"))),
        };

        let transactions = match params.get("transaction_data").map(|data| self.read_transactions(data, &query)) {
            None => vec![],
            Some(Ok(transactions)) => transactions,
            Some(Err(error)) => {
                self.answer_with_error(&response_uri, text("state"), "invalid_transaction_data").await;
                return Err(problem(format!("the request asks to agree to something this wallet can't show: {error}")));
            }
        };

        let metadata = params.get("client_metadata").cloned().unwrap_or_default();
        let encryption = if response_mode == "direct_post.jwt" {
            let keys = metadata.pointer("/jwks/keys").and_then(Value::as_array).ok_or_else(|| problem("direct_post.jwt, but the verifier gives no key to encrypt to"))?;
            let key = keys
                .iter()
                .find(|k| k.get("kty") == Some(&json!("EC")) && k.get("crv") == Some(&json!("P-256")) && k.get("use").is_none_or(|u| u == "enc"))
                .ok_or_else(|| problem("the verifier gives no P-256 key to encrypt to"))?;
            let encs: Vec<&str> = metadata.get("encrypted_response_enc_values_supported").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_else(|| vec!["A128GCM"]);
            let enc = ["A128GCM", "A256GCM"].into_iter().find(|e| encs.contains(e)).ok_or_else(|| problem("the verifier takes no content encryption this wallet makes (A128GCM, A256GCM)"))?;
            Some((key.clone(), enc.to_string()))
        } else {
            None
        };

        let record = OpenIdRequest {
            id: uuid::Uuid::new_v4().to_string(),
            client_id,
            verifier,
            signed: signed_by.is_some(),
            verifier_name: metadata.get("client_name").and_then(Value::as_str).map(str::to_string),
            certificate: match signed_by {
                Some(Signer::Certificate { certificate, .. }) => Some(certificate),
                _ => None,
            },
            dcql_query,
            transactions,
            state: OpenIdRequestState::RequestReceived,
            shared: None,
            error: None,
            redirect_uri: None,
            created_at: now_seconds(),
            nonce,
            response_uri,
            response_mode,
            request_state: text("state").map(str::to_string),
            encryption,
            kb_algs: ["dc+sd-jwt", "vc+sd-jwt"]
                .iter()
                .filter_map(|format| metadata["vp_formats_supported"][format]["kb-jwt_alg_values"].as_array())
                .flatten()
                .filter_map(|alg| alg.as_str().map(str::to_string))
                .collect(),
        };
        {
            let mut store = self.store();
            store.data.openid_requests.push(record.clone());
            store.save()?;
        }
        let can_answer = self.openid_request_preview(&record.id, &BTreeMap::new()).is_ok();
        self.emit(AgentEvent::OpenIdRequestUpdated { request: record.public(), can_answer });
        Ok(record)
    }

    fn read_transactions(&self, data: &Value, query: &DcqlQuery) -> owt_vc::Result<Vec<Transaction>> {
        let malformed = || owt_vc::Error::Invalid("transaction_data is not a list of strings".into());
        let entries = data.as_array().filter(|entries| !entries.is_empty()).ok_or_else(malformed)?;
        entries.iter().map(|entry| Transaction::read(entry.as_str().ok_or_else(malformed)?, &self.inner.transaction_types, query)).collect()
    }

    /// Tell a verifier that it gets no presentation, best effort.
    async fn answer_with_error(&self, response_uri: &str, state: Option<&str>, error: &str) {
        let mut form = vec![("error", error)];
        form.extend(state.map(|state| ("state", state)));
        let _ = self.http().post(response_uri).form(&form).send().await;
    }

    /// Who signed a request object, checked against the identity its client_id claims.
    fn verify_request_object(&self, jwt: &Jwt, client_id: &str) -> Result<Signer> {
        if let Some(dns) = client_id.strip_prefix(X509_SAN_DNS_PREFIX) {
            let (leaf, certificate) = self.verify_x5c(jwt)?;
            if !leaf.dns_names().iter().any(|n| n.eq_ignore_ascii_case(dns)) {
                return Err(problem(format!("the verifier's certificate is not for {dns} (it names {})", leaf.dns_names().join(", "))));
            }
            return Ok(Signer::Certificate { name: dns.to_string(), dns: Some(dns.to_ascii_lowercase()), certificate });
        }
        if let Some(hash) = client_id.strip_prefix(X509_HASH_PREFIX) {
            let (leaf, certificate) = self.verify_x5c(jwt)?;
            if leaf.sha256() != hash {
                return Err(problem("the verifier's certificate is not the one its client_id names"));
            }
            let name = leaf.common_name().unwrap_or_else(|| leaf.subject());
            return Ok(Signer::Certificate { name, dns: None, certificate });
        }
        let did = client_id
            .strip_prefix(DID_PREFIX)
            .or_else(|| client_id.starts_with("did:").then_some(client_id))
            .ok_or_else(|| {
                let prefix = client_id.split_once(':').map(|(p, _)| p).unwrap_or(client_id);
                problem(format!("verifiers identified by {prefix} are not supported yet (only DIDs, and unsigned redirect_uri requests)"))
            })?;
        let kid = jwt.kid().ok_or_else(|| problem("the request object has no kid"))?;
        let kid = if kid.starts_with('#') { format!("{did}{kid}") } else { kid.to_string() };
        if !same_did(did_of(&kid), did) {
            return Err(problem(format!("the request is signed with {kid}, not a key of {did}")));
        }
        let doc = self.store().resolve(did).map_err(|e| problem(format!("can't resolve the verifier {did}: {e}")))?;
        let key = doc.authentication_key(&kid).or_else(|| doc.assertion_key(&kid)).ok_or_else(|| problem(format!("{kid} is not a signing key of {did}")))?;
        jwt.verify(&key.key).map_err(|e| problem(format!("the request's signature: {e}")))?;
        Ok(Signer::Did(did.to_string()))
    }

    /// The request object's `x5c` chain, validated up to a trusted certificate, and the signature by its leaf.
    fn verify_x5c(&self, jwt: &Jwt) -> Result<(Certificate, VerifierCertificate)> {
        let entries = jwt.header.get("x5c").and_then(Value::as_array).ok_or_else(|| problem("the request object has no x5c certificate chain"))?;
        let chain = entries
            .iter()
            .map(|e| e.as_str().ok_or_else(|| problem("an x5c entry is not a string")).and_then(|t| Certificate::from_base64(t).map_err(|e| problem(e.to_string()))))
            .collect::<Result<Vec<_>>>()?;
        let anchors = self.trust_anchors(TrustUse::Verifiers);
        let anchor = verify_chain(&chain, &anchors, now_seconds()).map_err(|e| {
            problem(format!("{e}. If you trust this verifier, add the certificate of its CA ({}) under Settings → Trusted verifiers", chain.last().unwrap().issuer()))
        })?;
        let leaf = chain[0].clone();
        jwt.verify(&leaf.public_key().map_err(|e| problem(e.to_string()))?).map_err(|e| problem(format!("the request's signature: {e}")))?;
        let certificate = VerifierCertificate { subject: leaf.subject(), sha256: leaf.sha256(), trusted_via: anchor.subject() };
        Ok((leaf, certificate))
    }

    pub fn trusted_certificates(&self) -> Vec<TrustedCertificate> {
        self.store().data.trusted_certificates.clone()
    }

    /// The trusted certificates for `use_`.
    pub fn trust_anchors(&self, use_: TrustUse) -> Vec<Certificate> {
        self.store().data.trusted_certificates.iter().filter(|t| t.uses.contains(&use_)).filter_map(|t| Certificate::from_base64(&t.certificate).ok()).collect()
    }

    /// Trust a certificate (PEM or base64 DER) to vouch for verifiers: a CA's (any verifier it issued a certificate
    /// to), or a verifier's own.
    pub fn trust_certificate(&self, text: &str) -> Result<TrustedCertificate> {
        self.trust_certificate_for(text, &[TrustUse::Verifiers])
    }

    /// Trust a certificate (PEM or base64 DER) for `uses`: verifiers, or issuers (a CA's, any issuer it issued a
    /// certificate to, or an issuer's own). A certificate already trusted gains the uses.
    pub fn trust_certificate_for(&self, text: &str, uses: &[TrustUse]) -> Result<TrustedCertificate> {
        if uses.is_empty() {
            return Err(problem("trusted for nothing"));
        }
        let certificate = Certificate::parse(text).map_err(|e| problem(e.to_string()))?;
        certificate.public_key().map_err(|e| problem(e.to_string()))?;
        let trusted = TrustedCertificate {
            subject: certificate.subject(),
            sha256: certificate.sha256(),
            not_after: certificate.not_after(),
            is_ca: certificate.is_ca(),
            added_at: now_seconds(),
            certificate: certificate.to_base64(),
            uses: uses.to_vec(),
        };
        let mut store = self.store();
        if let Some(known) = store.data.trusted_certificates.iter_mut().find(|t| t.sha256 == trusted.sha256) {
            let before = known.uses.len();
            for u in uses {
                if !known.uses.contains(u) {
                    known.uses.push(*u);
                }
            }
            let known = known.clone();
            if known.uses.len() != before {
                store.save()?;
            }
            return Ok(known);
        }
        store.data.trusted_certificates.push(trusted.clone());
        store.save()?;
        Ok(trusted)
    }

    pub fn untrust_certificate(&self, sha256: &str) -> Result<()> {
        let mut store = self.store();
        let before = store.data.trusted_certificates.len();
        store.data.trusted_certificates.retain(|t| t.sha256 != sha256);
        if store.data.trusted_certificates.len() == before {
            return Err(AgentError::NotFound(format!("trusted certificate {sha256}")));
        }
        store.save()
    }

    pub fn openid_requests(&self) -> Vec<OpenIdRequest> {
        self.store().data.openid_requests.clone()
    }

    pub fn openid_request(&self, id: &str) -> Result<OpenIdRequest> {
        self.store().data.openid_requests.iter().find(|r| r.id == id).cloned().ok_or_else(|| AgentError::NotFound(format!("request {id}")))
    }

    fn update_openid_request(&self, id: &str, change: impl FnOnce(&mut OpenIdRequest)) -> Result<OpenIdRequest> {
        let updated = {
            let mut store = self.store();
            let request = store.data.openid_requests.iter_mut().find(|r| r.id == id).ok_or_else(|| AgentError::NotFound(format!("request {id}")))?;
            change(request);
            let updated = request.clone();
            store.save()?;
            updated
        };
        self.emit(AgentEvent::OpenIdRequestUpdated { request: updated.public(), can_answer: false });
        Ok(updated)
    }

    /// Which credential would answer each Credential Query, and what of it would be shared.
    pub fn openid_request_preview(&self, id: &str, chosen: &BTreeMap<String, String>) -> Result<BTreeMap<String, SharedCredential>> {
        let request = self.openid_request(id)?;
        let query = DcqlQuery::parse(&request.dcql_query).map_err(|e| problem(e.to_string()))?;
        self.request_preview(&request, &query, chosen)
    }

    fn request_preview(&self, request: &OpenIdRequest, query: &DcqlQuery, chosen: &BTreeMap<String, String>) -> Result<BTreeMap<String, SharedCredential>> {
        let preview = self.dcql_preview(query, chosen, true, &request.kb_algs)?;
        let error = match self.agreeing(request, preview) {
            Ok(preview) => return Ok(preview),
            Err(error) => error,
        };
        // Another mdoc may do, whose issuer lets it agree. Not instead of one that was chosen.
        let ids: Vec<String> = self.store().data.credentials.iter().filter(|c| matches!(c.credential, StoredCredential::Mdoc(_))).map(|c| c.id.clone()).collect();
        let open: BTreeSet<&String> = request.transactions.iter().flat_map(|t| &t.credential_ids).filter(|id| !chosen.contains_key(*id)).collect();
        for query_id in open {
            for id in &ids {
                let mut other = chosen.clone();
                other.insert(query_id.clone(), id.clone());
                if let Ok(preview) = self.dcql_preview(query, &other, true, &request.kb_algs).and_then(|preview| self.agreeing(request, preview)) {
                    return Ok(preview);
                }
            }
        }
        Err(error)
    }

    /// Which credential of an answer agrees to each transaction: one does.
    fn agreeing(&self, request: &OpenIdRequest, mut preview: BTreeMap<String, SharedCredential>) -> Result<BTreeMap<String, SharedCredential>> {
        for (place, transaction) in request.transactions.iter().enumerate() {
            let able = |shared: &SharedCredential| {
                let store = self.store();
                match store.data.credentials.iter().find(|c| c.id == shared.credential_id).map(|c| &c.credential) {
                    // To one of each type, that its issuer allows
                    Some(StoredCredential::Mdoc(doc)) => {
                        doc.may_agree_to(transaction).unwrap_or(false) && !shared.agrees_to.iter().any(|other| request.transactions[*other].r#type == transaction.r#type)
                    }
                    Some(_) => true,
                    None => false,
                }
            };
            let id = transaction.credential_ids.iter().find(|id| preview.get(*id).is_some_and(able)).ok_or_else(|| {
                problem(format!("nothing that would be shared is a credential to agree to the {} with", transaction.title.to_lowercase()))
            })?;
            preview.get_mut(id).unwrap().agrees_to.push(place);
        }
        Ok(preview)
    }

    /// Send the presentations: each chosen credential with only the claims asked for, bound to this verifier
    /// (its client_id) and nonce. This also agrees to the request's [`OpenIdRequest::transactions`]. `chosen` is as in [`Agent::accept_proof_request`]. Returns the request with `redirect_uri` set if the verifier gave one.
    pub async fn accept_openid_request(&self, id: &str, chosen: &BTreeMap<String, String>) -> Result<OpenIdRequest> {
        let request = self.openid_request(id)?;
        if request.state != OpenIdRequestState::RequestReceived {
            return Err(problem(format!("the request is {:?}", request.state)));
        }
        let query = DcqlQuery::parse(&request.dcql_query).map_err(|e| problem(e.to_string()))?;
        let preview = self.request_preview(&request, &query, chosen)?;
        let selected = as_chosen(&preview, chosen)?;
        // Refresh status only for selected mdocs. Never silently substitute a different credential after consent.
        for shared in preview.values() {
            let refresh = self.store().data.credentials.iter().any(|c| c.id == shared.credential_id &&
                matches!(&c.credential, StoredCredential::Mdoc(doc) if doc.status.is_some()));
            if refresh {
                let checked = self.check_credential_status(&shared.credential_id).await?;
                if !checked.is_some_and(|s| s.error.is_none() && s.status == Some(owt_vc::status::Status::Valid)) {
                    return Err(problem("the mdoc status could not be confirmed as valid"));
                }
            }
        }
        let transactions = preview
            .iter()
            .map(|(id, shared)| (id.clone(), shared.agrees_to.iter().map(|place| request.transactions[*place].encoded.clone()).collect()))
            .collect();
        let binding = Binding { audience: &request.client_id, nonce: &request.nonce, algs: &request.kb_algs, transactions: &transactions };
        let vp_token = self.dcql_vp_token(&query, &selected, &binding,
            Some((&request.response_uri, request.encryption.as_ref().map(|(key, _)| key)))).await?;
        // The person may have declined instead of approving the signature
        if self.openid_request(id)?.state != OpenIdRequestState::RequestReceived {
            return Err(problem("the request was answered meanwhile"));
        }
        let mut answer = json!({ "vp_token": vp_token });
        if let Some(state) = &request.request_state {
            answer["state"] = json!(state);
        }
        let form: Vec<(String, String)> = match &request.encryption {
            Some((key, enc)) => {
                let mut header = Map::new();
                if let Some(kid) = key.get("kid") {
                    header.insert("kid".into(), kid.clone());
                }
                let jwe = ecdh_es_compact(&serde_json::to_vec(&answer).unwrap(), key, enc, &header).map_err(|e| problem(e.to_string()))?;
                vec![("response".into(), jwe)]
            }
            None => {
                let mut form = vec![("vp_token".to_string(), Value::Object(vp_token).to_string())];
                if let Some(state) = &request.request_state {
                    form.push(("state".into(), state.clone()));
                }
                form
            }
        };
        let response = self.http().post(&request.response_uri).form(&form).send().await?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or_default();
        if !status.is_success() {
            let code = body.get("error").and_then(Value::as_str).unwrap_or("error");
            let description = body.get("error_description").and_then(Value::as_str).unwrap_or_default();
            let reason = format!("the verifier refused the presentation ({status}): {code} {description}").trim().to_string();
            self.update_openid_request(id, |r| {
                r.state = OpenIdRequestState::Failed;
                r.error = Some(reason.clone());
            })?;
            return Err(problem(reason));
        }
        let redirect_uri = body.get("redirect_uri").and_then(Value::as_str).filter(|u| checked_url(u, "redirect URI").is_ok()).map(str::to_string);
        let shared = serde_json::to_value(&preview).unwrap();
        self.update_openid_request(id, |r| {
            r.state = OpenIdRequestState::PresentationSent;
            r.shared = Some(shared);
            r.redirect_uri = redirect_uri;
        })
    }

    /// Decline: tell the verifier the user said no (`access_denied`), best effort.
    pub async fn decline_openid_request(&self, id: &str) -> Result<OpenIdRequest> {
        let request = self.openid_request(id)?;
        if request.state != OpenIdRequestState::RequestReceived {
            return Err(problem(format!("the request is {:?}", request.state)));
        }
        // First of all, so that an answer that waits for the person's approval isn't sent
        let declined = self.update_openid_request(id, |r| r.state = OpenIdRequestState::Declined)?;
        self.answer_with_error(&request.response_uri, request.request_state.as_deref(), "access_denied").await;
        Ok(declined)
    }
}

/// Who signed a request object.
enum Signer {
    Did(String),
    Certificate { name: String, dns: Option<String>, certificate: VerifierCertificate },
}

/// What this wallet supports, for a verifier that asks (`request_uri_method=post`).
fn wallet_metadata() -> Value {
    json!({
        // RFC 8414 wants both. The issuer is what a verifier names in `aud` if it knows nothing of the wallet
        "issuer": STATIC_WALLET,
        "response_types_supported": ["vp_token"],
        "response_modes_supported": ["direct_post", "direct_post.jwt"],
        "vp_formats_supported": { "mso_mdoc": { "issuerauth_alg_values": [-7, -35, -8], "deviceauth_alg_values": [-7, -8] }, "dc+sd-jwt": { "sd-jwt_alg_values": ["EdDSA", "Ed25519", "ES256"], "kb-jwt_alg_values": ["EdDSA", "Ed25519", "ES256"] } },
        "client_id_prefixes_supported": ["decentralized_identifier", "x509_san_dns", "x509_hash", "redirect_uri"],
        "request_object_signing_alg_values_supported": ["EdDSA", "Ed25519", "ES256"],
        "authorization_encryption_alg_values_supported": ["ECDH-ES"],
        "authorization_encryption_enc_values_supported": ["A128GCM", "A256GCM"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_links() {
        assert!(is_request_link("openid4vp://?client_id=x&request_uri=https%3A%2F%2Fv.example%2Fr"));
        assert!(is_request_link("haip-vp://?client_id=x&request_uri=https%3A%2F%2Fv.example%2Fr"));
        assert!(is_request_link("https://wallet.example/authorize?client_id=x&request_uri=https%3A%2F%2Fv.example%2Fr"));
        assert!(!is_request_link("https://example.org/?oob=abc"));
        assert!(!is_request_link("openid-credential-offer://?credential_offer_uri=x"));
    }

    /// A request object by value, signed by a verifier known by its DID.
    fn signed_request(typ: Option<&str>, more: Value) -> String {
        let key = owt_didcomm::Ed25519KeyPair::generate();
        let public = key.public();
        let client_id = format!("decentralized_identifier:{}", owt_didcomm::did::key::did_key(&public));
        let mut header = Map::from_iter([("kid".to_string(), json!(owt_didcomm::did::key::did_key_url(&public)))]);
        header.extend(typ.map(|typ| ("typ".to_string(), json!(typ))));
        let mut claims = json!({
            "client_id": client_id, "response_type": "vp_token", "response_mode": "direct_post", "response_uri": "http://127.0.0.1:9/post", "nonce": "n-0S6",
            "dcql_query": { "credentials": [{ "id": "id", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/id"] } }] },
        });
        claims.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let jwt = owt_didcomm::jws::sign_jwt_with(&header, &claims, &key.into()).unwrap();
        let mut link = Url::parse("openid4vp://").unwrap();
        link.query_pairs_mut().append_pair("client_id", &client_id).append_pair("request", &jwt);
        link.to_string()
    }

    #[tokio::test]
    async fn requests_we_must_not_answer_are_refused() {
        let wallet = Agent::open(Default::default()).unwrap();
        wallet.receive_openid_request(&signed_request(Some(REQUEST_OBJECT_TYP), json!({}))).await.unwrap();
        let refused = [
            (signed_request(None, json!({})), "missing"),
            (signed_request(Some("JWT"), json!({})), "typ"),
            (signed_request(Some(REQUEST_OBJECT_TYP), json!({ "transaction_data": ["eyJ0eXBlIjoicGF5bWVudCJ9"] })), "can't show"),
            (signed_request(Some(REQUEST_OBJECT_TYP), json!({ "redirect_uri": "https://verifier.example/back" })), "redirect_uri"),
        ];
        for (link, why) in refused {
            let error = wallet.receive_openid_request(&link).await.unwrap_err().to_string();
            assert!(error.contains(why), "{error}");
        }
        assert_eq!(wallet.openid_requests().len(), 1);
    }

    #[tokio::test]
    async fn a_verifier_named_by_its_address_need_not_repeat_it() {
        let wallet = Agent::open(Default::default()).unwrap();
        let mut link = Url::parse("openid4vp://").unwrap();
        let query = json!({ "credentials": [{ "id": "id", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/id"] } }] });
        link.query_pairs_mut()
            .append_pair("client_id", "redirect_uri:https://verifier.example/post")
            .append_pair("response_type", "vp_token")
            .append_pair("response_mode", "direct_post")
            .append_pair("nonce", "n-0S6")
            .append_pair("dcql_query", &query.to_string());
        let request = wallet.receive_openid_request(link.as_str()).await.unwrap();
        assert_eq!((request.response_uri.as_str(), request.verifier.as_str()), ("https://verifier.example/post", "verifier.example"));
        link.query_pairs_mut().append_pair("response_uri", "https://elsewhere.example/post");
        assert!(wallet.receive_openid_request(link.as_str()).await.is_err());
    }
}
