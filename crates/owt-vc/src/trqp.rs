//! ToIP Trust Registry Query Protocol (TRQP) 2.0, its HTTPS binding, without I/O: the queries a wallet asks a trust
//! registry, the answers it checks, finding a registry from its authority's DID document, and the question to ask
//! about a credential's issuer.
//!
//! - Authorization (`POST /authorization`): does `authority_id` authorize `entity_id` to take `action` on
//!   `resource`? `context.time` asks as of a moment instead of now
//! - Recognition (`POST /recognition`): does `authority_id` recognize `entity_id` (another authority) as
//!   authoritative for `action` on `resource`?
//!
//! TRQP leaves discovery open (an authority's DID document should name its registry). Like consent-a-tron's
//! registry, the wallet looks for a `TrustRegistryQueryProtocol` service, and a `GovernanceFramework` one.
//!
//! The question about an issuer follows consent-a-tron's convention: action `issue`, the credential's most specific
//! type (`vct` for an SD-JWT VC) as resource, and the time it was issued, so revoking an issuer later doesn't undo
//! credentials it issued while authorized.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{invalid, malformed, Result};

pub const AUTHORIZATION_PATH: &str = "/authorization";
pub const RECOGNITION_PATH: &str = "/recognition";
/// A DID document service naming an authority's trust registry, as consent-a-tron's registry publishes it.
pub const REGISTRY_SERVICE_TYPES: &[&str] = &["TrustRegistryQueryProtocol", "TRQP", "TrustRegistry"];
pub const GOVERNANCE_SERVICE_TYPE: &str = "GovernanceFramework";
/// The action an issuer is asked about.
pub const ISSUE: &str = "issue";

/// Which TRQP query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QueryKind {
    Authorization,
    Recognition,
}

impl QueryKind {
    pub fn path(self) -> &'static str {
        match self {
            Self::Authorization => AUTHORIZATION_PATH,
            Self::Recognition => RECOGNITION_PATH,
        }
    }

    fn answer_field(self) -> &'static str {
        match self {
            Self::Authorization => "authorized",
            Self::Recognition => "recognized",
        }
    }
}

/// A query's `context`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryContext {
    /// Ask as of this moment (RFC 3339 with `Z`), not now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Authorization only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
}

/// An authorization or recognition query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Query {
    pub entity_id: String,
    pub authority_id: String,
    pub action: String,
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<QueryContext>,
}

/// Whether `s` is one RFC 3986 string (TRQP's identifiers): non-empty, no whitespace or control characters.
fn is_uri_string(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// A time as TRQP wants it: RFC 3339 in UTC with `Z`.
pub fn utc_time(time: &str) -> Option<String> {
    crate::time::parse_datetime(time).map(crate::time::format_datetime)
}

impl Query {
    pub fn new(entity_id: impl Into<String>, authority_id: impl Into<String>, action: impl Into<String>, resource: impl Into<String>) -> Self {
        Self { entity_id: entity_id.into(), authority_id: authority_id.into(), action: action.into(), resource: resource.into(), context: None }
    }

    /// Ask as of `time` (normalized to `Z`).
    pub fn at(mut self, time: Option<&str>) -> Self {
        if let Some(time) = time {
            let time = utc_time(time).unwrap_or_else(|| time.to_string());
            self.context.get_or_insert_with(QueryContext::default).time = Some(time);
        }
        self
    }

    /// The checks TRQP makes of a query: identifiers that are single URI strings, a non-empty action and resource,
    /// and an RFC 3339 `Z` time.
    pub fn validate(&self, kind: QueryKind) -> Result<()> {
        for (name, value) in [("entity_id", &self.entity_id), ("authority_id", &self.authority_id)] {
            if !is_uri_string(value) {
                return Err(invalid(format!("{name} must be a URI, not {value:?}")));
            }
        }
        if self.action.trim().is_empty() || self.resource.trim().is_empty() {
            return Err(invalid("action and resource must not be empty"));
        }
        if let Some(context) = &self.context {
            if let Some(time) = &context.time {
                if !time.ends_with('Z') || crate::time::parse_datetime(time).is_none() {
                    return Err(invalid(format!("context.time must be RFC 3339 in UTC with Z, not {time:?}")));
                }
            }
            if context.locator.is_some() && kind == QueryKind::Recognition {
                return Err(invalid("a recognition query has no locator"));
            }
        }
        Ok(())
    }
}

/// A registry's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub kind: QueryKind,
    /// `authorized` or `recognized`.
    pub yes: bool,
    pub time_evaluated: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_requested: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Fields beyond TRQP's (some registries add `reason`, `evidence`, `expires`, `policy_epoch`).
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

impl Answer {
    /// `message`, or a registry's `reason`.
    pub fn explanation(&self) -> Option<String> {
        self.message.clone().or_else(|| self.extra.get("reason").and_then(Value::as_str).map(str::to_string))
    }
}

/// Read a 200 answer: it must echo the query's `entity_id`, `authority_id`, `action` and `resource`, and carry
/// `authorized` (or `recognized`) and `time_evaluated`. Unknown fields are kept, as TRQP's minor versions may add
/// them.
pub fn parse_answer(kind: QueryKind, query: &Query, body: &[u8]) -> Result<Answer> {
    let value: Value = serde_json::from_slice(body).map_err(|_| malformed("the trust registry's answer is not JSON"))?;
    let mut object = value.as_object().cloned().ok_or_else(|| malformed("the trust registry's answer is not an object"))?;
    for (name, asked) in [("entity_id", &query.entity_id), ("authority_id", &query.authority_id), ("action", &query.action), ("resource", &query.resource)] {
        match object.remove(name) {
            Some(Value::String(s)) if &s == asked => {}
            other => return Err(invalid(format!("the trust registry answered about {name} {other:?}, not {asked:?}"))),
        }
    }
    let yes = object.remove(kind.answer_field()).and_then(|v| v.as_bool()).ok_or_else(|| malformed(format!("the trust registry's answer has no {}", kind.answer_field())))?;
    let time_evaluated = match object.remove("time_evaluated") {
        Some(Value::String(t)) => t,
        _ => return Err(malformed("the trust registry's answer has no time_evaluated")),
    };
    let text = |v: Option<Value>| v.and_then(|v| v.as_str().map(str::to_string));
    let time_requested = text(object.remove("time_requested"));
    let message = text(object.remove("message"));
    object.remove("context");
    Ok(Answer { kind, yes, time_evaluated, time_requested, message, extra: object })
}

/// An RFC 7807 problem from a registry, as one line.
pub fn problem_text(status: u16, body: &[u8]) -> String {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let field = |k: &str| parsed.as_ref().and_then(|v| v[k].as_str().map(str::to_string));
    match (field("title"), field("detail")) {
        (Some(t), Some(d)) => format!("{t}: {d} ({status})"),
        (Some(t), None) | (None, Some(t)) => format!("{t} ({status})"),
        _ => format!("HTTP {status}"),
    }
}

// ---- discovery

/// Where a did:web document is: `did:web:host[%3Aport][:path…]` → `https://host[:port]/path…/did.json`, or
/// `/.well-known/did.json` without a path.
pub fn did_web_document_url(did: &str) -> Result<String> {
    let rest = did.strip_prefix("did:web:").ok_or_else(|| invalid(format!("{did} is not a did:web")))?;
    let rest = rest.split(['#', '?']).next().unwrap_or_default();
    let mut parts = rest.split(':');
    let host = parts.next().unwrap_or_default().replace("%3A", ":").replace("%3a", ":");
    if host.is_empty() || host.contains(['/', '@']) {
        return Err(invalid(format!("{did} has no host")));
    }
    let path: Vec<String> = parts.map(|p| p.replace("%2F", "/")).collect();
    if path.iter().any(|p| p.is_empty() || p == ".." || p == ".") {
        return Err(invalid(format!("{did} has an invalid path")));
    }
    Ok(if path.is_empty() { format!("https://{host}/.well-known/did.json") } else { format!("https://{host}/{}/did.json", path.join("/")) })
}

fn service_endpoints(doc: &Value, types: &[&str]) -> Vec<String> {
    let has_type = |s: &Value| match &s["type"] {
        Value::String(t) => types.contains(&t.as_str()),
        Value::Array(ts) => ts.iter().any(|t| t.as_str().is_some_and(|t| types.contains(&t))),
        _ => false,
    };
    let mut out = Vec::new();
    for service in doc["service"].as_array().into_iter().flatten().filter(|s| has_type(s)) {
        let endpoints = match &service["serviceEndpoint"] {
            Value::Array(a) => a.clone(),
            other => vec![other.clone()],
        };
        for e in endpoints {
            match e {
                Value::String(s) => out.push(s),
                Value::Object(o) => out.extend(o.get("uri").and_then(Value::as_str).map(str::to_string)),
                _ => {}
            }
        }
    }
    out
}

/// The trust registry endpoints an authority's DID document names. The document must be the authority's.
pub fn registry_endpoints(authority_id: &str, doc: &Value) -> Result<Vec<String>> {
    if doc["id"] != authority_id {
        return Err(invalid(format!("the DID document is for {}, not {authority_id}", doc["id"])));
    }
    Ok(service_endpoints(doc, REGISTRY_SERVICE_TYPES))
}

/// The governance framework an authority's DID document names, if it does.
pub fn governance_framework(doc: &Value) -> Option<String> {
    service_endpoints(doc, &[GOVERNANCE_SERVICE_TYPE]).into_iter().next()
}

// ---- issuers

/// What to ask about a credential's issuer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerQuestion {
    pub issuer: String,
    /// The governance framework the credential names (`governanceFramework`), if any: only its registry decides.
    pub framework: Option<String>,
    pub resource: String,
    /// When it was issued (RFC 3339 `Z`).
    pub time: Option<String>,
}

impl IssuerQuestion {
    pub fn query(&self, authority_id: &str, action: &str) -> Query {
        Query::new(&self.issuer, authority_id, action, &self.resource).at(self.time.as_deref())
    }
}

fn id_of(v: &Value) -> Option<&str> {
    v.as_str().or_else(|| v["id"].as_str())
}

/// The question about a W3C credential's issuer: the most specific type other than `VerifiableCredential` (and,
/// for a consent credential, `CawgConsentCredential`, as consent-a-tron asks), at `validFrom` (or
/// `issuanceDate`). `None` if the issuer or type isn't there.
pub fn w3c_issuer_question(credential: &Value) -> Option<IssuerQuestion> {
    let issuer = id_of(&credential["issuer"])?.to_string();
    let types: Vec<&str> = match &credential["type"] {
        Value::String(t) => vec![t.as_str()],
        Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    let specific: Vec<&str> = types.iter().copied().filter(|t| *t != "VerifiableCredential").collect();
    let resource = specific.iter().find(|t| **t != "CawgConsentCredential").or(specific.last())?.to_string();
    let time = credential["validFrom"].as_str().or(credential["issuanceDate"].as_str()).and_then(utc_time);
    let framework = credential.get("governanceFramework").and_then(id_of).map(str::to_string);
    Some(IssuerQuestion { issuer, framework, resource, time })
}

/// The question about an SD-JWT VC's issuer: its `vct`, at `iat`.
pub fn sd_jwt_issuer_question(iss: &str, vct: &str, claims: &Map<String, Value>) -> Option<IssuerQuestion> {
    if !is_uri_string(iss) || vct.is_empty() {
        return None;
    }
    let time = claims.get("iat").and_then(Value::as_i64).map(crate::time::format_datetime);
    let framework = claims.get("governanceFramework").and_then(id_of).map(str::to_string);
    Some(IssuerQuestion { issuer: iss.to_string(), framework, resource: vct.to_string(), time })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn queries_and_answers() {
        let q = Query::new("did:key:z6Mk1", "did:web:registry.example", "issue", "EditorialRelease").at(Some("2026-12-18T10:00:00+01:00"));
        assert_eq!(q.context.as_ref().unwrap().time.as_deref(), Some("2026-12-18T09:00:00Z"));
        q.validate(QueryKind::Authorization).unwrap();
        assert_eq!(serde_json::to_value(&q).unwrap()["context"], json!({ "time": "2026-12-18T09:00:00Z" }));
        assert!(Query::new("did key", "a:b", "issue", "x").validate(QueryKind::Authorization).is_err());
        assert!(Query::new("a:b", "a:c", "", "x").validate(QueryKind::Authorization).is_err());

        let body = json!({
            "entity_id": "did:key:z6Mk1", "authority_id": "did:web:registry.example", "action": "issue",
            "resource": "EditorialRelease", "authorized": true, "time_evaluated": "2026-12-18T11:00:00Z",
            "time_requested": "2026-12-18T09:00:00Z", "evidence": ["grant:1"]
        });
        let answer = parse_answer(QueryKind::Authorization, &q, body.to_string().as_bytes()).unwrap();
        assert!(answer.yes);
        assert_eq!(answer.time_requested.as_deref(), Some("2026-12-18T09:00:00Z"));
        assert_eq!(answer.extra["evidence"], json!(["grant:1"]));
        // About something else, or the wrong kind
        let mut other = body.clone();
        other["resource"] = json!("CommercialCampaign");
        assert!(parse_answer(QueryKind::Authorization, &q, other.to_string().as_bytes()).is_err());
        assert!(parse_answer(QueryKind::Recognition, &q, body.to_string().as_bytes()).is_err());
        assert_eq!(problem_text(404, br#"{"title":"action not found","status":404,"detail":"no such action"}"#), "action not found: no such action (404)");
    }

    #[test]
    fn discovery() {
        assert_eq!(did_web_document_url("did:web:localhost%3A4005").unwrap(), "https://localhost:4005/.well-known/did.json");
        assert_eq!(did_web_document_url("did:web:example.com:guild:registry").unwrap(), "https://example.com/guild/registry/did.json");
        assert!(did_web_document_url("did:web:example.com:..:x").is_err());
        assert!(did_web_document_url("did:key:z6Mk").is_err());
        let doc = json!({
            "id": "did:web:localhost%3A4005",
            "service": [
                { "id": "#trqp", "type": "TrustRegistryQueryProtocol", "serviceEndpoint": "http://localhost:4005" },
                { "id": "#governance", "type": "GovernanceFramework", "serviceEndpoint": "http://localhost:4005/governance" },
            ]
        });
        assert_eq!(registry_endpoints("did:web:localhost%3A4005", &doc).unwrap(), ["http://localhost:4005"]);
        assert_eq!(governance_framework(&doc).as_deref(), Some("http://localhost:4005/governance"));
        assert!(registry_endpoints("did:web:other.example", &doc).is_err());
    }

    #[test]
    fn issuer_questions() {
        let consent = json!({
            "type": ["VerifiableCredential", "CawgConsentCredential", "EditorialRelease"],
            "issuer": "did:key:z6MkProducer",
            "validFrom": "2026-12-18T09:00:00Z",
            "governanceFramework": { "id": "did:web:localhost%3A4005" },
        });
        let q = w3c_issuer_question(&consent).unwrap();
        assert_eq!((q.resource.as_str(), q.framework.as_deref(), q.time.as_deref()), ("EditorialRelease", Some("did:web:localhost%3A4005"), Some("2026-12-18T09:00:00Z")));
        let bare = json!({ "type": ["VerifiableCredential", "CawgConsentCredential"], "issuer": { "id": "did:key:z6Mk" }, "issuanceDate": "2026-01-01T00:00:00Z" });
        let q = w3c_issuer_question(&bare).unwrap();
        assert_eq!((q.resource.as_str(), q.framework.as_deref(), q.issuer.as_str()), ("CawgConsentCredential", None, "did:key:z6Mk"));
        let query = q.query("did:web:r.example", ISSUE);
        assert_eq!(query.context.unwrap().time.as_deref(), Some("2026-01-01T00:00:00Z"));
        let claims: Map<String, Value> = serde_json::from_value(json!({ "iat": 1_797_000_000 })).unwrap();
        assert_eq!(sd_jwt_issuer_question("did:web:dmv.example", "urn:eu.europa.ec.eudi:pid:1", &claims).unwrap().time.as_deref(), Some(owt_time(1_797_000_000).as_str()));
    }

    fn owt_time(secs: i64) -> String {
        crate::time::format_datetime(secs)
    }
}
