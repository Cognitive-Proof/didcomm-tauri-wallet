//! The Digital Credentials Query Language (OpenID4VP 1.0, section 6), for `dc+sd-jwt` credentials: which of the
//! holder's credentials answer each Credential Query, and which claims to disclose.
//!
//! The holder discloses only what is asked: with no `claims`, no selectively disclosable claim; with `claim_sets`,
//! the first set it can satisfy; with `credential_sets`, the first option it can satisfy of each required set, and
//! nothing for optional sets.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{invalid, Error, Result};
use crate::path::{select, ClaimPath};

pub const SD_JWT_VC_FORMAT: &str = "dc+sd-jwt";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DcqlQuery {
    pub credentials: Vec<CredentialQuery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_sets: Option<Vec<CredentialSetQuery>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialQuery {
    pub id: String,
    pub format: String,
    #[serde(default)]
    pub multiple: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_authorities: Option<Value>,
    #[serde(default = "yes")]
    pub require_cryptographic_holder_binding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Vec<ClaimsQuery>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_sets: Option<Vec<Vec<String>>>,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimsQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub path: ClaimPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<Value>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialSetQuery {
    pub options: Vec<Vec<String>>,
    #[serde(default = "yes")]
    pub required: bool,
}

/// A credential of the holder, as the query sees it.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    pub id: &'a str,
    pub format: &'a str,
    pub vct: &'a str,
    /// The claims with every disclosure applied.
    pub claims: &'a Value,
    pub holder_bound: bool,
}

/// A credential that answers a Credential Query, and the claims of it to disclose.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Match {
    pub credential_id: String,
    pub disclose: Vec<ClaimPath>,
}

impl DcqlQuery {
    pub fn parse(value: &Value) -> Result<Self> {
        let query: Self = serde_json::from_value(value.clone()).map_err(|e| invalid(format!("DCQL query: {e}")))?;
        if query.credentials.is_empty() {
            return Err(invalid("DCQL query without credentials"));
        }
        Ok(query)
    }

    /// Every credential that answers each Credential Query.
    pub fn matches(&self, candidates: &[Candidate<'_>]) -> BTreeMap<String, Vec<Match>> {
        self.credentials
            .iter()
            .map(|query| {
                let found = candidates.iter().filter_map(|c| query.match_credential(c)).collect();
                (query.id.clone(), found)
            })
            .collect()
    }

    /// What to present: one credential for each Credential Query that must be answered. `chosen` picks the
    /// credential for a query (by id); otherwise the first match.
    pub fn select(&self, candidates: &[Candidate<'_>], chosen: &BTreeMap<String, String>) -> Result<BTreeMap<String, Match>> {
        let matches = self.matches(candidates);
        let pick = |query_id: &str| -> Option<Match> {
            let found = matches.get(query_id)?;
            match chosen.get(query_id) {
                Some(credential_id) => found.iter().find(|m| &m.credential_id == credential_id).cloned(),
                None => found.first().cloned(),
            }
        };
        let mut out = BTreeMap::new();
        match &self.credential_sets {
            None => {
                for query in &self.credentials {
                    let m = pick(&query.id).ok_or_else(|| no_match(&query.id))?;
                    out.insert(query.id.clone(), m);
                }
            }
            Some(sets) => {
                for set in sets.iter().filter(|s| s.required) {
                    let option = set
                        .options
                        .iter()
                        .find(|option| option.iter().all(|id| pick(id).is_some()))
                        .ok_or_else(|| Error::Invalid(format!("no credentials for any option of {:?}", set.options)))?;
                    for id in option {
                        out.insert(id.clone(), pick(id).unwrap());
                    }
                }
            }
        }
        Ok(out)
    }
}

fn no_match(query_id: &str) -> Error {
    Error::Invalid(format!("no credential answers Credential Query '{query_id}'"))
}

impl CredentialQuery {
    /// Whether `candidate` answers this query, and which of its claims to disclose if so.
    pub fn match_credential(&self, candidate: &Candidate<'_>) -> Option<Match> {
        if self.format == "mso_mdoc" {
            use crate::path::PathElement::Key;
            let claims = self.claims.as_ref()?;
            if candidate.format != self.format || self.meta.as_ref()?.get("doctype_value")?.as_str()? != candidate.vct
                || claims.is_empty() || claims.iter().any(|q| !matches!(q.path.as_slice(), [Key(_), Key(_)])) {
                return None;
            }
        } else if self.format != SD_JWT_VC_FORMAT || candidate.format != SD_JWT_VC_FORMAT {
            return None;
        }
        if let Some(vcts) = self.meta.as_ref().and_then(|m| m.get("vct_values")).and_then(Value::as_array) {
            if !vcts.iter().any(|v| v.as_str() == Some(candidate.vct)) {
                return None;
            }
        }
        // Trusted authorities name issuers by means (key ids, X.509, ETSI lists) this wallet cannot check yet
        if self.trusted_authorities.is_some() {
            return None;
        }
        if self.require_cryptographic_holder_binding && !candidate.holder_bound {
            return None;
        }
        let Some(claims) = &self.claims else {
            return Some(Match { credential_id: candidate.id.to_string(), disclose: vec![] });
        };
        let answered: Vec<Option<Vec<ClaimPath>>> = claims.iter().map(|q| q.answer(candidate.claims)).collect();
        let disclose = match &self.claim_sets {
            None => answered.into_iter().collect::<Option<Vec<_>>>()?.concat(),
            Some(sets) => sets.iter().find_map(|set| {
                set.iter()
                    .map(|id| {
                        let index = claims.iter().position(|q| q.id.as_deref() == Some(id.as_str()))?;
                        answered[index].clone()
                    })
                    .collect::<Option<Vec<_>>>()
                    .map(|paths| paths.concat())
            })?,
        };
        let mut unique = Vec::new();
        for path in disclose {
            if !unique.contains(&path) {
                unique.push(path);
            }
        }
        Some(Match { credential_id: candidate.id.to_string(), disclose: unique })
    }
}

impl ClaimsQuery {
    /// The concrete paths of the claims this query matches, if any.
    fn answer(&self, claims: &Value) -> Option<Vec<ClaimPath>> {
        let found: Vec<ClaimPath> = select(claims, &self.path)
            .into_iter()
            .filter(|(_, value)| self.values.as_ref().is_none_or(|values| values.contains(value)))
            .map(|(path, _)| path)
            .collect();
        (!found.is_empty()).then_some(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn path(v: Value) -> ClaimPath {
        serde_json::from_value(v).unwrap()
    }

    fn id_card() -> Value {
        json!({ "given_name": "Ann", "family_name": "Lee", "age_over_18": true, "address": { "country": "NZ", "locality": "Wellington" } })
    }

    fn candidates<'a>(id_card: &'a Value, diploma: &'a Value) -> Vec<Candidate<'a>> {
        vec![
            Candidate { id: "c1", format: "dc+sd-jwt", vct: "https://example.org/id", claims: id_card, holder_bound: true },
            Candidate { id: "c2", format: "dc+sd-jwt", vct: "https://example.org/diploma", claims: diploma, holder_bound: true },
        ]
    }

    #[test]
    fn matches_by_vct_and_claims() {
        let (id, diploma) = (id_card(), json!({ "degree": "MSc" }));
        let query = DcqlQuery::parse(&json!({ "credentials": [{
            "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/id"] },
            "claims": [{ "path": ["given_name"] }, { "path": ["address", "country"], "values": ["NZ", "AU"] }]
        }] }))
        .unwrap();
        let selected = query.select(&candidates(&id, &diploma), &BTreeMap::new()).unwrap();
        assert_eq!(selected["pid"], Match { credential_id: "c1".into(), disclose: vec![path(json!(["given_name"])), path(json!(["address", "country"]))] });

        let wrong_value = DcqlQuery::parse(&json!({ "credentials": [{
            "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/id"] },
            "claims": [{ "path": ["address", "country"], "values": ["DE"] }]
        }] }))
        .unwrap();
        assert!(wrong_value.select(&candidates(&id, &diploma), &BTreeMap::new()).is_err());
    }

    #[test]
    fn no_claims_discloses_nothing_selective() {
        let (id, diploma) = (id_card(), json!({}));
        let query = DcqlQuery::parse(&json!({ "credentials": [{ "id": "d", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/diploma"] } }] })).unwrap();
        let selected = query.select(&candidates(&id, &diploma), &BTreeMap::new()).unwrap();
        assert_eq!(selected["d"], Match { credential_id: "c2".into(), disclose: vec![] });
    }

    #[test]
    fn claim_sets_take_the_first_that_fits() {
        let (id, diploma) = (id_card(), json!({}));
        let query = DcqlQuery::parse(&json!({ "credentials": [{
            "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/id"] },
            "claims": [{ "id": "birthdate", "path": ["birthdate"] }, { "id": "over18", "path": ["age_over_18"] }, { "id": "name", "path": ["given_name"] }],
            "claim_sets": [["birthdate"], ["over18"]]
        }] }))
        .unwrap();
        let selected = query.select(&candidates(&id, &diploma), &BTreeMap::new()).unwrap();
        assert_eq!(selected["pid"].disclose, vec![path(json!(["age_over_18"]))]);
    }

    #[test]
    fn credential_sets_skip_optional_ones() {
        let (id, diploma) = (id_card(), json!({ "degree": "MSc" }));
        let query = DcqlQuery::parse(&json!({
            "credentials": [
                { "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/id"] } },
                { "id": "passport", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/passport"] } },
                { "id": "diploma", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/diploma"] } }
            ],
            "credential_sets": [ { "options": [["passport"], ["pid"]] }, { "options": [["diploma"]], "required": false } ]
        }))
        .unwrap();
        let selected = query.select(&candidates(&id, &diploma), &BTreeMap::new()).unwrap();
        assert_eq!(selected.keys().collect::<Vec<_>>(), vec!["pid"]);
    }

    #[test]
    fn wildcards_and_unbound_credentials() {
        let card = json!({ "nationalities": ["NZ", "AU"] });
        let unbound = [Candidate { id: "c", format: "dc+sd-jwt", vct: "v", claims: &card, holder_bound: false }];
        let query = |binding: bool| {
            DcqlQuery::parse(&json!({ "credentials": [{ "id": "q", "format": "dc+sd-jwt", "meta": { "vct_values": ["v"] },
                "require_cryptographic_holder_binding": binding, "claims": [{ "path": ["nationalities", null], "values": ["AU"] }] }] }))
            .unwrap()
        };
        assert!(query(true).select(&unbound, &BTreeMap::new()).is_err());
        let selected = query(false).select(&unbound, &BTreeMap::new()).unwrap();
        assert_eq!(selected["q"].disclose, vec![path(json!(["nationalities", 1]))]);
    }
}
