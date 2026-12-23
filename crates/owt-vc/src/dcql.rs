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
pub const MDOC_FORMAT: &str = "mso_mdoc";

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

/// As a verifier.
impl DcqlQuery {
    /// A query to ask: one that [`Self::check`] can judge the answers to, in all it asks for. Its ids are unique and refer
    /// to each other, each Credential Query names a type, and there is nothing in it we don't know.
    pub fn to_ask(value: &Value) -> Result<Self> {
        let known = |value: Option<&Value>, names: &[&str]| -> Result<()> {
            match value.and_then(Value::as_object).and_then(|o| o.keys().find(|k| !names.contains(&k.as_str()))) {
                Some(unknown) => Err(Error::Unsupported(format!("'{unknown}' in a DCQL query"))),
                None => Ok(()),
            }
        };
        let list = |value: &Value, name: &str| value.get(name).and_then(Value::as_array).cloned().unwrap_or_default();
        known(Some(value), &["credentials", "credential_sets"])?;
        for set in list(value, "credential_sets") {
            known(Some(&set), &["options", "required", "purpose"])?;
        }
        for query in list(value, "credentials") {
            known(Some(&query), &["id", "format", "multiple", "meta", "require_cryptographic_holder_binding", "claims", "claim_sets"])?;
            known(query.get("meta"), &["vct_values", "doctype_value"])?;
            for claim in list(&query, "claims") {
                known(Some(&claim), &["id", "path", "values", "intent_to_retain"])?;
            }
        }
        let query = Self::parse(value)?;
        query.validate()?;
        Ok(query)
    }

    fn validate(&self) -> Result<()> {
        let mut ids = std::collections::BTreeSet::new();
        for query in &self.credentials {
            let id = &query.id;
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) || !ids.insert(id) {
                return Err(invalid(format!("DCQL query: the Credential Query id '{id}' is malformed or not unique")));
            }
            let wrong = |what: &str| Err(invalid(format!("DCQL query '{id}': {what}")));
            let meta = |name: &str| query.meta.as_ref().and_then(|m| m.get(name));
            match query.format.as_str() {
                SD_JWT_VC_FORMAT => {
                    if !meta("vct_values").and_then(Value::as_array).is_some_and(|v| !v.is_empty() && v.iter().all(Value::is_string)) {
                        return wrong("meta.vct_values must name the credential types");
                    }
                }
                MDOC_FORMAT => {
                    use crate::path::PathElement::Key;
                    if !meta("doctype_value").is_some_and(Value::is_string) {
                        return wrong("meta.doctype_value must name the document type");
                    }
                    if !query.claims.as_ref().is_some_and(|c| !c.is_empty() && c.iter().all(|c| matches!(c.path.as_slice(), [Key(_), Key(_)]))) {
                        return wrong("an mdoc is asked for by claims, each a namespace and an element");
                    }
                    if !query.require_cryptographic_holder_binding {
                        return wrong("an mdoc is always presented by its device");
                    }
                }
                other => return Err(Error::Unsupported(format!("DCQL credential format {other}"))),
            }
            let claims = query.claims.as_deref().unwrap_or_default();
            if query.claims.is_some() && claims.is_empty() || claims.iter().any(|c| c.path.is_empty()) {
                return wrong("claims without a path");
            }
            let mut names = std::collections::BTreeSet::new();
            if claims.iter().filter_map(|c| c.id.as_ref()).any(|name| !names.insert(name)) {
                return wrong("a claim id is not unique");
            }
            if query.claim_sets.iter().flatten().flatten().any(|name| !names.contains(name)) {
                return wrong("a claim set names an unknown claim");
            }
        }
        for option in self.credential_sets.iter().flatten().flat_map(|s| &s.options) {
            if option.is_empty() || option.iter().any(|id| !ids.contains(id)) {
                return Err(invalid("DCQL query: a credential set names an unknown Credential Query"));
            }
        }
        Ok(())
    }

    /// Whether what a holder presented, by Credential Query id, answers the query: each credential is one asked for, and
    /// all that is required is there.
    pub fn check(&self, presented: &BTreeMap<String, Vec<Candidate<'_>>>) -> Result<()> {
        for (id, credentials) in presented {
            let query = self.credentials.iter().find(|q| &q.id == id).ok_or_else(|| invalid(format!("an answer to '{id}', which was not asked")))?;
            if credentials.is_empty() || (credentials.len() > 1 && !query.multiple) {
                return Err(invalid(format!("{} credentials for Credential Query '{id}'", credentials.len())));
            }
            if credentials.iter().any(|c| query.match_credential(c).is_none()) {
                return Err(invalid(format!("the credential presented does not answer Credential Query '{id}'")));
            }
        }
        let answered = |id: &String| presented.contains_key(id);
        match &self.credential_sets {
            None => match self.credentials.iter().find(|q| !answered(&q.id)) {
                Some(query) => Err(no_match(&query.id)),
                None => Ok(()),
            },
            Some(sets) => match sets.iter().find(|s| s.required && !s.options.iter().any(|o| o.iter().all(answered))) {
                Some(set) => Err(invalid(format!("no credentials for any option of {:?}", set.options))),
                None => Ok(()),
            },
        }
    }
}

fn no_match(query_id: &str) -> Error {
    Error::Invalid(format!("no credential answers Credential Query '{query_id}'"))
}

impl CredentialQuery {
    /// Whether `candidate` answers this query, and which of its claims to disclose if so.
    pub fn match_credential(&self, candidate: &Candidate<'_>) -> Option<Match> {
        if self.format == MDOC_FORMAT {
            use crate::path::PathElement::Key;
            // No claims: just the document, without any of its elements (OpenID4VP, 6.4.1)
            let malformed = |claims: &Vec<ClaimsQuery>| claims.is_empty() || claims.iter().any(|q| !matches!(q.path.as_slice(), [Key(_), Key(_)]));
            if candidate.format != self.format || self.meta.as_ref()?.get("doctype_value")?.as_str()? != candidate.vct
                || self.claims.as_ref().is_some_and(malformed) {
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

    #[test]
    fn a_verifier_checks_answers_against_its_query() {
        let query = |v: Value| DcqlQuery::parse(&v).unwrap();
        let id = json!({ "id": "id", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/id"] }, "claims": [{ "path": ["age_over_18"], "values": [true] }] });
        let diploma = json!({ "id": "diploma", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.org/diploma"] } });
        let both = query(json!({ "credentials": [id, diploma] }));
        DcqlQuery::to_ask(&serde_json::to_value(&both).unwrap()).unwrap();
        let (adult, minor, degree) = (json!({ "age_over_18": true }), json!({ "age_over_18": false }), json!({}));
        let card = |claims| Candidate { id: "", format: "dc+sd-jwt", vct: "https://example.org/id", claims, holder_bound: true };
        let paper = Candidate { id: "", format: "dc+sd-jwt", vct: "https://example.org/diploma", claims: &degree, holder_bound: true };
        let (adult, minor) = (&adult, &minor);
        fn answer<'a>(entries: Vec<(&str, Vec<Candidate<'a>>)>) -> BTreeMap<String, Vec<Candidate<'a>>> {
            entries.into_iter().map(|(id, credentials)| (id.to_string(), credentials)).collect()
        }
        both.check(&answer(vec![("id", vec![card(adult)]), ("diploma", vec![paper])])).unwrap();
        for (wrong, why) in [
            (vec![("id", vec![card(adult)])], "one missing"),
            (vec![("id", vec![card(minor)]), ("diploma", vec![paper])], "another value"),
            (vec![("id", vec![paper]), ("diploma", vec![paper])], "another type"),
            (vec![("id", vec![Candidate { claims: paper.claims, ..card(adult) }]), ("diploma", vec![paper])], "the claim withheld"),
            (vec![("id", vec![Candidate { holder_bound: false, ..card(adult) }]), ("diploma", vec![paper])], "no key binding"),
            (vec![("id", vec![card(adult); 2]), ("diploma", vec![paper])], "two for one"),
            (vec![("id", vec![card(adult)]), ("diploma", vec![paper]), ("more", vec![paper])], "one not asked for"),
        ] {
            assert!(both.check(&answer(wrong)).is_err(), "{why}");
        }
        let either = query(json!({ "credentials": [id, diploma], "credential_sets": [{ "options": [["id"], ["diploma"]] }] }));
        either.validate().unwrap();
        either.check(&answer(vec![("diploma", vec![paper])])).unwrap();
        assert!(either.check(&BTreeMap::new()).is_err());

        for (bad, why) in [
            (json!({ "credentials": [id, id] }), "the same id twice"),
            (json!({ "credentials": [{ "id": "x", "format": "dc+sd-jwt" }] }), "any type"),
            (json!({ "credentials": [{ "id": "x", "format": "ldp_vc" }] }), "a format we don't check"),
            (json!({ "credentials": [{ "id": "x", "format": "mso_mdoc", "meta": { "doctype_value": "d" } }] }), "an mdoc without claims"),
            (json!({ "credentials": [id], "credential_sets": [{ "options": [["other"]] }] }), "an unknown id in a set"),
            (json!({ "credentials": [{ "id": "x", "format": "dc+sd-jwt", "meta": { "vct_values": ["v"] }, "trusted_authorities": [] }] }), "authorities"),
            (json!({ "credentials": [{ "id": "x", "format": "dc+sd-jwt", "meta": { "vct_values": ["v"] }, "claims": [{ "path": ["age"], "value": [18] }] }] }), "a misspelt constraint"),
        ] {
            assert!(DcqlQuery::to_ask(&bad).is_err(), "{why}");
        }
    }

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
    fn an_mdoc_can_be_asked_for_without_claims() {
        let claims = json!({ "org.iso.18013.5.1": { "given_name": "Ann" } });
        let licence = Candidate { id: "mdl", format: MDOC_FORMAT, vct: "org.iso.18013.5.1.mDL", claims: &claims, holder_bound: true };
        let query = |doctype: &str| json!({ "credentials": [{ "id": "x", "format": "mso_mdoc", "meta": { "doctype_value": doctype } }] });
        let asked = DcqlQuery::parse(&query("org.iso.18013.5.1.mDL")).unwrap();
        assert_eq!(asked.credentials[0].match_credential(&licence).unwrap().disclose, Vec::<ClaimPath>::new());
        assert!(DcqlQuery::parse(&query("org.example.other")).unwrap().credentials[0].match_credential(&licence).is_none());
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
