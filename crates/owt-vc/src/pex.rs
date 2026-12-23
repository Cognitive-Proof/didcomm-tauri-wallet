//! DIF Presentation Exchange (v1 and v2 definitions) for a holder of `ldp_vc` credentials: which credentials
//! answer each input descriptor, which descriptors the submission requirements call for, and the
//! `presentation_submission` that maps them into a presentation.
//!
//! Constraints are evaluated as PEX does: JSONPath field paths, JSON Schema filters, `limit_disclosure`,
//! `is_holder` and `subject_is_issuer`. Linked Data Proof credentials cannot disclose selectively, so a descriptor
//! that requires limited disclosure has no match.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{malformed, Error, Result};

pub const LDP_VC: &str = "ldp_vc";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PresentationDefinition {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub submission_requirements: Vec<SubmissionRequirement>,
    pub input_descriptors: Vec<InputDescriptor>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InputDescriptor {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group: Vec<String>,
    /// Presentation Exchange v1: schema URIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
    #[serde(default)]
    pub constraints: Constraints,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Constraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_disclosure: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_is_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub is_holder: Vec<HolderSubject>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HolderSubject {
    #[serde(default)]
    pub field_id: Vec<String>,
    pub directive: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Field {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub path: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<Value>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmissionRequirement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from_nested: Vec<SubmissionRequirement>,
}

/// A stored credential, as matching sees it.
#[derive(Clone, Debug)]
pub struct Candidate<'a> {
    pub id: String,
    pub credential: &'a Value,
    pub proof_type: String,
    /// The holder can sign as the credential's subject.
    pub holder_bound: bool,
}

/// The credentials that answer one input descriptor.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DescriptorMatch {
    pub descriptor_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    pub credential_ids: Vec<String>,
    /// The submission requirements call for this descriptor.
    pub required: bool,
}

impl PresentationDefinition {
    pub fn parse(value: &Value) -> Result<Self> {
        let definition: PresentationDefinition = serde_json::from_value(value.clone())?;
        if definition.input_descriptors.is_empty() {
            return Err(malformed("presentation definition has no input descriptors"));
        }
        if value.get("frame").is_some() {
            return Err(Error::Unsupported("presentation definition frames".into()));
        }
        for d in &definition.input_descriptors {
            for f in &d.constraints.fields {
                if f.path.is_empty() {
                    return Err(malformed(format!("input descriptor {}: field without a path", d.id)));
                }
                for p in &f.path {
                    JsonPath::parse(p)?;
                }
            }
        }
        Ok(definition)
    }

    /// For each input descriptor, the candidates that satisfy it, and whether it is needed.
    pub fn matches(&self, candidates: &[Candidate]) -> Vec<DescriptorMatch> {
        let found: BTreeMap<&str, Vec<String>> = self
            .input_descriptors
            .iter()
            .map(|d| {
                let ids = candidates.iter().filter(|c| self.satisfies(d, c)).map(|c| c.id.clone()).collect();
                (d.id.as_str(), ids)
            })
            .collect();
        let needed = self.needed(&found);
        self.input_descriptors
            .iter()
            .map(|d| DescriptorMatch {
                descriptor_id: d.id.clone(),
                name: d.name.clone(),
                purpose: d.purpose.clone(),
                credential_ids: found[d.id.as_str()].clone(),
                required: needed.as_ref().is_some_and(|n| n.contains(&d.id)),
            })
            .collect()
    }

    /// The descriptors to answer and a credential for each: `chosen` (descriptor id -> credential id) where
    /// given, otherwise the first that fits. `None` when the stored credentials cannot satisfy the definition.
    pub fn select(&self, candidates: &[Candidate], chosen: &BTreeMap<String, String>) -> Option<Vec<(String, String)>> {
        let matches = self.matches(candidates);
        let found: BTreeMap<&str, Vec<String>> =
            matches.iter().map(|m| (m.descriptor_id.as_str(), m.credential_ids.clone())).collect();
        let needed = self.needed(&found)?;
        let mut out = vec![];
        for d in &self.input_descriptors {
            if !needed.contains(&d.id) {
                continue;
            }
            let ids = &found[d.id.as_str()];
            let pick = match chosen.get(&d.id) {
                Some(c) if ids.contains(c) => c.clone(),
                Some(_) => return None,
                None => ids.first()?.clone(),
            };
            out.push((d.id.clone(), pick));
        }
        Some(out)
    }

    /// A definition to ask with: one that [`Self::check`] can judge the answers to, in all it asks for. Matching leaves out
    /// constraints and filter keywords it doesn't know, which a holder may do and a verifier may not.
    pub fn to_ask(value: &Value) -> Result<Self> {
        let definition = Self::parse(value)?;
        for d in value.get("input_descriptors").and_then(Value::as_array).into_iter().flatten() {
            if let Some(unknown) = d.get("constraints").and_then(Value::as_object).and_then(|c| c.keys().find(|k| !CONSTRAINTS.contains(&k.as_str()))) {
                return Err(Error::Unsupported(format!("the constraint {unknown}")));
            }
        }
        let mut ids = std::collections::BTreeSet::new();
        for d in &definition.input_descriptors {
            for f in &d.constraints.fields {
                if f.predicate.is_some() {
                    return Err(Error::Unsupported("predicates".into()));
                }
                f.filter.as_ref().map_or(Ok(()), known_keywords)?;
            }
            if !ids.insert(&d.id) {
                return Err(malformed(format!("two input descriptors with the id {}", d.id)));
            }
            if d.constraints.limit_disclosure.as_deref() == Some("required") {
                return Err(Error::Unsupported("limit_disclosure: Linked Data Proof credentials are shown whole".into()));
            }
        }
        Ok(definition)
    }

    /// As a verifier: the credential a presentation gives for each input descriptor, as an index into `credentials` (its
    /// verified credentials), from its embedded `presentation_submission`. An error unless each fits its descriptor,
    /// and they are all that the definition requires.
    pub fn check(&self, presentation: &Value, credentials: &[Candidate]) -> Result<BTreeMap<String, usize>> {
        let wrong = |why: String| Error::Invalid(format!("the presentation submission {why}"));
        let submission = presentation.get("presentation_submission").ok_or_else(|| wrong("is missing".into()))?;
        if submission.get("definition_id").and_then(Value::as_str) != Some(self.id.as_str()) {
            return Err(wrong("is for another definition".into()));
        }
        let mut answers = BTreeMap::new();
        for entry in submission.get("descriptor_map").and_then(Value::as_array).into_iter().flatten() {
            let text = |name: &str| entry.get(name).and_then(Value::as_str).unwrap_or_default();
            let id = text("id");
            let descriptor = self.input_descriptors.iter().find(|d| d.id == id).ok_or_else(|| wrong(format!("answers '{id}', which was not asked")))?;
            if text("format") != LDP_VC {
                return Err(Error::Unsupported(format!("a presentation submission of format {}", text("format"))));
            }
            let found = JsonPath::parse(text("path"))?.select(presentation);
            let index = match found.as_slice() {
                [one] => credentials.iter().position(|c| c.credential == *one),
                _ => None,
            }
            .ok_or_else(|| wrong(format!("points to no credential for '{id}'")))?;
            if !self.satisfies(descriptor, &credentials[index]) {
                return Err(Error::Invalid(format!("the credential presented does not fit input descriptor '{id}'")));
            }
            if answers.insert(id.to_string(), index).is_some() {
                return Err(wrong(format!("answers '{id}' twice")));
            }
        }
        let found = self.input_descriptors.iter().map(|d| (d.id.as_str(), answers.get(&d.id).map(|i| i.to_string()).into_iter().collect())).collect();
        if answers.is_empty() || self.needed(&found).is_none() {
            return Err(wrong("does not answer all that is required".into()));
        }
        Ok(answers)
    }

    /// The descriptor ids the submission requirements call for, given which descriptors have candidates.
    fn needed(&self, found: &BTreeMap<&str, Vec<String>>) -> Option<Vec<String>> {
        let has = |id: &str| found.get(id).is_some_and(|c| !c.is_empty());
        if self.submission_requirements.is_empty() {
            let all: Vec<String> = self.input_descriptors.iter().map(|d| d.id.clone()).collect();
            return all.iter().all(|d| has(d)).then_some(all);
        }
        let mut out = vec![];
        for r in &self.submission_requirements {
            for id in self.requirement(r, &has)? {
                if !out.contains(&id) {
                    out.push(id);
                }
            }
        }
        Some(out)
    }

    fn requirement(&self, r: &SubmissionRequirement, has: &dyn Fn(&str) -> bool) -> Option<Vec<String>> {
        // Each option: the descriptors it needs, or None when it cannot be met.
        let options: Vec<Option<Vec<String>>> = match &r.from {
            Some(group) => self
                .input_descriptors
                .iter()
                .filter(|d| d.group.contains(group))
                .map(|d| has(&d.id).then(|| vec![d.id.clone()]))
                .collect(),
            None => r.from_nested.iter().map(|n| self.requirement(n, has)).collect(),
        };
        let met: Vec<Vec<String>> = options.iter().flatten().cloned().collect();
        let picked: Vec<Vec<String>> = match r.rule.as_str() {
            "all" => {
                if met.len() != options.len() {
                    return None;
                }
                met
            }
            "pick" => {
                if let Some(count) = r.count {
                    if met.len() < count {
                        return None;
                    }
                    met.into_iter().take(count).collect()
                } else {
                    let min = r.min.unwrap_or(0);
                    if met.len() < min {
                        return None;
                    }
                    let max = r.max.unwrap_or(usize::MAX);
                    met.into_iter().take(max.max(min)).collect()
                }
            }
            _ => return None,
        };
        Some(picked.into_iter().flatten().collect())
    }

    fn satisfies(&self, d: &InputDescriptor, c: &Candidate) -> bool {
        let format = d.format.as_ref().or(self.format.as_ref());
        if let Some(format) = format {
            let ldp = format.get(LDP_VC).or_else(|| format.get("ldp"));
            let Some(ldp) = ldp else { return false };
            if let Some(types) = ldp.get("proof_type").and_then(Value::as_array) {
                if !types.iter().any(|t| t.as_str() == Some(c.proof_type.as_str())) {
                    return false;
                }
            }
        }
        if let Some(schema) = &d.schema {
            if !schema_matches(schema, c.credential) {
                return false;
            }
        }
        let constraints = &d.constraints;
        if constraints.limit_disclosure.as_deref() == Some("required") {
            return false;
        }
        if constraints.subject_is_issuer.as_deref() == Some("required") {
            let issuer = crate::w3c::issuer_id(c.credential);
            if !crate::w3c::subject_ids(c.credential).iter().any(|s| Some(s.as_str()) == issuer) {
                return false;
            }
        }
        if constraints.is_holder.iter().any(|h| h.directive == "required") && !c.holder_bound {
            return false;
        }
        constraints.fields.iter().all(|f| field_matches(f, c.credential))
    }
}

/// v1 `schema`: a URI that is one of the credential's types, contexts (alone or with a type as fragment) or
/// `credentialSchema` ids.
fn schema_matches(schema: &Value, credential: &Value) -> bool {
    let uris: Vec<&str> = match schema {
        Value::Array(a) => a.iter().filter_map(|s| s.get("uri").and_then(Value::as_str)).collect(),
        _ => return false,
    };
    let list = |v: Option<&Value>| -> Vec<String> {
        match v {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string).or_else(|| x.get("id").and_then(Value::as_str).map(str::to_string)))
                .collect(),
            Some(Value::Object(o)) => o.get("id").and_then(Value::as_str).map(str::to_string).into_iter().collect(),
            _ => vec![],
        }
    };
    let types = list(credential.get("type"));
    let contexts = list(credential.get("@context"));
    let schemas = list(credential.get("credentialSchema"));
    uris.iter().any(|u| {
        types.iter().any(|t| t == u)
            || contexts.iter().any(|c| c == u)
            || schemas.iter().any(|s| s == u)
            || contexts.iter().any(|c| types.iter().any(|t| format!("{c}#{t}") == *u))
    })
}

fn field_matches(field: &Field, credential: &Value) -> bool {
    let found = field.path.iter().any(|p| {
        let Ok(path) = JsonPath::parse(p) else { return false };
        path.select(credential).into_iter().any(|v| field.filter.as_ref().is_none_or(|f| schema_accepts(f, v)))
    });
    found || field.optional
}

/// The `presentation_submission` for a presentation whose `verifiableCredential` array holds the credentials at
/// the given indexes.
pub fn submission(definition_id: &str, answers: &[(String, usize)]) -> Value {
    json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "definition_id": definition_id,
        "descriptor_map": answers.iter().map(|(d, i)| json!({
            "id": d,
            "format": LDP_VC,
            "path": format!("$.verifiableCredential[{i}]"),
        })).collect::<Vec<_>>(),
    })
}

/// A JSON Schema subset, as PE filters use it: type, const, enum, pattern, string lengths, numeric bounds, and
/// array `contains`/`items`, combinable with `allOf`/`anyOf`/`oneOf`/`not`. Unknown keywords constrain nothing,
/// as in JSON Schema.
pub fn schema_accepts(schema: &Value, value: &Value) -> bool {
    let Some(s) = schema.as_object() else { return schema.as_bool().unwrap_or(true) };
    if let Some(t) = s.get("type") {
        let types: Vec<&str> = match t {
            Value::String(x) => vec![x.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        let ok = types.iter().any(|t| match *t {
            "string" => value.is_string(),
            "number" => value.is_number(),
            "integer" => value.as_f64().is_some_and(|f| f.fract() == 0.0),
            "boolean" => value.is_boolean(),
            "array" => value.is_array(),
            "object" => value.is_object(),
            "null" => value.is_null(),
            _ => false,
        });
        if !ok {
            return false;
        }
    }
    if let Some(c) = s.get("const") {
        if !json_eq(c, value) {
            return false;
        }
    }
    if let Some(Value::Array(options)) = s.get("enum") {
        if !options.iter().any(|o| json_eq(o, value)) {
            return false;
        }
    }
    if let Some(text) = value.as_str() {
        if let Some(p) = s.get("pattern").and_then(Value::as_str) {
            match regex::Regex::new(p) {
                Ok(re) if re.is_match(text) => {}
                _ => return false,
            }
        }
        let len = text.chars().count();
        if s.get("minLength").and_then(Value::as_u64).is_some_and(|m| (len as u64) < m) {
            return false;
        }
        if s.get("maxLength").and_then(Value::as_u64).is_some_and(|m| (len as u64) > m) {
            return false;
        }
        // Date comparisons (formatMinimum and friends): ISO dates compare as strings.
        type Check = fn(std::cmp::Ordering) -> bool;
        let bounds: [(&str, Check); 4] = [
            ("formatMinimum", std::cmp::Ordering::is_ge),
            ("formatExclusiveMinimum", std::cmp::Ordering::is_gt),
            ("formatMaximum", std::cmp::Ordering::is_le),
            ("formatExclusiveMaximum", std::cmp::Ordering::is_lt),
        ];
        for (key, ok) in bounds {
            if let Some(bound) = s.get(key).and_then(Value::as_str) {
                if !ok(text.cmp(bound)) {
                    return false;
                }
            }
        }
    }
    if let Some(n) = value.as_f64() {
        let bound = |k: &str| s.get(k).and_then(Value::as_f64);
        if bound("minimum").is_some_and(|m| n < m)
            || bound("maximum").is_some_and(|m| n > m)
            || bound("exclusiveMinimum").is_some_and(|m| n <= m)
            || bound("exclusiveMaximum").is_some_and(|m| n >= m)
        {
            return false;
        }
    }
    if let Some(items) = value.as_array() {
        if let Some(c) = s.get("contains") {
            if !items.iter().any(|i| schema_accepts(c, i)) {
                return false;
            }
        }
        if let Some(i) = s.get("items").filter(|i| i.is_object()) {
            if !items.iter().all(|x| schema_accepts(i, x)) {
                return false;
            }
        }
    }
    if let Some(Value::Array(all)) = s.get("allOf") {
        if !all.iter().all(|x| schema_accepts(x, value)) {
            return false;
        }
    }
    if let Some(Value::Array(any)) = s.get("anyOf") {
        if !any.iter().any(|x| schema_accepts(x, value)) {
            return false;
        }
    }
    if let Some(Value::Array(one)) = s.get("oneOf") {
        if one.iter().filter(|x| schema_accepts(x, value)).count() != 1 {
            return false;
        }
    }
    if let Some(not) = s.get("not") {
        if schema_accepts(not, value) {
            return false;
        }
    }
    true
}

/// The constraints that matching applies.
const CONSTRAINTS: &[&str] = &["limit_disclosure", "fields", "subject_is_issuer", "is_holder"];

/// Whether [`schema_accepts`] applies all of a schema.
fn known_keywords(schema: &Value) -> Result<()> {
    for (key, value) in schema.as_object().into_iter().flatten() {
        match key.as_str() {
            "type" | "const" | "enum" | "minLength" | "maxLength" | "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum"
            | "formatMinimum" | "formatExclusiveMinimum" | "formatMaximum" | "formatExclusiveMaximum" => {}
            // These say something about the schema, not the value
            "$schema" | "$id" | "title" | "description" | "format" => {}
            "pattern" => {
                regex::Regex::new(value.as_str().unwrap_or_default()).map_err(|e| malformed(format!("filter pattern: {e}")))?;
            }
            "not" | "contains" => known_keywords(value)?,
            "items" if value.is_object() => known_keywords(value)?,
            "allOf" | "anyOf" | "oneOf" => value.as_array().into_iter().flatten().try_for_each(known_keywords)?,
            other => return Err(Error::Unsupported(format!("the filter keyword {other}"))),
        }
    }
    Ok(())
}

/// JSON equality where `1` and `1.0` are the same number.
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Step {
    Name(String),
    Index(usize),
    Wildcard,
    /// `..name` or `..*`.
    Descend(Option<String>),
}

/// The JSONPath that PE field paths use: `$`, `.name`, `['name']`, `[0]`, `[*]`, `.*` and `..name`.
#[derive(Clone, Debug)]
pub struct JsonPath(Vec<Step>);

impl JsonPath {
    pub fn parse(path: &str) -> Result<Self> {
        let bad = || malformed(format!("unsupported JSONPath {path}"));
        let rest = path.strip_prefix('$').ok_or_else(bad)?;
        let chars: Vec<char> = rest.chars().collect();
        let mut i = 0;
        let mut steps = vec![];
        let name_at = |i: &mut usize| -> String {
            let start = *i;
            while *i < chars.len() && !matches!(chars[*i], '.' | '[') {
                *i += 1;
            }
            chars[start..*i].iter().collect()
        };
        while i < chars.len() {
            match chars[i] {
                '.' if chars.get(i + 1) == Some(&'.') => {
                    i += 2;
                    if chars.get(i) == Some(&'*') {
                        i += 1;
                        steps.push(Step::Descend(None));
                    } else {
                        let name = name_at(&mut i);
                        if name.is_empty() {
                            return Err(bad());
                        }
                        steps.push(Step::Descend(Some(name)));
                    }
                }
                '.' => {
                    i += 1;
                    if chars.get(i) == Some(&'*') {
                        i += 1;
                        steps.push(Step::Wildcard);
                    } else {
                        let name = name_at(&mut i);
                        if name.is_empty() {
                            return Err(bad());
                        }
                        steps.push(Step::Name(name));
                    }
                }
                '[' => {
                    let end = chars[i..].iter().position(|c| *c == ']').ok_or_else(bad)? + i;
                    let inner: String = chars[i + 1..end].iter().collect();
                    let inner = inner.trim();
                    i = end + 1;
                    if inner == "*" {
                        steps.push(Step::Wildcard);
                    } else if let Ok(n) = inner.parse::<usize>() {
                        steps.push(Step::Index(n));
                    } else if inner.len() >= 2
                        && ((inner.starts_with('\'') && inner.ends_with('\'')) || (inner.starts_with('"') && inner.ends_with('"')))
                    {
                        steps.push(Step::Name(inner[1..inner.len() - 1].to_string()));
                    } else {
                        return Err(bad());
                    }
                }
                _ => return Err(bad()),
            }
        }
        Ok(JsonPath(steps))
    }

    pub fn select<'v>(&self, root: &'v Value) -> Vec<&'v Value> {
        let mut current = vec![root];
        for step in &self.0 {
            let mut next = vec![];
            for v in current {
                match step {
                    Step::Name(n) => next.extend(v.get(n.as_str())),
                    Step::Index(i) => next.extend(v.get(*i)),
                    Step::Wildcard => match v {
                        Value::Object(m) => next.extend(m.values()),
                        Value::Array(a) => next.extend(a.iter()),
                        _ => {}
                    },
                    Step::Descend(name) => descend(v, name.as_deref(), &mut next),
                }
            }
            current = next;
        }
        current
    }
}

fn descend<'v>(v: &'v Value, name: Option<&str>, out: &mut Vec<&'v Value>) {
    let children: Vec<&Value> = match v {
        Value::Object(m) => {
            if let Some(n) = name {
                out.extend(m.get(n));
            } else {
                out.extend(m.values());
            }
            m.values().collect()
        }
        Value::Array(a) => {
            if name.is_none() {
                out.extend(a.iter());
            }
            a.iter().collect()
        }
        _ => vec![],
    };
    for c in children {
        descend(c, name, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(name: &str, age: u32) -> Value {
        json!({
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential", "IdentityCredential"],
            "issuer": "did:example:issuer",
            "credentialSubject": {"id": "did:example:holder", "name": name, "age": age, "tags": ["a", "b"]},
        })
    }

    #[test]
    fn paths() {
        let c = credential("Alice", 30);
        let sel = |p: &str| JsonPath::parse(p).unwrap().select(&c).into_iter().cloned().collect::<Vec<_>>();
        assert_eq!(sel("$.credentialSubject.name"), vec![json!("Alice")]);
        assert_eq!(sel("$['credentialSubject']['age']"), vec![json!(30)]);
        assert_eq!(sel("$.type[1]"), vec![json!("IdentityCredential")]);
        assert_eq!(sel("$.credentialSubject.tags[*]"), vec![json!("a"), json!("b")]);
        assert_eq!(sel("$..name"), vec![json!("Alice")]);
        assert!(JsonPath::parse("$.a[?(@.b)]").is_err());
    }

    #[test]
    fn a_verifier_checks_the_submission() {
        let (alice, bob) = (credential("Alice", 30), credential("Bob", 15));
        let definition = json!({
            "id": "pd",
            "input_descriptors": [{ "id": "adult", "constraints": { "fields": [
                { "path": ["$.credentialSubject.age"], "filter": { "type": "number", "minimum": 18 } }
            ] } }]
        });
        let pd = PresentationDefinition::to_ask(&definition).unwrap();
        let candidate = |credential| Candidate { id: String::new(), credential, proof_type: "Ed25519Signature2018".into(), holder_bound: true };
        let shown = |credential: &Value, submission: Value| json!({ "verifiableCredential": [credential], "presentation_submission": submission });
        let good = submission("pd", &[("adult".into(), 0)]);
        assert_eq!(pd.check(&shown(&alice, good.clone()), &[candidate(&alice)]).unwrap()["adult"], 0);
        for (presentation, credential, why) in [
            (shown(&bob, good), &bob, "does not fit"),
            (shown(&alice, submission("other", &[("adult".into(), 0)])), &alice, "another definition"),
            (shown(&alice, submission("pd", &[])), &alice, "all that is required"),
            (shown(&alice, submission("pd", &[("adult".into(), 1)])), &alice, "no credential"),
            (shown(&alice, submission("pd", &[("adult".into(), 0), ("adult".into(), 0)])), &alice, "twice"),
            (shown(&alice, submission("pd", &[("minor".into(), 0)])), &alice, "not asked"),
            (json!({ "verifiableCredential": [alice] }), &alice, "missing"),
        ] {
            let refused = pd.check(&presentation, &[candidate(credential)]).unwrap_err().to_string();
            assert!(refused.contains(why), "{why}: {refused}");
        }
        // What we would not check, we don't ask for
        let with = |constraints: Value| {
            let mut d = definition.clone();
            d["input_descriptors"][0]["constraints"] = constraints;
            PresentationDefinition::to_ask(&d)
        };
        assert!(with(json!({ "limit_disclosure": "required" })).is_err());
        assert!(with(json!({ "same_subject": [] })).is_err());
        assert!(with(json!({ "fields": [{ "path": ["$.type"], "filter": { "type": "array", "contains": { "uniqueItems": true } } }] })).is_err());
    }

    #[test]
    fn matching_and_requirements() {
        let alice = credential("Alice", 30);
        let bob = credential("Bob", 15);
        let candidates = vec![
            Candidate { id: "a".into(), credential: &alice, proof_type: "Ed25519Signature2018".into(), holder_bound: true },
            Candidate { id: "b".into(), credential: &bob, proof_type: "Ed25519Signature2018".into(), holder_bound: false },
        ];
        let pd = PresentationDefinition::parse(&json!({
            "id": "pd",
            "format": {"ldp_vc": {"proof_type": ["Ed25519Signature2018"]}},
            "input_descriptors": [{
                "id": "adult",
                "constraints": {"fields": [
                    {"path": ["$.type"], "filter": {"type": "array", "contains": {"const": "IdentityCredential"}}},
                    {"path": ["$.credentialSubject.age", "$.vc.credentialSubject.age"], "filter": {"type": "number", "minimum": 18}},
                    {"path": ["$.credentialSubject.nickname"], "optional": true}
                ]}
            }]
        }))
        .unwrap();
        let m = pd.matches(&candidates);
        assert_eq!(m[0].credential_ids, vec!["a".to_string()]);
        assert_eq!(pd.select(&candidates, &BTreeMap::new()), Some(vec![("adult".into(), "a".into())]));

        let limited = PresentationDefinition::parse(&json!({
            "id": "pd", "input_descriptors": [{"id": "x", "constraints": {"limit_disclosure": "required", "fields": [{"path": ["$.issuer"]}]}}]
        }))
        .unwrap();
        assert_eq!(limited.select(&candidates, &BTreeMap::new()), None);

        let holder = PresentationDefinition::parse(&json!({
            "id": "pd",
            "submission_requirements": [{"rule": "pick", "count": 1, "from": "A"}],
            "input_descriptors": [
                {"id": "x", "group": ["A"], "constraints": {"is_holder": [{"field_id": ["n"], "directive": "required"}],
                  "fields": [{"id": "n", "path": ["$.credentialSubject.name"], "filter": {"type": "string", "pattern": "^B"}}]}},
                {"id": "y", "group": ["A"], "constraints": {"fields": [{"path": ["$.credentialSubject.name"], "filter": {"enum": ["Bob"]}}]}}
            ]
        }))
        .unwrap();
        assert_eq!(holder.select(&candidates, &BTreeMap::new()), Some(vec![("y".into(), "b".into())]));
    }
}
