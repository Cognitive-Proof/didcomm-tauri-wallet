//! Expanded JSON-LD to an RDF dataset (Deserialize JSON-LD to RDF), and N-Quads.

use std::collections::HashMap;

use serde_json::{Map, Value};

use super::{is_absolute_iri, jcs, unsafe_drop};
use crate::error::{malformed, Error, Result};

pub(crate) const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const RDF_FIRST: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#first";
const RDF_REST: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#rest";
const RDF_NIL: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#nil";
const RDF_JSON: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON";
const RDF_LANGSTRING: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const XSD_BOOLEAN: &str = "http://www.w3.org/2001/XMLSchema#boolean";
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
const XSD_DOUBLE: &str = "http://www.w3.org/2001/XMLSchema#double";

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Term {
    Iri(String),
    Blank(String),
    Literal { value: String, datatype: String, language: Option<String> },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Quad {
    pub subject: Term,
    pub predicate: String,
    pub object: Term,
    /// `None`: the default graph.
    pub graph: Option<Term>,
}

/// Blank node labels: the document's own are renamed so that they cannot clash with the ones made here.
#[derive(Default)]
struct Labels {
    issued: HashMap<String, String>,
    counter: usize,
}

impl Labels {
    fn fresh(&mut self) -> String {
        let id = format!("b{}", self.counter);
        self.counter += 1;
        id
    }

    fn get(&mut self, label: &str) -> String {
        if let Some(id) = self.issued.get(label) {
            return id.clone();
        }
        let id = self.fresh();
        self.issued.insert(label.to_string(), id.clone());
        id
    }
}

pub(crate) fn to_rdf(expanded: &[Value]) -> Result<Vec<Quad>> {
    let mut out = vec![];
    let mut labels = Labels::default();
    for node in expanded {
        node_to_rdf(node, None, &mut labels, &mut out, 0)?;
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn subject_term(id: &str, labels: &mut Labels) -> Result<Term> {
    if let Some(label) = id.strip_prefix("_:") {
        Ok(Term::Blank(labels.get(label)))
    } else if is_absolute_iri(id) {
        Ok(Term::Iri(id.to_string()))
    } else {
        Err(unsafe_drop("relative subject reference"))
    }
}

/// A node object's statements; returns the node's term.
fn node_to_rdf(
    node: &Value,
    graph: Option<&Term>,
    labels: &mut Labels,
    out: &mut Vec<Quad>,
    depth: usize,
) -> Result<Term> {
    if depth > 128 {
        return Err(malformed("JSON-LD document nested too deeply"));
    }
    let map = node.as_object().ok_or_else(|| malformed("expected a node object"))?;
    let subject = match map.get("@id").and_then(Value::as_str) {
        Some(id) => subject_term(id, labels)?,
        None => Term::Blank(labels.fresh()),
    };
    for (key, values) in map {
        match key.as_str() {
            "@id" | "@index" => {}
            "@type" => {
                for t in values.as_array().map(|a| a.as_slice()).unwrap_or(std::slice::from_ref(values)) {
                    let t = t.as_str().ok_or_else(|| malformed("invalid @type"))?;
                    let object = subject_term(t, labels)?;
                    out.push(Quad { subject: subject.clone(), predicate: RDF_TYPE.into(), object, graph: graph.cloned() });
                }
            }
            "@graph" => {
                // The node names a graph that holds these nodes.
                for inner in values.as_array().ok_or_else(|| malformed("invalid @graph"))? {
                    node_to_rdf(inner, Some(&subject), labels, out, depth + 1)?;
                }
            }
            "@included" => {
                for inner in values.as_array().ok_or_else(|| malformed("invalid @included"))? {
                    node_to_rdf(inner, graph, labels, out, depth + 1)?;
                }
            }
            "@reverse" => return Err(Error::Unsupported("@reverse".into())),
            k if k.starts_with('@') => return Err(Error::Unsupported(format!("keyword {k} in a node"))),
            predicate => {
                if predicate.starts_with("_:") {
                    return Err(unsafe_drop("blank node predicate"));
                }
                if !is_absolute_iri(predicate) {
                    return Err(unsafe_drop("relative predicate reference"));
                }
                for item in values.as_array().ok_or_else(|| malformed("invalid property values"))? {
                    let object = object_to_rdf(item, graph, labels, out, depth)?;
                    out.push(Quad { subject: subject.clone(), predicate: predicate.into(), object, graph: graph.cloned() });
                }
            }
        }
    }
    Ok(subject)
}

fn object_to_rdf(item: &Value, graph: Option<&Term>, labels: &mut Labels, out: &mut Vec<Quad>, depth: usize) -> Result<Term> {
    let map = item.as_object().ok_or_else(|| malformed("expected an object"))?;
    if map.contains_key("@value") {
        return value_to_rdf(map);
    }
    if let Some(list) = map.get("@list") {
        return list_to_rdf(list.as_array().ok_or_else(|| malformed("invalid @list"))?, graph, labels, out, depth);
    }
    if !map.keys().any(|k| k != "@id") {
        // A reference.
        let id = map.get("@id").and_then(Value::as_str).ok_or_else(|| malformed("empty node reference"))?;
        return match subject_term(id, labels) {
            Ok(t) => Ok(t),
            Err(_) => Err(unsafe_drop("relative object reference")),
        };
    }
    node_to_rdf(item, graph, labels, out, depth + 1)
}

fn list_to_rdf(items: &[Value], graph: Option<&Term>, labels: &mut Labels, out: &mut Vec<Quad>, depth: usize) -> Result<Term> {
    if items.is_empty() {
        return Ok(Term::Iri(RDF_NIL.into()));
    }
    let head = Term::Blank(labels.fresh());
    let mut subject = head.clone();
    for (i, item) in items.iter().enumerate() {
        let object = object_to_rdf(item, graph, labels, out, depth + 1)?;
        out.push(Quad { subject: subject.clone(), predicate: RDF_FIRST.into(), object, graph: graph.cloned() });
        let rest = if i + 1 == items.len() { Term::Iri(RDF_NIL.into()) } else { Term::Blank(labels.fresh()) };
        out.push(Quad { subject: subject.clone(), predicate: RDF_REST.into(), object: rest.clone(), graph: graph.cloned() });
        subject = rest;
    }
    Ok(head)
}

/// `Number.prototype.toFixed(0)` / `toExponential(15)` as jsonld.js writes numbers.
fn number_literal(n: &serde_json::Number, datatype: Option<&str>) -> (String, String) {
    let is_double = match (n.as_i64(), n.as_u64()) {
        (Some(_), _) | (_, Some(_)) => false,
        _ => {
            let f = n.as_f64().unwrap_or(0.0);
            f.fract() != 0.0 || f.abs() >= 1e21 || !f.is_finite()
        }
    };
    if is_double || datatype == Some(XSD_DOUBLE) {
        let f = n.as_f64().unwrap_or(0.0);
        (canonical_double(f), datatype.unwrap_or(XSD_DOUBLE).into())
    } else {
        let text = match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => i.to_string(),
            (_, Some(u)) => u.to_string(),
            _ => format!("{:.0}", n.as_f64().unwrap_or(0.0)),
        };
        (text, datatype.unwrap_or(XSD_INTEGER).into())
    }
}

/// `d.dddE±n` with trailing zeros dropped from the mantissa, as `toExponential(15)` then the jsonld.js regex.
pub(crate) fn canonical_double(f: f64) -> String {
    let s = format!("{f:.15e}");
    let (mantissa, exponent) = s.split_once('e').expect("exponent form");
    let mantissa = match mantissa.split_once('.') {
        Some((int, frac)) => {
            let frac = frac.trim_end_matches('0');
            format!("{int}.{}", if frac.is_empty() { "0" } else { frac })
        }
        None => mantissa.to_string(),
    };
    format!("{mantissa}E{exponent}")
}

fn value_to_rdf(map: &Map<String, Value>) -> Result<Term> {
    let value = &map["@value"];
    let datatype = map.get("@type").and_then(Value::as_str);
    if datatype == Some("@json") {
        return Ok(Term::Literal { value: jcs::canonicalize(value), datatype: RDF_JSON.into(), language: None });
    }
    if map.contains_key("@direction") {
        return Err(unsafe_drop("rdfDirection not set"));
    }
    if let Some(dt) = datatype {
        if !is_absolute_iri(dt) {
            return Err(unsafe_drop("relative @type reference"));
        }
    }
    let (value, datatype) = match value {
        Value::Bool(b) => (b.to_string(), datatype.unwrap_or(XSD_BOOLEAN).to_string()),
        Value::Number(n) => number_literal(n, datatype),
        Value::String(s) if datatype == Some(XSD_DOUBLE) => {
            let f: f64 = s.trim().parse().map_err(|_| malformed("invalid xsd:double"))?;
            (canonical_double(f), XSD_DOUBLE.into())
        }
        Value::String(s) => {
            if let Some(lang) = map.get("@language").and_then(Value::as_str) {
                return Ok(Term::Literal { value: s.clone(), datatype: RDF_LANGSTRING.into(), language: Some(lang.into()) });
            }
            (s.clone(), datatype.unwrap_or(XSD_STRING).to_string())
        }
        _ => return Err(malformed("invalid value object value")),
    };
    Ok(Term::Literal { value, datatype, language: None })
}

fn escape_iri(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{0}'..='\u{20}' | '<' | '>' | '"' | '{' | '}' | '|' | '^' | '`' | '\\' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn escape_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0}'..='\u{1f}' | '\u{7f}' => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn term_nquads(term: &Term) -> String {
    match term {
        Term::Iri(i) => format!("<{}>", escape_iri(i)),
        Term::Blank(b) => format!("_:{b}"),
        Term::Literal { value, datatype, language } => {
            let mut s = format!("\"{}\"", escape_literal(value));
            if datatype == RDF_LANGSTRING {
                if let Some(l) = language {
                    s.push('@');
                    s.push_str(l);
                }
            } else if datatype != XSD_STRING {
                s.push_str(&format!("^^<{}>", escape_iri(datatype)));
            }
            s
        }
    }
}

pub(crate) fn quad_nquads(q: &Quad) -> String {
    let mut s = format!("{} <{}> {}", term_nquads(&q.subject), escape_iri(&q.predicate), term_nquads(&q.object));
    if let Some(g) = &q.graph {
        s.push(' ');
        s.push_str(&term_nquads(g));
    }
    s.push_str(" .\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_as_jsonld_js_writes_them() {
        assert_eq!(canonical_double(5.5), "5.5E0");
        assert_eq!(canonical_double(1e21), "1.0E21");
        assert_eq!(canonical_double(-1.25e-7), "-1.25E-7");
        assert_eq!(canonical_double(0.1), "1.0E-1");
    }
}
