//! JSON-LD 1.1 context processing (the Context Processing and Create Term Definition algorithms), for the
//! features credential contexts use. Anything outside that subset is refused rather than guessed at.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use serde_json::{Map, Value};

use super::{is_absolute_iri, is_keyword, looks_like_keyword, DocumentLoader};
use crate::error::{malformed, Error, Result};

const MAX_REMOTE_CONTEXTS: usize = 32;

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct TermDef {
    /// The IRI or keyword the term maps to. `None`: the term is mapped to null, and its entries are dropped.
    pub iri: Option<String>,
    pub prefix: bool,
    pub protected: bool,
    pub reverse: bool,
    pub type_mapping: Option<String>,
    pub container: Vec<String>,
    /// A scoped context, unprocessed.
    pub context: Option<Value>,
    /// `Some(None)`: the term sets the language to null.
    pub language: Option<Option<String>>,
    pub direction: Option<Option<String>>,
    pub index: Option<String>,
    pub nest: Option<String>,
}

impl TermDef {
    pub fn has_container(&self, c: &str) -> bool {
        self.container.iter().any(|x| x == c)
    }

    /// Equal apart from `protected`, as a protected term may be redefined identically.
    fn same_as(&self, other: &TermDef) -> bool {
        let mut a = self.clone();
        a.protected = other.protected;
        a == *other
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Context {
    pub terms: HashMap<String, Rc<TermDef>>,
    pub vocab: Option<String>,
    pub language: Option<String>,
    pub direction: Option<String>,
    /// The context to return to when leaving a node, set by a context with `@propagate: false`.
    pub previous: Option<Rc<Context>>,
}

impl Context {
    pub fn term(&self, term: &str) -> Option<&TermDef> {
        self.terms.get(term).map(|t| t.as_ref())
    }

    fn has_protected_terms(&self) -> bool {
        self.terms.values().any(|t| t.protected)
    }
}

pub(crate) struct Processor<'a> {
    pub loader: &'a dyn DocumentLoader,
}

impl Processor<'_> {
    /// Context Processing: `local` applied over `active`.
    pub fn process(
        &self,
        active: &Context,
        local: &Value,
        remote: &mut Vec<String>,
        override_protected: bool,
        mut propagate: bool,
    ) -> Result<Context> {
        let mut result = active.clone();
        if let Some(p) = local.get("@propagate") {
            propagate = p.as_bool().ok_or_else(|| malformed("invalid @propagate value"))?;
        }
        if !propagate && result.previous.is_none() {
            result.previous = Some(Rc::new(active.clone()));
        }
        let contexts: Vec<&Value> = match local {
            Value::Array(items) => items.iter().collect(),
            other => vec![other],
        };
        for context in contexts {
            match context {
                Value::Null => {
                    if !override_protected && result.has_protected_terms() {
                        return Err(malformed("invalid context nullification: a protected term is defined"));
                    }
                    let previous = if propagate { None } else { Some(Rc::new(result.clone())) };
                    result = Context { previous, ..Context::default() };
                }
                Value::String(url) => {
                    if !is_absolute_iri(url) {
                        return Err(Error::Unsupported(format!("relative context reference {url}")));
                    }
                    if remote.len() >= MAX_REMOTE_CONTEXTS {
                        return Err(malformed("context overflow"));
                    }
                    if remote.iter().any(|r| r == url) {
                        // A context that includes itself: already applied on this path.
                        continue;
                    }
                    let document = self.loader.load(url)?;
                    let loaded = document
                        .get("@context")
                        .ok_or_else(|| malformed(format!("{url} is not a JSON-LD context")))?;
                    remote.push(url.clone());
                    result = self.process(&result, loaded, remote, false, true)?;
                    remote.pop();
                }
                Value::Object(map) => {
                    result = self.apply_map(result, map, remote, override_protected)?;
                }
                _ => return Err(malformed("invalid local context")),
            }
        }
        Ok(result)
    }

    fn apply_map(
        &self,
        mut result: Context,
        map: &Map<String, Value>,
        remote: &mut Vec<String>,
        override_protected: bool,
    ) -> Result<Context> {
        let mut map = map.clone();
        if let Some(version) = map.get("@version") {
            if version.as_f64() != Some(1.1) {
                return Err(malformed("invalid @version value"));
            }
        }
        if let Some(import) = map.remove("@import") {
            let url = import.as_str().filter(|u| is_absolute_iri(u)).ok_or_else(|| malformed("invalid @import value"))?;
            let document = self.loader.load(url)?;
            let imported = document
                .get("@context")
                .and_then(Value::as_object)
                .ok_or_else(|| malformed(format!("{url} is not an importable context")))?;
            if imported.contains_key("@import") {
                return Err(malformed("invalid context entry: nested @import"));
            }
            let mut merged = imported.clone();
            for (k, v) in map {
                merged.insert(k, v);
            }
            map = merged;
        }
        if let Some(base) = map.get("@base") {
            // Credentials are canonicalized with no base IRI: only a null or absolute @base changes nothing that
            // matters, and anything else would make IRIs depend on where the document came from.
            if !(base.is_null() || base.as_str().is_some_and(is_absolute_iri)) {
                return Err(Error::Unsupported("relative @base".into()));
            }
            if !base.is_null() {
                return Err(Error::Unsupported("@base in a context".into()));
            }
        }
        if let Some(vocab) = map.get("@vocab") {
            result.vocab = match vocab {
                Value::Null => None,
                Value::String(v) => {
                    let expanded = if v.starts_with("_:") || is_absolute_iri(v) {
                        v.clone()
                    } else {
                        // A relative vocabulary is resolved against the current one.
                        match &result.vocab {
                            Some(current) => format!("{current}{v}"),
                            None => return Err(malformed(format!("relative @vocab reference {v}"))),
                        }
                    };
                    if expanded.starts_with("_:") {
                        return Err(Error::Unsupported("blank node @vocab".into()));
                    }
                    Some(expanded)
                }
                _ => return Err(malformed("invalid vocab mapping")),
            };
        }
        if let Some(language) = map.get("@language") {
            result.language = match language {
                Value::Null => None,
                Value::String(l) => Some(l.to_lowercase()),
                _ => return Err(malformed("invalid default language")),
            };
        }
        if let Some(direction) = map.get("@direction") {
            result.direction = match direction.as_str() {
                None if direction.is_null() => None,
                Some(d @ ("ltr" | "rtl")) => Some(d.to_string()),
                _ => return Err(malformed("invalid base direction")),
            };
        }
        if let Some(p) = map.get("@propagate") {
            if !p.is_boolean() {
                return Err(malformed("invalid @propagate value"));
            }
        }
        let protected = match map.get("@protected") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(malformed("invalid @protected value")),
        };
        let mut defined = HashMap::new();
        let keys: Vec<String> = map.keys().cloned().collect();
        for term in keys {
            if matches!(
                term.as_str(),
                "@base" | "@direction" | "@import" | "@language" | "@propagate" | "@protected" | "@version" | "@vocab"
            ) {
                continue;
            }
            self.create_term(&mut result, &map, &term, &mut defined, protected, override_protected, remote)?;
        }
        Ok(result)
    }

    /// Create Term Definition.
    #[allow(clippy::too_many_arguments)]
    pub fn create_term(
        &self,
        active: &mut Context,
        local: &Map<String, Value>,
        term: &str,
        defined: &mut HashMap<String, bool>,
        protected_default: bool,
        override_protected: bool,
        remote: &mut Vec<String>,
    ) -> Result<()> {
        match defined.get(term) {
            Some(true) => return Ok(()),
            Some(false) => return Err(malformed(format!("cyclic IRI mapping for {term}"))),
            None => {}
        }
        if term.is_empty() {
            return Err(malformed("invalid term definition: empty term"));
        }
        defined.insert(term.to_string(), false);
        let value = local.get(term).cloned().unwrap_or(Value::Null);

        if term == "@type" {
            let ok = value.as_object().is_some_and(|m| {
                !m.is_empty()
                    && m.iter().all(|(k, v)| match k.as_str() {
                        "@container" => v == "@set",
                        "@protected" => v.is_boolean(),
                        _ => false,
                    })
            });
            if !ok {
                return Err(malformed("keyword redefinition of @type"));
            }
        } else if is_keyword(term) {
            return Err(malformed(format!("keyword redefinition of {term}")));
        } else if looks_like_keyword(term) {
            // Reserved for future keywords: ignored.
            defined.insert(term.to_string(), true);
            return Ok(());
        }

        let previous = active.terms.remove(term);
        let (value, simple) = match value {
            Value::Null => (serde_json::json!({"@id": null}), false),
            Value::String(s) => (serde_json::json!({"@id": s}), true),
            Value::Object(_) => (value, false),
            _ => return Err(malformed(format!("invalid term definition for {term}"))),
        };
        let value = value.as_object().expect("an object");
        let protected = match value.get("@protected") {
            None => protected_default,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(malformed("invalid @protected value")),
        };
        let mut def = TermDef { protected, ..TermDef::default() };

        if let Some(t) = value.get("@type") {
            let t = t.as_str().ok_or_else(|| malformed("invalid type mapping"))?;
            let expanded = self
                .expand_iri(active, t, false, true, Some(local), defined, remote)?
                .ok_or_else(|| malformed("invalid type mapping"))?;
            if !(matches!(expanded.as_str(), "@id" | "@json" | "@none" | "@vocab") || is_absolute_iri(&expanded)) {
                return Err(malformed(format!("invalid type mapping {expanded}")));
            }
            def.type_mapping = Some(expanded);
        }

        if let Some(reverse) = value.get("@reverse") {
            if value.contains_key("@id") || value.contains_key("@nest") {
                return Err(malformed("invalid reverse property"));
            }
            let r = reverse.as_str().ok_or_else(|| malformed("invalid IRI mapping"))?;
            if looks_like_keyword(r) {
                defined.insert(term.to_string(), true);
                return Ok(());
            }
            let iri = self
                .expand_iri(active, r, false, true, Some(local), defined, remote)?
                .filter(|i| is_absolute_iri(i) || i.starts_with("_:"))
                .ok_or_else(|| malformed("invalid IRI mapping"))?;
            def.iri = Some(iri);
            def.reverse = true;
            if let Some(c) = value.get("@container") {
                match c {
                    Value::Null => {}
                    Value::String(s) if s == "@set" || s == "@index" => def.container = vec![s.clone()],
                    _ => return Err(malformed("invalid reverse property")),
                }
            }
            return self.finish_term(active, term, def, previous, override_protected, defined);
        }

        match value.get("@id") {
            Some(id) if id.as_str() != Some(term) => match id {
                Value::Null => def.iri = None,
                Value::String(id) => {
                    if !is_keyword(id) && looks_like_keyword(id) {
                        defined.insert(term.to_string(), true);
                        return Ok(());
                    }
                    let iri = self
                        .expand_iri(active, id, false, true, Some(local), defined, remote)?
                        .ok_or_else(|| malformed("invalid IRI mapping"))?;
                    if !(is_keyword(&iri) || is_absolute_iri(&iri) || iri.starts_with("_:")) {
                        return Err(malformed(format!("invalid IRI mapping {iri} for {term}")));
                    }
                    if iri == "@context" {
                        return Err(malformed("invalid keyword alias @context"));
                    }
                    let inner_colon = term.len() > 2 && term[1..term.len() - 1].contains(':');
                    if inner_colon || term.contains('/') {
                        defined.insert(term.to_string(), true);
                        let own = self.expand_iri(active, term, false, true, Some(local), defined, remote)?;
                        if own.as_deref() != Some(iri.as_str()) {
                            return Err(malformed(format!("invalid IRI mapping for {term}")));
                        }
                    }
                    if !term.contains(':') && !term.contains('/') && simple {
                        def.prefix = iri.ends_with([':', '/', '?', '#', '[', ']', '@']) || iri.starts_with("_:");
                    }
                    def.iri = Some(iri);
                }
                _ => return Err(malformed("invalid IRI mapping")),
            },
            _ => {
                if let Some(colon) = term[1..].find(':').map(|i| i + 1) {
                    let (prefix, suffix) = (&term[..colon], &term[colon + 1..]);
                    if local.contains_key(prefix) {
                        self.create_term(active, local, prefix, defined, protected_default, override_protected, remote)?;
                    }
                    def.iri = Some(match active.term(prefix).and_then(|p| p.iri.clone()) {
                        Some(iri) => format!("{iri}{suffix}"),
                        None => term.to_string(),
                    });
                } else if term.contains('/') {
                    let iri = self
                        .expand_iri(active, term, false, true, Some(local), defined, remote)?
                        .filter(|i| is_absolute_iri(i))
                        .ok_or_else(|| malformed(format!("invalid IRI mapping for {term}")))?;
                    def.iri = Some(iri);
                } else if term == "@type" {
                    def.iri = Some("@type".into());
                } else {
                    let vocab = active.vocab.as_ref().ok_or_else(|| malformed(format!("invalid IRI mapping for {term}")))?;
                    def.iri = Some(format!("{vocab}{term}"));
                }
            }
        }

        if let Some(container) = value.get("@container") {
            let items: Vec<String> = match container {
                Value::String(s) => vec![s.clone()],
                Value::Array(a) => a
                    .iter()
                    .map(|c| c.as_str().map(str::to_string).ok_or_else(|| malformed("invalid container mapping")))
                    .collect::<Result<_>>()?,
                _ => return Err(malformed("invalid container mapping")),
            };
            for c in &items {
                if !matches!(c.as_str(), "@list" | "@set" | "@index" | "@language" | "@id" | "@graph" | "@type") {
                    return Err(malformed(format!("invalid container mapping {c}")));
                }
            }
            let has = |c: &str| items.iter().any(|x| x == c);
            if has("@list") && items.len() > 1 {
                return Err(malformed("invalid container mapping: @list combined"));
            }
            if has("@type") {
                match def.type_mapping.as_deref() {
                    None => def.type_mapping = Some("@id".into()),
                    Some("@id" | "@vocab") => {}
                    Some(_) => return Err(malformed("invalid type mapping for an @type container")),
                }
            }
            def.container = items;
        }

        if let Some(index) = value.get("@index") {
            let index = index.as_str().ok_or_else(|| malformed("invalid term definition: @index"))?;
            if !def.has_container("@index") {
                return Err(malformed("invalid term definition: @index without an @index container"));
            }
            def.index = Some(index.to_string());
        }

        if let Some(context) = value.get("@context") {
            // Checked when it is used; kept as written.
            def.context = Some(context.clone());
        }

        if !value.contains_key("@type") {
            if let Some(language) = value.get("@language") {
                def.language = Some(match language {
                    Value::Null => None,
                    Value::String(l) => Some(l.to_lowercase()),
                    _ => return Err(malformed("invalid language mapping")),
                });
            }
            if let Some(direction) = value.get("@direction") {
                def.direction = Some(match direction.as_str() {
                    None if direction.is_null() => None,
                    Some(d @ ("ltr" | "rtl")) => Some(d.to_string()),
                    _ => return Err(malformed("invalid base direction")),
                });
            }
        }

        if let Some(nest) = value.get("@nest") {
            let nest = nest.as_str().ok_or_else(|| malformed("invalid @nest value"))?;
            if is_keyword(nest) && nest != "@nest" {
                return Err(malformed("invalid @nest value"));
            }
            def.nest = Some(nest.to_string());
        }

        if let Some(prefix) = value.get("@prefix") {
            if term.contains(':') || term.contains('/') {
                return Err(malformed("invalid term definition: @prefix on a compact IRI"));
            }
            def.prefix = prefix.as_bool().ok_or_else(|| malformed("invalid @prefix value"))?;
            if def.prefix && def.iri.as_deref().is_some_and(is_keyword) {
                return Err(malformed("invalid term definition: keyword prefix"));
            }
        }

        let allowed: HashSet<&str> = [
            "@id", "@reverse", "@container", "@context", "@direction", "@index", "@language", "@nest", "@prefix",
            "@protected", "@type",
        ]
        .into_iter()
        .collect();
        if let Some(bad) = value.keys().find(|k| !allowed.contains(k.as_str())) {
            return Err(malformed(format!("invalid term definition: {bad} in {term}")));
        }

        self.finish_term(active, term, def, previous, override_protected, defined)
    }

    fn finish_term(
        &self,
        active: &mut Context,
        term: &str,
        def: TermDef,
        previous: Option<Rc<TermDef>>,
        override_protected: bool,
        defined: &mut HashMap<String, bool>,
    ) -> Result<()> {
        let def = match previous {
            Some(previous) if previous.protected && !override_protected => {
                if !def.same_as(&previous) {
                    return Err(malformed(format!("protected term redefinition: {term}")));
                }
                previous
            }
            _ => Rc::new(def),
        };
        active.terms.insert(term.to_string(), def);
        defined.insert(term.to_string(), true);
        Ok(())
    }

    /// IRI Expansion. `None` when the value maps to null. Relative IRIs come back as they are (there is no base).
    #[allow(clippy::too_many_arguments)]
    pub fn expand_iri(
        &self,
        active: &mut Context,
        value: &str,
        _document_relative: bool,
        vocab: bool,
        local: Option<&Map<String, Value>>,
        defined: &mut HashMap<String, bool>,
        remote: &mut Vec<String>,
    ) -> Result<Option<String>> {
        if is_keyword(value) {
            return Ok(Some(value.to_string()));
        }
        if looks_like_keyword(value) {
            return Ok(None);
        }
        if let Some(local) = local {
            if local.contains_key(value) && defined.get(value) != Some(&true) {
                self.create_term(active, local, value, defined, false, false, remote)?;
            }
        }
        if vocab {
            if let Some(def) = active.term(value) {
                return Ok(def.iri.clone());
            }
        }
        if let Some(colon) = value.get(1..).and_then(|v| v.find(':')).map(|i| i + 1) {
            let (prefix, suffix) = (&value[..colon], &value[colon + 1..]);
            if prefix == "_" || suffix.starts_with("//") {
                return Ok(Some(value.to_string()));
            }
            if let Some(local) = local {
                if local.contains_key(prefix) && defined.get(prefix) != Some(&true) {
                    self.create_term(active, local, prefix, defined, false, false, remote)?;
                }
            }
            if let Some(def) = active.term(prefix) {
                if let (Some(iri), true) = (&def.iri, def.prefix) {
                    return Ok(Some(format!("{iri}{suffix}")));
                }
            }
            if is_absolute_iri(value) {
                return Ok(Some(value.to_string()));
            }
        }
        if vocab {
            if let Some(v) = &active.vocab {
                return Ok(Some(format!("{v}{value}")));
            }
        }
        Ok(Some(value.to_string()))
    }
}

/// IRI expansion against a finished context (no term definitions to create).
pub(crate) fn expand_iri(active: &Context, value: &str, vocab: bool) -> Option<String> {
    if is_keyword(value) {
        return Some(value.to_string());
    }
    if looks_like_keyword(value) {
        return None;
    }
    if vocab {
        if let Some(def) = active.term(value) {
            return def.iri.clone();
        }
    }
    if let Some(colon) = value.get(1..).and_then(|v| v.find(':')).map(|i| i + 1) {
        let (prefix, suffix) = (&value[..colon], &value[colon + 1..]);
        if prefix == "_" || suffix.starts_with("//") {
            return Some(value.to_string());
        }
        if let Some(def) = active.term(prefix) {
            if let (Some(iri), true) = (&def.iri, def.prefix) {
                return Some(format!("{iri}{suffix}"));
            }
        }
        if is_absolute_iri(value) {
            return Some(value.to_string());
        }
    }
    if vocab {
        if let Some(v) = &active.vocab {
            return Some(format!("{v}{value}"));
        }
    }
    Some(value.to_string())
}
