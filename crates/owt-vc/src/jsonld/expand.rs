//! JSON-LD 1.1 Expansion in "safe mode": anything that would be dropped silently, or left relative, is an error,
//! so every statement a signature covers is one the reader sees.

use std::rc::Rc;

use serde_json::{json, Map, Value};

use super::context::{expand_iri, Context, Processor};
use super::{is_absolute_iri, is_keyword, unsafe_drop};
use crate::error::{malformed, Error, Result};

const MAX_DEPTH: usize = 64;

pub(crate) struct Expander<'a> {
    pub processor: Processor<'a>,
}

fn as_array(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        other => vec![other],
    }
}

fn is_list(v: &Value) -> bool {
    v.as_object().is_some_and(|m| m.contains_key("@list"))
}

fn add_value(result: &mut Map<String, Value>, key: &str, value: Value) {
    let entry = result.entry(key.to_string()).or_insert_with(|| Value::Array(vec![]));
    if !entry.is_array() {
        *entry = Value::Array(vec![entry.take()]);
    }
    let list = entry.as_array_mut().expect("an array");
    match value {
        Value::Array(items) => list.extend(items),
        other => list.push(other),
    }
}

impl Expander<'_> {
    /// Expands a document: a flat array of node objects.
    pub fn expand_document(&self, document: &Value) -> Result<Vec<Value>> {
        let active = Rc::new(Context::default());
        let expanded = self.expand(&active, None, document, false, 0)?;
        let expanded = match expanded {
            Value::Object(mut m) if m.len() == 1 && m.contains_key("@graph") => m.remove("@graph").expect("present"),
            other => other,
        };
        Ok(match expanded {
            Value::Null => vec![],
            other => as_array(other),
        })
    }

    fn property_def<'c>(&self, active: &'c Context, property: Option<&str>) -> Option<&'c super::context::TermDef> {
        property.and_then(|p| active.term(p))
    }

    fn expand(
        &self,
        active: &Rc<Context>,
        property: Option<&str>,
        element: &Value,
        inside_list: bool,
        depth: usize,
    ) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(malformed("JSON-LD document nested too deeply"));
        }
        let expanded_property = property.and_then(|p| expand_iri(active, p, true));
        match element {
            Value::Null => Ok(Value::Null),
            Value::Array(items) => {
                let container_list = self.property_def(active, property).is_some_and(|d| d.has_container("@list"));
                let mut out = vec![];
                for item in items {
                    let mut e = self.expand(active, property, item, inside_list || container_list, depth + 1)?;
                    if container_list && e.is_array() {
                        // A list of lists.
                        e = json!({ "@list": e });
                    }
                    match e {
                        Value::Array(inner) => out.extend(inner),
                        Value::Null => {}
                        other => out.push(other),
                    }
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => self.expand_object(active, property, expanded_property.as_deref(), map, inside_list, depth),
            scalar => {
                if property.is_none() || expanded_property.as_deref() == Some("@graph") {
                    return Err(unsafe_drop("free-floating scalar"));
                }
                let mut active = Rc::clone(active);
                if let Some(scoped) = self.property_def(&active, property).and_then(|d| d.context.clone()) {
                    active = Rc::new(self.processor.process(&active, &scoped, &mut vec![], true, true)?);
                }
                self.expand_value(&active, property, scalar)
            }
        }
    }

    fn expand_object(
        &self,
        active: &Rc<Context>,
        property: Option<&str>,
        expanded_property: Option<&str>,
        map: &Map<String, Value>,
        inside_list: bool,
        depth: usize,
    ) -> Result<Value> {
        let mut active = Rc::clone(active);
        let property_scoped = self.property_def(&active, property).and_then(|d| d.context.clone());

        // A context that does not propagate stops at the node it applied to.
        if let Some(previous) = active.previous.clone() {
            let keys: Vec<Option<String>> = map.keys().map(|k| expand_iri(&active, k, true)).collect();
            let is_value = keys.iter().any(|k| k.as_deref() == Some("@value"));
            let only_id = keys.len() == 1 && keys[0].as_deref() == Some("@id");
            if !is_value && !only_id {
                active = previous;
            }
        }
        if let Some(scoped) = property_scoped {
            active = Rc::new(self.processor.process(&active, &scoped, &mut vec![], true, true)?);
        }
        if let Some(local) = map.get("@context") {
            active = Rc::new(self.processor.process(&active, local, &mut vec![], false, true)?);
        }

        // Type-scoped contexts, applied in order of the type terms, looked up in the context before them.
        let type_scoped = Rc::clone(&active);
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        let mut input_type = None;
        for key in &keys {
            if expand_iri(&active, key, true).as_deref() != Some("@type") {
                continue;
            }
            let mut terms: Vec<&str> = match &map[key.as_str()] {
                Value::String(s) => vec![s.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                _ => vec![],
            };
            if input_type.is_none() {
                input_type = terms.last().and_then(|t| expand_iri(&active, t, true));
            }
            terms.sort();
            for term in terms {
                if let Some(ctx) = type_scoped.term(term).and_then(|d| d.context.clone()) {
                    active = Rc::new(self.processor.process(&active, &ctx, &mut vec![], false, false)?);
                }
            }
        }

        let mut result = Map::new();
        let mut nests: Vec<String> = vec![];
        self.expand_entries(
            &active,
            &type_scoped,
            property,
            map,
            input_type.as_deref(),
            &mut result,
            &mut nests,
            depth,
        )?;
        let mut done_nests = 0;
        while done_nests < nests.len() {
            let key = nests[done_nests].clone();
            done_nests += 1;
            for nested in as_array(map.get(&key).cloned().unwrap_or(Value::Null)) {
                let nested = nested.as_object().ok_or_else(|| malformed("invalid @nest value"))?;
                if nested.keys().any(|k| expand_iri(&active, k, true).as_deref() == Some("@value")) {
                    return Err(malformed("invalid @nest value"));
                }
                self.expand_entries(
                    &active,
                    &type_scoped,
                    property,
                    nested,
                    input_type.as_deref(),
                    &mut result,
                    &mut nests,
                    depth,
                )?;
            }
        }

        // Value objects.
        if result.contains_key("@value") {
            if let Some(bad) = result
                .keys()
                .find(|k| !matches!(k.as_str(), "@direction" | "@index" | "@language" | "@type" | "@value"))
            {
                return Err(malformed(format!("invalid value object: {bad}")));
            }
            if result.contains_key("@type") && (result.contains_key("@language") || result.contains_key("@direction")) {
                return Err(malformed("invalid value object: @type with @language"));
            }
            let value = &result["@value"];
            if result.get("@type").and_then(Value::as_str) == Some("@json") {
                return Ok(Value::Object(result));
            }
            if value.is_null() {
                return Err(unsafe_drop("null @value value"));
            }
            if value.is_array() || value.is_object() {
                return Err(malformed("invalid value object value"));
            }
            if result.contains_key("@language") && !value.is_string() {
                return Err(malformed("invalid language-tagged value"));
            }
            if let Some(t) = result.get("@type") {
                if !t.as_str().is_some_and(is_absolute_iri) {
                    return Err(unsafe_drop("relative @type reference"));
                }
            }
        } else if let Some(t) = result.get_mut("@type") {
            if !t.is_array() {
                *t = Value::Array(vec![t.take()]);
            }
        } else if result.contains_key("@set") || result.contains_key("@list") {
            if result.len() > 2 || (result.len() == 2 && !result.contains_key("@index")) {
                return Err(malformed("invalid set or list object"));
            }
            if let Some(set) = result.remove("@set") {
                return Ok(set);
            }
        }

        if result.len() == 1 && result.contains_key("@language") {
            return Err(unsafe_drop("object with only @language"));
        }

        let container_graph = self.property_def(&active, property).is_some_and(|d| d.has_container("@graph"));
        if !inside_list && (property.is_none() || expanded_property == Some("@graph") || container_graph) {
            if result.is_empty() {
                return Err(unsafe_drop("empty object"));
            }
            if result.contains_key("@value") {
                return Err(unsafe_drop("object with only @value"));
            }
            if result.contains_key("@list") {
                return Err(unsafe_drop("object with only @list"));
            }
            if result.len() == 1 && result.contains_key("@id") {
                return Err(unsafe_drop("object with only @id"));
            }
        }
        Ok(Value::Object(result))
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_entries(
        &self,
        active: &Rc<Context>,
        type_scoped: &Rc<Context>,
        property: Option<&str>,
        map: &Map<String, Value>,
        input_type: Option<&str>,
        result: &mut Map<String, Value>,
        nests: &mut Vec<String>,
        depth: usize,
    ) -> Result<()> {
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        for key in keys {
            let value = &map[key.as_str()];
            if key == "@context" {
                continue;
            }
            let expanded = expand_iri(active, key, true);
            let expanded = match expanded {
                Some(e) if is_keyword(&e) || e.contains(':') => e,
                Some(e) if e.starts_with('@') => continue,
                _ => return Err(unsafe_drop(&format!("invalid property {key}"))),
            };
            if expanded.starts_with('@') {
                self.expand_keyword(active, type_scoped, property, key, &expanded, value, input_type, result, nests, depth)?;
                continue;
            }
            if expanded.starts_with("_:") {
                return Err(unsafe_drop("blank node predicate"));
            }

            let def = active.term(key);
            let container: Vec<String> = def.map(|d| d.container.clone()).unwrap_or_default();
            let has = |c: &str| container.iter().any(|x| x == c);
            let mut expanded_value = if def.and_then(|d| d.type_mapping.as_deref()) == Some("@json") {
                json!({ "@value": value, "@type": "@json" })
            } else if has("@language") && value.is_object() {
                self.expand_language_map(active, key, value.as_object().expect("an object"))?
            } else if (has("@index") || has("@type") || has("@id")) && value.is_object() {
                return Err(Error::Unsupported(format!("{key}: index, id and type maps")));
            } else {
                self.expand(active, Some(key), value, false, depth + 1)?
            };
            if expanded_value.is_null() {
                continue;
            }
            if has("@list") && !is_list(&expanded_value) {
                expanded_value = json!({ "@list": as_array(expanded_value) });
            }
            if has("@graph") && !has("@id") && !has("@index") {
                expanded_value = Value::Array(
                    as_array(expanded_value).into_iter().map(|ev| json!({ "@graph": as_array(ev) })).collect(),
                );
            }
            if def.is_some_and(|d| d.reverse) {
                return Err(Error::Unsupported(format!("{key}: reverse properties")));
            }
            add_value(result, &expanded, expanded_value);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_keyword(
        &self,
        active: &Rc<Context>,
        type_scoped: &Rc<Context>,
        property: Option<&str>,
        key: &str,
        expanded: &str,
        value: &Value,
        input_type: Option<&str>,
        result: &mut Map<String, Value>,
        nests: &mut Vec<String>,
        depth: usize,
    ) -> Result<()> {
        if property.and_then(|p| expand_iri(active, p, true)).as_deref() == Some("@reverse") {
            return Err(malformed("invalid reverse property map"));
        }
        if result.contains_key(expanded) && !matches!(expanded, "@included" | "@type") {
            return Err(malformed(format!("colliding keywords: {expanded}")));
        }
        let expanded_value = match expanded {
            "@id" => {
                let id = value.as_str().ok_or_else(|| malformed("invalid @id value"))?;
                let iri = expand_iri(active, id, false).ok_or_else(|| unsafe_drop("reserved @id value"))?;
                if !(is_absolute_iri(&iri) || iri.starts_with("_:")) {
                    return Err(unsafe_drop("relative @id reference"));
                }
                Value::String(iri)
            }
            "@type" => {
                let types: Vec<&str> = match value {
                    Value::String(s) => vec![s.as_str()],
                    Value::Array(a) => a
                        .iter()
                        .map(|t| t.as_str().ok_or_else(|| malformed("invalid type value")))
                        .collect::<Result<_>>()?,
                    _ => return Err(malformed("invalid type value")),
                };
                let mut out = vec![];
                for t in types {
                    let iri = expand_iri(type_scoped, t, true).ok_or_else(|| unsafe_drop("relative @type reference"))?;
                    if !(is_absolute_iri(&iri) || iri.starts_with("_:")) {
                        return Err(unsafe_drop("relative @type reference"));
                    }
                    out.push(Value::String(iri));
                }
                if let Some(existing) = result.remove("@type") {
                    let mut all = as_array(existing);
                    all.extend(out);
                    Value::Array(all)
                } else if value.is_string() {
                    out.pop().expect("one type")
                } else {
                    Value::Array(out)
                }
            }
            "@graph" => Value::Array(as_array(self.expand(active, Some("@graph"), value, false, depth + 1)?)),
            "@included" => {
                let included = as_array(self.expand(active, None, value, false, depth + 1)?);
                if included.iter().any(|i| !i.is_object() || i.get("@value").is_some() || is_list(i)) {
                    return Err(malformed("invalid @included value"));
                }
                let mut all = result.remove("@included").map(as_array).unwrap_or_default();
                all.extend(included);
                Value::Array(all)
            }
            "@value" => {
                if input_type == Some("@json") {
                    value.clone()
                } else if value.is_array() || value.is_object() {
                    return Err(malformed("invalid value object value"));
                } else {
                    value.clone()
                }
            }
            "@language" => {
                let l = value.as_str().ok_or_else(|| malformed("invalid language-tagged string"))?;
                Value::String(l.to_lowercase())
            }
            "@direction" => match value.as_str() {
                Some(d @ ("ltr" | "rtl")) => Value::String(d.into()),
                _ => return Err(malformed("invalid base direction")),
            },
            "@index" => {
                let i = value.as_str().ok_or_else(|| malformed("invalid @index value"))?;
                Value::String(i.into())
            }
            "@list" => {
                let p = property.and_then(|p| expand_iri(active, p, true));
                if property.is_none() || p.as_deref() == Some("@graph") {
                    return Err(unsafe_drop("object with only @list"));
                }
                let e = self.expand(active, property, value, true, depth + 1)?;
                Value::Array(as_array(e))
            }
            "@set" => self.expand(active, property, value, false, depth + 1)?,
            "@nest" => {
                nests.push(key.to_string());
                return Ok(());
            }
            "@reverse" => return Err(Error::Unsupported("@reverse".into())),
            other => return Err(Error::Unsupported(format!("keyword {other}"))),
        };
        if expanded_value.is_null() && expanded != "@value" {
            return Ok(());
        }
        result.insert(expanded.to_string(), expanded_value);
        Ok(())
    }

    fn expand_language_map(&self, active: &Context, key: &str, map: &Map<String, Value>) -> Result<Value> {
        let def = active.term(key);
        let direction = match def.and_then(|d| d.direction.clone()) {
            Some(d) => d,
            None => active.direction.clone(),
        };
        let mut langs: Vec<&String> = map.keys().collect();
        langs.sort();
        let mut out = vec![];
        for lang in langs {
            let expanded_lang = expand_iri(active, lang, true);
            for item in as_array(map[lang.as_str()].clone()) {
                if item.is_null() {
                    continue;
                }
                let s = item.as_str().ok_or_else(|| malformed("invalid language map value"))?;
                let mut v = json!({ "@value": s });
                if lang != "@none" && expanded_lang.as_deref() != Some("@none") {
                    v["@language"] = Value::String(lang.to_lowercase());
                }
                if let Some(d) = &direction {
                    v["@direction"] = Value::String(d.clone());
                }
                out.push(v);
            }
        }
        Ok(Value::Array(out))
    }

    /// Value Expansion.
    fn expand_value(&self, active: &Context, property: Option<&str>, value: &Value) -> Result<Value> {
        let def = property.and_then(|p| active.term(p));
        let type_mapping = def.and_then(|d| d.type_mapping.as_deref());
        if let (Some(t @ ("@id" | "@vocab")), Some(s)) = (type_mapping, value.as_str()) {
            let iri = expand_iri(active, s, t == "@vocab").ok_or_else(|| unsafe_drop("reserved @id value"))?;
            if !(is_absolute_iri(&iri) || iri.starts_with("_:")) {
                return Err(unsafe_drop("relative object reference"));
            }
            return Ok(json!({ "@id": iri }));
        }
        let mut result = json!({ "@value": value });
        match type_mapping {
            Some(t) if !matches!(t, "@id" | "@vocab" | "@none") => {
                result["@type"] = Value::String(t.to_string());
            }
            _ if value.is_string() => {
                let language = match def.and_then(|d| d.language.clone()) {
                    Some(l) => l,
                    None => active.language.clone(),
                };
                let direction = match def.and_then(|d| d.direction.clone()) {
                    Some(d) => d,
                    None => active.direction.clone(),
                };
                if let Some(l) = language {
                    result["@language"] = Value::String(l);
                }
                if let Some(d) = direction {
                    result["@direction"] = Value::String(d);
                }
            }
            _ => {}
        }
        Ok(result)
    }
}
