//! Claims path pointers (as in DCQL and SD-JWT VC type metadata): a claim name, an array index, or null for every
//! element of an array.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PathElement {
    Key(String),
    Index(usize),
    /// null: every element of an array.
    Wildcard,
}

pub type ClaimPath = Vec<PathElement>;

/// The claims `path` selects in `value`, with the concrete path (no wildcards) to each.
pub fn select<'a>(value: &'a Value, path: &[PathElement]) -> Vec<(ClaimPath, &'a Value)> {
    let mut out = Vec::new();
    select_into(value, path, &mut Vec::new(), &mut out);
    out
}

fn select_into<'a>(value: &'a Value, path: &[PathElement], at: &mut ClaimPath, out: &mut Vec<(ClaimPath, &'a Value)>) {
    let Some((first, rest)) = path.split_first() else {
        out.push((at.clone(), value));
        return;
    };
    match (first, value) {
        (PathElement::Key(key), Value::Object(map)) => {
            if let Some(child) = map.get(key) {
                at.push(first.clone());
                select_into(child, rest, at, out);
                at.pop();
            }
        }
        (PathElement::Index(index), Value::Array(items)) => {
            if let Some(child) = items.get(*index) {
                at.push(first.clone());
                select_into(child, rest, at, out);
                at.pop();
            }
        }
        (PathElement::Wildcard, Value::Array(items)) => {
            for (index, child) in items.iter().enumerate() {
                at.push(PathElement::Index(index));
                select_into(child, rest, at, out);
                at.pop();
            }
        }
        _ => {}
    }
}

/// Whether `prefix` is a prefix of `path` (or equal to it).
pub fn is_prefix(prefix: &[PathElement], path: &[PathElement]) -> bool {
    prefix.len() <= path.len() && prefix.iter().zip(path).all(|(a, b)| a == b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn selects_with_wildcards() {
        let claims = json!({ "name": "Ann", "degrees": [{ "type": "BSc" }, { "type": "MSc" }] });
        let path: ClaimPath = serde_json::from_value(json!(["degrees", null, "type"])).unwrap();
        let found: Vec<_> = select(&claims, &path).into_iter().map(|(p, v)| (serde_json::to_value(p).unwrap(), v.clone())).collect();
        assert_eq!(found, vec![(json!(["degrees", 0, "type"]), json!("BSc")), (json!(["degrees", 1, "type"]), json!("MSc"))]);
        assert!(select(&claims, &[PathElement::Key("age".into())]).is_empty());
    }
}
