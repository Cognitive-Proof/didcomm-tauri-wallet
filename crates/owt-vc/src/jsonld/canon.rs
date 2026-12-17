//! RDF Dataset Canonicalization (RDFC-1.0, formerly URDNA2015), to canonical N-Quads.

use std::collections::{BTreeMap, HashMap};

use sha2::{Digest, Sha256};

use super::rdf::{quad_nquads, Quad, Term};
use crate::error::{malformed, Result};


fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Default)]
struct Issuer {
    prefix: &'static str,
    issued: Vec<(String, String)>,
    index: HashMap<String, usize>,
}

impl Issuer {
    fn new(prefix: &'static str) -> Self {
        Issuer { prefix, ..Default::default() }
    }

    fn get(&self, id: &str) -> Option<&str> {
        self.index.get(id).map(|i| self.issued[*i].1.as_str())
    }

    fn issue(&mut self, id: &str) -> String {
        if let Some(existing) = self.get(id) {
            return existing.to_string();
        }
        let new = format!("{}{}", self.prefix, self.issued.len());
        self.index.insert(id.to_string(), self.issued.len());
        self.issued.push((id.to_string(), new.clone()));
        new
    }
}

struct State<'a> {
    quads: &'a [Quad],
    /// Blank node -> indexes of the quads that mention it.
    mentions: HashMap<String, Vec<usize>>,
    first_degree: HashMap<String, String>,
    canonical: Issuer,
    /// Hash N-Degree Quads runs left: as rdf-canonize's default (`maxWorkFactor` 1), one per blank node that the
    /// first-degree hashes did not tell apart, against datasets crafted to make the work explode.
    budget: usize,
}

fn blank(t: &Term) -> Option<&str> {
    match t {
        Term::Blank(b) => Some(b),
        _ => None,
    }
}

fn components(q: &Quad) -> [Option<&str>; 3] {
    [blank(&q.subject), blank(&q.object), q.graph.as_ref().and_then(blank)]
}

/// Canonical N-Quads of a dataset.
pub(crate) fn canonicalize(quads: &[Quad]) -> Result<String> {
    let mut state = State {
        quads,
        mentions: HashMap::new(),
        first_degree: HashMap::new(),
        canonical: Issuer::new("c14n"),
        budget: 0,
    };
    for (i, q) in quads.iter().enumerate() {
        for b in components(q).into_iter().flatten() {
            let list = state.mentions.entry(b.to_string()).or_default();
            if list.last() != Some(&i) {
                list.push(i);
            }
        }
    }

    let mut by_hash: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut nodes: Vec<String> = state.mentions.keys().cloned().collect();
    nodes.sort();
    for node in &nodes {
        let hash = state.hash_first_degree(node);
        by_hash.entry(hash).or_default().push(node.clone());
    }

    let mut non_unique = vec![];
    for (_, ids) in by_hash {
        if ids.len() > 1 {
            non_unique.push(ids);
        } else {
            state.canonical.issue(&ids[0]);
        }
    }

    state.budget = non_unique.iter().map(Vec::len).sum();
    for ids in non_unique {
        let mut paths = vec![];
        for id in &ids {
            if state.canonical.get(id).is_some() {
                continue;
            }
            let mut temp = Issuer::new("b");
            temp.issue(id);
            paths.push(state.hash_n_degree(id, temp)?);
        }
        paths.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, issuer) in paths {
            for (existing, _) in &issuer.issued {
                state.canonical.issue(existing);
            }
        }
    }

    let relabel = |t: &Term| -> Term {
        match t {
            Term::Blank(b) => Term::Blank(state.canonical.get(b).expect("every blank node is labeled").to_string()),
            other => other.clone(),
        }
    };
    let mut lines: Vec<String> = quads
        .iter()
        .map(|q| {
            quad_nquads(&Quad {
                subject: relabel(&q.subject),
                predicate: q.predicate.clone(),
                object: relabel(&q.object),
                graph: q.graph.as_ref().map(relabel),
            })
        })
        .collect();
    lines.sort();
    lines.dedup();
    Ok(lines.concat())
}

impl State<'_> {
    fn hash_first_degree(&mut self, node: &str) -> String {
        if let Some(h) = self.first_degree.get(node) {
            return h.clone();
        }
        let swap = |t: &Term| -> Term {
            match t {
                Term::Blank(b) => Term::Blank(if b == node { "a".into() } else { "z".into() }),
                other => other.clone(),
            }
        };
        let mut lines: Vec<String> = self.mentions[node]
            .iter()
            .map(|i| {
                let q = &self.quads[*i];
                quad_nquads(&Quad {
                    subject: swap(&q.subject),
                    predicate: q.predicate.clone(),
                    object: swap(&q.object),
                    graph: q.graph.as_ref().map(swap),
                })
            })
            .collect();
        lines.sort();
        let hash = sha256_hex(&lines.concat());
        self.first_degree.insert(node.to_string(), hash.clone());
        hash
    }

    fn hash_related(&mut self, related: &str, quad: usize, issuer: &Issuer, position: char) -> String {
        let mut input = position.to_string();
        if position != 'g' {
            input.push_str(&format!("<{}>", self.quads[quad].predicate));
        }
        let id = if let Some(c) = self.canonical.get(related) {
            c.to_string()
        } else if let Some(t) = issuer.get(related) {
            t.to_string()
        } else {
            self.hash_first_degree(related)
        };
        input.push_str(&id);
        sha256_hex(&input)
    }

    fn hash_n_degree(&mut self, node: &str, mut issuer: Issuer) -> Result<(String, Issuer)> {
        if self.budget == 0 {
            return Err(malformed("dataset too complex to canonicalize"));
        }
        self.budget -= 1;
        let mut related_by_hash: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for qi in self.mentions[node].clone() {
            let q = &self.quads[qi];
            let parts = [
                (blank(&q.subject).map(str::to_string), 's'),
                (blank(&q.object).map(str::to_string), 'o'),
                (q.graph.as_ref().and_then(blank).map(str::to_string), 'g'),
            ];
            for (b, position) in parts {
                if let Some(b) = b {
                    if b != node {
                        let h = self.hash_related(&b, qi, &issuer, position);
                        related_by_hash.entry(h).or_default().push(b);
                    }
                }
            }
        }

        let mut data = String::new();
        for (hash, related) in related_by_hash {
            data.push_str(&hash);
            let mut chosen_path = String::new();
            let mut chosen_issuer: Option<Issuer> = None;
            if related.len() > 8 {
                return Err(malformed("dataset too complex to canonicalize"));
            }
            for perm in permutations(&related) {
                let mut issuer_copy = issuer.clone();
                let mut path = String::new();
                let mut recursion = vec![];
                let mut skip = false;
                for r in &perm {
                    if let Some(c) = self.canonical.get(r) {
                        path.push_str(&format!("_:{c}"));
                    } else {
                        if issuer_copy.get(r).is_none() {
                            recursion.push(r.clone());
                        }
                        path.push_str(&format!("_:{}", issuer_copy.issue(r)));
                    }
                    if !chosen_path.is_empty() && path.len() >= chosen_path.len() && path > chosen_path {
                        skip = true;
                        break;
                    }
                }
                if skip {
                    continue;
                }
                for r in recursion {
                    let (h, next) = self.hash_n_degree(&r, issuer_copy.clone())?;
                    issuer_copy = next;
                    path.push_str(&format!("_:{}", issuer_copy.issue(&r)));
                    path.push_str(&format!("<{h}>"));
                    if !chosen_path.is_empty() && path.len() >= chosen_path.len() && path > chosen_path {
                        skip = true;
                        break;
                    }
                }
                if skip {
                    continue;
                }
                if chosen_path.is_empty() || path < chosen_path {
                    chosen_path = path;
                    chosen_issuer = Some(issuer_copy);
                }
            }
            data.push_str(&chosen_path);
            if let Some(i) = chosen_issuer {
                issuer = i;
            }
        }
        Ok((sha256_hex(&data), issuer))
    }
}

fn permutations(items: &[String]) -> Vec<Vec<String>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = vec![];
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut p in permutations(&rest) {
            p.insert(0, first.clone());
            out.push(p);
        }
    }
    out
}
