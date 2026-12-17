//! Canonical N-Quads from this crate against jsonld.js (what Credo signs with), over `jsonld_fixtures.json`.
//! Needs Node.js and `interop/credo/node_modules` (`npm install` there); skipped without them.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use owt_vc::jsonld::{canonize, StaticLoader};
use serde_json::Value;

#[test]
fn canonical_nquads_match_jsonld_js() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../interop/credo");
    if !root.join("node_modules/jsonld").exists() {
        eprintln!("skipped: run `npm install` in interop/credo");
        return;
    }
    let fixtures = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/jsonld_fixtures.json")).unwrap();
    let documents: Vec<Value> = serde_json::from_str(&fixtures).unwrap();

    let mut node = Command::new("node")
        .arg("src/canonize.mjs")
        .current_dir(&root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node");
    node.stdin.take().unwrap().write_all(fixtures.as_bytes()).unwrap();
    let output = node.wait_with_output().unwrap();
    assert!(output.status.success());
    let expected: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();

    let loader = StaticLoader::bundled();
    let mut failures = vec![];
    for (i, (document, expected)) in documents.iter().zip(&expected).enumerate() {
        let ours = canonize(document, &loader);
        match (expected.get("nquads").and_then(Value::as_str), &ours) {
            (Some(theirs), Ok(ours)) if theirs == ours => {}
            (None, Err(_)) => {}
            (theirs, ours) => failures.push(format!(
                "document {i}:\n  jsonld.js: {}\n  ours: {}",
                theirs.map(str::to_string).unwrap_or_else(|| expected["error"].to_string()),
                match ours {
                    Ok(n) => n.clone(),
                    Err(e) => format!("error {e}"),
                }
            )),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
