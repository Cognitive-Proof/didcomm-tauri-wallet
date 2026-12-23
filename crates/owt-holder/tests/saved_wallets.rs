//! Wallet files and backups saved by earlier versions still open, and nothing in them is lost when they are saved again.
//!
//! The files are in `tests/fixtures/wallets`, whose README says how they were made. Add to them; don't regenerate them to
//! make this test pass: they stand for wallets people have.

#[path = "common/saved.rs"]
#[allow(dead_code)]
mod saved;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use owt_holder::vault::Vault;
use owt_holder::{backup, Agent, AgentConfig, CredentialFormat, Unlock};
use serde_json::Value;

/// Every kind of record a wallet keeps; between them the saved wallets hold all of these.
const SECTIONS: [&str; 18] = [
    "holder_keys", "credentials", "credential_exchanges", "proof_exchanges", "jsonld_contexts", "mediation", "dids", "connections",
    "invitations", "basic_messages", "long_forms", "openid_offers", "openid_requests", "trusted_certificates", "enrollments",
    "trust_frameworks", "signoffs", "grants",
];
const FORMATS: [CredentialFormat; 4] = [CredentialFormat::SdJwtVc, CredentialFormat::JsonLd, CredentialFormat::Mdoc, CredentialFormat::SdVc];

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wallets")
}

/// `<version>/<name>` of each saved wallet.
fn names() -> Vec<PathBuf> {
    let mut names = Vec::new();
    for version in std::fs::read_dir(folder()).unwrap().map(|e| e.unwrap().path()).filter(|p| p.is_dir()) {
        for file in std::fs::read_dir(&version).unwrap().map(|e| e.unwrap().path()) {
            if let Some(name) = file.file_name().unwrap().to_str().unwrap().strip_suffix(".wallet.json") {
                names.push(version.join(name));
            }
        }
    }
    assert!(!names.is_empty());
    names
}

fn with_extension(name: &Path, extension: &str) -> PathBuf {
    PathBuf::from(format!("{}.{extension}", name.display()))
}

fn contents(bytes: &[u8], unlock: &Unlock) -> Value {
    serde_json::from_slice(&Vault::open(bytes, unlock).unwrap().1).unwrap()
}

fn open(path: &Path, unlock: &Unlock) -> Agent {
    Agent::open(AgentConfig { data_file: Some(path.to_path_buf()), unlock: Some(unlock.clone()), ..Default::default() }).unwrap()
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// Everything in `old` is in `new`, unchanged. A later version may add fields.
fn assert_kept(old: &Value, new: &Value, at: &str) {
    match (old, new) {
        (Value::Object(old), Value::Object(new)) => {
            for (key, value) in old {
                let found = new.get(key).unwrap_or_else(|| panic!("{at}/{key} was lost"));
                assert_kept(value, found, &format!("{at}/{key}"));
            }
        }
        (Value::Array(old), Value::Array(new)) => {
            assert_eq!(old.len(), new.len(), "{at}");
            old.iter().zip(new).enumerate().for_each(|(i, (old, new))| assert_kept(old, new, &format!("{at}/{i}")));
        }
        // Not the values: they may be secrets
        _ => assert!(old == new, "{at} changed"),
    }
}

/// What the agent's API shows is what the file holds.
fn assert_shown(agent: &Agent, data: &Value, name: &Path) {
    let count = |section: &str| data[section].as_array().map_or(0, Vec::len);
    let shown = [
        ("connections", agent.connections().len()),
        ("credentials", agent.credentials().len()),
        ("basic_messages", agent.basic_messages(None).len()),
        ("invitations", agent.invitations().len()),
        ("credential_exchanges", agent.credential_exchanges().len()),
        ("proof_exchanges", agent.proof_exchanges().len()),
        ("enrollments", agent.enrollments().len()),
        ("trust_frameworks", agent.trust_frameworks().len()),
    ];
    for (section, n) in shown {
        assert_eq!(n, count(section), "{section} in {}", name.display());
    }
    assert_eq!(agent.mediation().is_some(), data["mediation"].is_object());
}

#[tokio::test]
async fn saved_wallets_open_and_keep_everything() {
    let temp = std::env::temp_dir().join(format!("owt-saved-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp).unwrap();
    let passphrase = Unlock::passphrase(saved::PASSPHRASE);
    let another = Unlock::passphrase("another passphrase");
    let mut sections = BTreeSet::new();
    let mut formats = Vec::new();
    for (i, name) in names().iter().enumerate() {
        let bytes = std::fs::read(with_extension(name, "wallet.json")).unwrap();
        let before = contents(&bytes, &passphrase);

        // On a copy: open it, and change the passphrase, which saves it again
        let copy = temp.join(format!("{i}.wallet.json"));
        std::fs::write(&copy, &bytes).unwrap();
        let agent = open(&copy, &passphrase);
        assert_shown(&agent, &before, name);
        sections.extend(before.as_object().unwrap().iter().filter(|(_, v)| !is_empty(v)).map(|(k, _)| k.clone()));
        formats.extend(agent.credentials().iter().map(|c| c.format));
        agent.add_unlock(&another).unwrap();
        drop(agent);
        assert_kept(&before, &contents(&std::fs::read(&copy).unwrap(), &another), &name.display().to_string());

        // The backup restores to the same wallet
        let recovery_key = std::fs::read_to_string(with_extension(name, "recovery-key")).unwrap();
        let restored = temp.join(format!("{i}.restored.json"));
        backup::restore(&std::fs::read(with_extension(name, "owtbackup")).unwrap(), recovery_key.trim(), &restored, &another).unwrap();
        assert_kept(&before, &contents(&std::fs::read(&restored).unwrap(), &another), &name.display().to_string());
        assert_shown(&open(&restored, &another), &before, name);
    }
    std::fs::remove_dir_all(&temp).unwrap();

    let missing: Vec<_> = SECTIONS.iter().filter(|s| !sections.contains(**s)).collect();
    assert!(missing.is_empty(), "no saved wallet has {missing:?}; they have {sections:?}");
    let missing: Vec<_> = FORMATS.iter().filter(|f| !formats.contains(f)).collect();
    assert!(missing.is_empty(), "no saved wallet has a credential of {missing:?}");
}
