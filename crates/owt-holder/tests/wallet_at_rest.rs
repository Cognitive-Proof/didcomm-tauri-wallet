//! The wallet file at rest: encrypted, reopened from a key store or a passphrase, old plaintext wallets converted.

use std::path::PathBuf;
use std::sync::Arc;

use owt_holder::vault::Vault;
use owt_holder::{Agent, AgentConfig, KeyStore, MemoryKeyStore, SlotKind, Unlock};

fn temp_wallet(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("owt-at-rest-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn open(path: &std::path::Path, unlock: &Unlock) -> owt_holder::Result<Agent> {
    Agent::open(AgentConfig { data_file: Some(path.to_path_buf()), unlock: Some(unlock.clone()), ..Default::default() })
}

/// The secret parts of the wallet's JSON: every `secret`-ish string value, and the DIDs.
fn secrets(json: &serde_json::Value, out: &mut Vec<String>) {
    match json {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                match value {
                    serde_json::Value::String(s) if matches!(key.as_str(), "secret" | "did" | "short_did") => out.push(s.clone()),
                    _ => secrets(value, out),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| secrets(v, out)),
        _ => {}
    }
}

#[tokio::test]
async fn keychain_wallet_is_encrypted_and_reopens() {
    let path = temp_wallet("wallet.owt.json");
    let keys = Arc::new(MemoryKeyStore::default());
    let unlock = Unlock::KeyStore(keys.clone());

    let agent = open(&path, &unlock).unwrap();
    let invitation = agent.create_invitation(Some("at rest"), None, true).await.unwrap();
    assert_eq!(agent.unlock_methods(), vec![SlotKind::Keychain]);
    assert!(!agent.migrated_from_plaintext());
    drop(agent);

    let file = std::fs::read(&path).unwrap();
    let text = String::from_utf8_lossy(&file);
    assert!(text.contains("\"owt_wallet\": 1"));
    assert!(!text.contains(&invitation.did), "the DID is in the file in the clear");
    assert!(!text.contains("at rest"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let agent = open(&path, &unlock).unwrap();
    assert_eq!(agent.invitations()[0].did, invitation.did);

    // Another machine (an empty keychain) can't open it, and nor can a passphrase it doesn't have
    let err = open(&path, &Unlock::KeyStore(Arc::new(MemoryKeyStore::default()))).err().unwrap();
    assert!(err.to_string().contains("the keychain has no key"), "{err}");
    let err = open(&path, &Unlock::passphrase("guess")).err().unwrap();
    assert!(err.to_string().contains("has no passphrase"), "{err}");
}

#[tokio::test]
async fn passphrase_stands_in_for_a_lost_keychain() {
    let path = temp_wallet("wallet.owt.json");
    let keys = Arc::new(MemoryKeyStore::default());
    let keychain = Unlock::KeyStore(keys.clone());

    let agent = open(&path, &keychain).unwrap();
    let invitation = agent.create_invitation(None, None, false).await.unwrap();
    agent.add_unlock(&Unlock::passphrase("a long passphrase")).unwrap();
    assert_eq!(agent.unlock_methods(), vec![SlotKind::Keychain, SlotKind::Passphrase]);
    drop(agent);

    // The keychain entry is gone (a new machine): the passphrase still opens the wallet
    let wallet_id = serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    keys.delete(&wallet_id).unwrap();
    assert!(open(&path, &keychain).is_err());
    let err = open(&path, &Unlock::passphrase("a wrong passphrase")).err().unwrap();
    assert_eq!(err.to_string(), "cannot unlock the wallet: wrong passphrase");
    let agent = open(&path, &Unlock::passphrase("a long passphrase")).unwrap();
    assert_eq!(agent.invitations()[0].did, invitation.did);

    // Put it back in this machine's keychain, change the passphrase, then drop the passphrase altogether
    agent.add_unlock(&keychain).unwrap();
    agent.add_unlock(&Unlock::passphrase("another passphrase")).unwrap();
    drop(agent);
    assert!(open(&path, &Unlock::passphrase("a long passphrase")).is_err());
    let agent = open(&path, &Unlock::passphrase("another passphrase")).unwrap();
    agent.remove_unlock(SlotKind::Passphrase).unwrap();
    // the last way in stays
    assert!(agent.remove_unlock(SlotKind::Keychain).is_err());
    drop(agent);
    assert!(open(&path, &Unlock::passphrase("another passphrase")).is_err());
    assert!(open(&path, &keychain).is_ok());
}

#[tokio::test]
async fn plaintext_wallet_is_encrypted_on_open() {
    // A wallet as earlier versions saved it: its JSON in the clear
    let source = temp_wallet("source.owt.json");
    let keys = Unlock::KeyStore(Arc::new(MemoryKeyStore::default()));
    let agent = open(&source, &keys).unwrap();
    let invitation = agent.create_invitation(Some("old wallet"), None, true).await.unwrap();
    drop(agent);
    let (_, json) = Vault::open(&std::fs::read(&source).unwrap(), &keys).unwrap();
    let mut secret_values = Vec::new();
    secrets(&serde_json::from_slice(&json).unwrap(), &mut secret_values);
    assert!(secret_values.len() >= 4, "{secret_values:?}");

    let path = temp_wallet("wallet.owt.json");
    std::fs::write(&path, &json[..]).unwrap();

    let agent = open(&path, &Unlock::passphrase("a long passphrase")).unwrap();
    assert!(agent.migrated_from_plaintext());
    assert_eq!(agent.unlock_methods(), vec![SlotKind::Passphrase]);
    assert_eq!(agent.invitations()[0].did, invitation.did);
    drop(agent);

    let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    for secret in &secret_values {
        assert!(!text.contains(secret.as_str()), "{secret} is still in the file");
    }
    assert!(!std::path::Path::new(&path.with_extension("tmp")).exists());
    let agent = open(&path, &Unlock::passphrase("a long passphrase")).unwrap();
    assert!(!agent.migrated_from_plaintext());
}

#[tokio::test]
async fn a_new_wallet_is_saved_at_once() {
    let path = temp_wallet("wallet.owt.json");
    let ours = Unlock::passphrase("a long passphrase");
    drop(open(&path, &ours).unwrap());
    assert!(open(&path, &Unlock::passphrase("another passphrase")).is_err(), "it is the wallet that was made, not a new one");
    let agent = open(&path, &ours).unwrap();
    assert!(!agent.migrated_from_plaintext());

    // Where it can't be saved, there is no wallet to go on with
    assert!(open(&path.with_file_name("missing").join("wallet.owt.json"), &ours).is_err());
}

#[tokio::test]
async fn memory_wallet_has_no_file_to_lock() {
    let agent = Agent::open(AgentConfig::default()).unwrap();
    assert!(agent.unlock_methods().is_empty());
    assert!(agent.add_unlock(&Unlock::passphrase("x")).is_err());
}
