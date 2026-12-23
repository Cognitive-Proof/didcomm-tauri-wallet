//! Backups and restoring them: the folder backup follows every change, a backup restores the whole wallet under a
//! new key, and a restored wallet keeps talking to its peers.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use owt_holder::{backup, Agent, AgentConfig, MemoryKeyStore, SlotKind, Unlock};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("owt-backup-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open(path: &Path, unlock: &Unlock) -> Agent {
    Agent::open(AgentConfig { data_file: Some(path.to_path_buf()), unlock: Some(unlock.clone()), ..Default::default() }).unwrap()
}

async fn wait_for(agent: &Agent, content: &str) {
    for _ in 0..100 {
        if agent.basic_messages(None).iter().any(|m| m.content == content) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no message {content:?}");
}

#[tokio::test]
async fn folder_backup_restores_a_working_wallet() {
    let dir = temp_dir("restore");
    let backups = dir.join("backups");
    std::fs::create_dir(&backups).unwrap();
    let keychain = Unlock::KeyStore(Arc::new(MemoryKeyStore::default()));

    // A wallet with a peer, backed up to a folder
    let wallet = open(&dir.join("laptop.owt"), &keychain);
    wallet.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let recovery_key = wallet.set_up_backup(Some(backups.clone())).unwrap().display();
    let status = wallet.backup_status().unwrap();
    let file = status.file.clone().unwrap();
    assert!(file.exists() && file.extension().unwrap() == backup::EXTENSION);
    assert!(status.last_backup_at.is_some() && status.error.is_none());

    let peer = Agent::open(AgentConfig::default()).unwrap();
    peer.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let invitation = wallet.create_invitation(Some("laptop"), None, false).await.unwrap();
    let peer_connection = peer.accept_invitation(&invitation.url).await.unwrap();
    peer.send_basic_message(&peer_connection.id, "before the backup").await.unwrap();
    wait_for(&wallet, "before the backup").await;

    // The folder's backup followed: it is encrypted and holds the conversation
    let bytes = std::fs::read(&file).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("before the backup"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let dids: Vec<String> = wallet.connections().iter().map(|c| c.our_did.clone()).collect();
    drop(wallet); // the laptop is gone

    // On a new machine: wrong keys are refused, the right one restores, typed loosely
    let restored_path = dir.join("new-machine.owt");
    let passphrase = Unlock::passphrase("new machine passphrase");
    let wrong = backup::restore(&bytes, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", &restored_path, &passphrase).unwrap_err();
    assert_eq!(wrong.to_string(), "cannot unlock the wallet: the recovery key does not open this backup");
    assert!(backup::restore(&bytes, "not a key", &restored_path, &passphrase).is_err());
    assert!(backup::restore(b"{}", &recovery_key, &restored_path, &passphrase).is_err());
    assert!(!restored_path.exists());
    backup::restore(&bytes, &recovery_key.to_lowercase().replace('-', " "), &restored_path, &passphrase).unwrap();
    assert!(backup::restore(&bytes, &recovery_key, &restored_path, &passphrase).is_err(), "won't overwrite a wallet");

    // A new wallet key: the backup's recovery key doesn't open the restored file
    let restored_bytes = std::fs::read(&restored_path).unwrap();
    assert!(backup::restore(&restored_bytes, &recovery_key, &dir.join("again.owt"), &passphrase).is_err());

    let restored = open(&restored_path, &passphrase);
    assert_eq!(restored.unlock_methods(), vec![SlotKind::Passphrase]);
    assert_eq!(restored.connections().iter().map(|c| c.our_did.clone()).collect::<Vec<_>>(), dids);
    assert_eq!(restored.basic_messages(None)[0].content, "before the backup");
    assert_eq!(restored.backup_status().unwrap().file.unwrap(), file, "backups carry on to the same folder");

    // The peer reaches the restored wallet on the same DIDs, and it answers
    restored.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let theirs = restored.connections()[0].clone();
    restored.send_basic_message(&theirs.id, "restored").await.unwrap();
    wait_for(&peer, "restored").await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn export_folder_and_turning_off() {
    let dir = temp_dir("export");
    let wallet = Agent::open(AgentConfig::default()).unwrap();
    assert!(wallet.backup_status().is_none());
    assert!(wallet.export_backup(&dir.join("x.owtbackup")).is_err(), "not set up");
    assert!(wallet.set_up_backup(Some(dir.join("missing"))).is_err());

    let first = wallet.set_up_backup(None).unwrap().display();
    assert!(wallet.backup_status().unwrap().file.is_none());
    let export = dir.join("export.owtbackup");
    wallet.export_backup(&export).unwrap();
    wallet.create_invitation(None, None, true).await.unwrap();

    // A new recovery key: new backups need it, the old export still opens with the old one
    let second = wallet.set_up_backup(None).unwrap().display();
    assert_ne!(first, second);
    let newer = dir.join("newer.owtbackup");
    wallet.export_backup(&newer).unwrap();
    let unlock = Unlock::passphrase("restored passphrase");
    backup::restore(&std::fs::read(&export).unwrap(), &first, &dir.join("a.owt"), &unlock).unwrap();
    assert!(backup::restore(&std::fs::read(&newer).unwrap(), &first, &dir.join("b.owt"), &unlock).is_err());
    backup::restore(&std::fs::read(&newer).unwrap(), &second, &dir.join("b.owt"), &unlock).unwrap();
    assert_eq!(open(&dir.join("a.owt"), &unlock).connections().len(), 0);
    assert_eq!(open(&dir.join("b.owt"), &unlock).invitations().len(), 1, "the newer backup has the invitation");

    // A folder that goes away doesn't stop the wallet; the status says so
    let folder = dir.join("drive");
    std::fs::create_dir(&folder).unwrap();
    wallet.set_backup_folder(Some(folder.clone())).unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    wallet.create_invitation(None, None, false).await.unwrap();
    assert!(wallet.backup_status().unwrap().error.is_some());

    wallet.turn_off_backup().unwrap();
    assert!(wallet.backup_status().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}
