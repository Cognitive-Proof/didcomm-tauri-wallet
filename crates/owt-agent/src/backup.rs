//! Backups of the wallet, and restoring one on a new machine.
//!
//! A backup is the whole wallet (keys, connections, credentials, mediator) in the wallet file format of
//! [`crate::vault`], with one passphrase slot opened by a **recovery key**: 160 random bits, shown once as 32
//! Crockford base32 characters in groups of four. Unlike a chosen passphrase it resists guessing even though a
//! backup file can be attacked offline.
//!
//! Setting up backups makes the backup vault (its own random key, wrapped with Argon2id under the recovery key) and
//! keeps it inside the encrypted wallet, so the wallet re-seals a fresh backup into the backup folder on every
//! change without asking for the recovery key. Restoring opens a backup with the recovery key and writes a new
//! wallet file with a new key, opened by the keychain or a passphrase as on any new wallet.
//!
//! A restored wallet has the same DIDs, so its mediator still knows it. Run one copy at a time: two copies of a
//! wallet pick up from the same mediator and each gets only some of the messages.

use std::path::{Path, PathBuf};

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use owt_didcomm::message::now_seconds;

use crate::agent::Agent;
use crate::error::{AgentError, Result};
use crate::store::{write_private, Store, WalletData};
use crate::vault::{is_encrypted, SavedVault, Unlock, Vault};

/// The extension of backup files.
pub const EXTENSION: &str = "owtbackup";

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const KEY_CHARS: usize = 32;

/// A recovery key, as shown to the user: `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
pub struct RecoveryKey(Zeroizing<String>);

impl RecoveryKey {
    fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 20]);
        OsRng.fill_bytes(bytes.as_mut());
        let mut chars = Zeroizing::new(String::with_capacity(KEY_CHARS));
        // 160 bits, 5 at a time
        let mut acc: u64 = 0;
        let mut bits = 0;
        for byte in bytes.iter() {
            acc = (acc << 8) | u64::from(*byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                chars.push(CROCKFORD[((acc >> bits) & 31) as usize] as char);
            }
        }
        Self(chars)
    }

    /// The key in groups of four, to write down.
    pub fn display(&self) -> String {
        self.0.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")
    }

    fn unlock(&self) -> Unlock {
        Unlock::Passphrase(Zeroizing::new(self.0.to_string()))
    }

    /// A recovery key as typed: case, spaces and dashes don't matter, nor O for 0 or I and L for 1.
    pub fn parse(typed: &str) -> Result<Self> {
        let mut chars = Zeroizing::new(String::with_capacity(KEY_CHARS));
        for c in typed.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            if !CROCKFORD.contains(&(c as u8)) || !c.is_ascii() {
                return Err(AgentError::Unlock(format!("'{c}' is not in a recovery key")));
            }
            chars.push(c);
        }
        if chars.len() != KEY_CHARS {
            return Err(AgentError::Unlock(format!(
                "a recovery key has {KEY_CHARS} letters and digits; this has {}",
                chars.len()
            )));
        }
        Ok(Self(chars))
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

/// Backups, as the wallet keeps them (inside the encrypted wallet).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupSettings {
    /// The backup vault: its key, and its slot wrapped under the recovery key.
    pub vault: SavedVault,
    /// Where the wallet keeps an up-to-date backup, if anywhere.
    #[serde(default)]
    pub folder: Option<PathBuf>,
    pub created_at: u64,
}

impl BackupSettings {
    /// The backup file's name in the folder: stable for this recovery key.
    pub fn file_name(&self) -> String {
        format!("open-wallet-{}.{EXTENSION}", &self.vault.id()[..8])
    }

    pub fn seal(&self, data: &WalletData) -> Result<Vec<u8>> {
        let json = Zeroizing::new(serde_json::to_vec(data).map_err(|e| AgentError::Storage(e.to_string()))?);
        Vault::from_saved(&self.vault)?.seal(&json)
    }
}

/// What the app shows about backups.
#[derive(Clone, Debug, Serialize)]
pub struct BackupStatus {
    pub folder: Option<PathBuf>,
    /// The backup file in the folder.
    pub file: Option<PathBuf>,
    pub created_at: u64,
    /// When this run of the wallet last wrote the folder's backup.
    pub last_backup_at: Option<u64>,
    /// Why the last write to the folder failed, if it did.
    pub error: Option<String>,
}

impl Agent {
    /// Sets up backups with a new recovery key, which is returned to be written down: it is never shown again.
    /// With `folder`, an up-to-date backup is kept there from now on. Doing it again replaces the recovery key for
    /// new backups; backups made before still open with the old one.
    pub fn set_up_backup(&self, folder: Option<PathBuf>) -> Result<RecoveryKey> {
        if let Some(folder) = &folder {
            check_folder(folder)?;
        }
        let key = RecoveryKey::generate();
        let vault = Vault::create(&key.unlock())?;
        let mut store = self.store();
        store.data.backup = Some(BackupSettings { vault: vault.save_key(), folder, created_at: now_seconds() });
        store.save()?;
        Ok(key)
    }

    /// Keep an up-to-date backup in `folder` (writing one now), or stop with None. Files already there stay.
    pub fn set_backup_folder(&self, folder: Option<PathBuf>) -> Result<()> {
        if let Some(folder) = &folder {
            check_folder(folder)?;
        }
        let mut store = self.store();
        let settings = store.data.backup.as_mut().ok_or_else(|| AgentError::NotFound("backups are not set up".into()))?;
        settings.folder = folder;
        store.save()?;
        match store.backup_error() {
            Some(error) => Err(AgentError::Storage(error)),
            None => Ok(()),
        }
    }

    /// Writes a backup to `path` now (a file to keep elsewhere, or to move to another machine).
    pub fn export_backup(&self, path: &Path) -> Result<()> {
        let store = self.store();
        let settings = store.data.backup.as_ref().ok_or_else(|| AgentError::NotFound("backups are not set up".into()))?;
        write_private(path, &settings.seal(&store.data)?)
    }

    /// Stops backing up: forgets the backup key. Backup files already written still open with their recovery key.
    pub fn turn_off_backup(&self) -> Result<()> {
        let mut store = self.store();
        store.data.backup = None;
        store.save()
    }

    pub fn backup_status(&self) -> Option<BackupStatus> {
        let store = self.store();
        let settings = store.data.backup.as_ref()?;
        Some(BackupStatus {
            folder: settings.folder.clone(),
            file: settings.folder.as_ref().map(|f| f.join(settings.file_name())),
            created_at: settings.created_at,
            last_backup_at: store.last_backup_at(),
            error: store.backup_error(),
        })
    }
}

fn check_folder(folder: &Path) -> Result<()> {
    if !folder.is_dir() {
        return Err(AgentError::Storage(format!("{} is not a folder", folder.display())));
    }
    Ok(())
}

/// Restores the backup `backup` (its bytes) with `recovery_key` as a new wallet file at `path`, opened by `unlock`.
/// The new file has a new wallet key; open it with [`Agent::open`] as usual.
pub fn restore(backup: &[u8], recovery_key: &str, path: &Path, unlock: &Unlock) -> Result<()> {
    if path.exists() {
        return Err(AgentError::Storage(format!(
            "there is already a wallet at {}; restore to a new file",
            path.display()
        )));
    }
    if !is_encrypted(backup) {
        return Err(AgentError::Storage("this is not an Open Wallet backup".into()));
    }
    let key = RecoveryKey::parse(recovery_key)?;
    let (_, json) = Vault::open(backup, &key.unlock()).map_err(|e| match e {
        AgentError::Unlock(_) => AgentError::Unlock("the recovery key does not open this backup".into()),
        other => other,
    })?;
    let data: WalletData = serde_json::from_slice(&json).map_err(|e| AgentError::Storage(e.to_string()))?;
    Store::create(path, unlock, data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_keys_parse_as_typed() {
        let key = RecoveryKey::generate();
        let shown = key.display();
        assert_eq!(shown.len(), 39);
        assert_eq!(shown.matches('-').count(), 7);
        let typed = shown.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        assert_eq!(*RecoveryKey::parse(&typed).unwrap().0, *key.0);
        assert!(RecoveryKey::parse(&shown[..30]).is_err());
        assert!(RecoveryKey::parse(&shown.replace(&shown[..1], "U")).is_err());
    }

    #[test]
    fn keys_differ() {
        assert_ne!(*RecoveryKey::generate().0, *RecoveryKey::generate().0);
    }
}
