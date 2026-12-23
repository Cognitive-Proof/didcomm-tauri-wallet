//! Saves the wallet of an interop test as a fixture for `tests/saved_wallets.rs`, when OWT_SAVE_WALLETS names a folder.
//!
//! These are real wallets, with what Credo and the other services put in them, so that a later version can show it
//! still opens them. See `tests/fixtures/wallets/README.md`.

use std::path::PathBuf;

use owt_holder::{backup, Agent, Unlock};

/// Opens every saved wallet file. The wallets hold test data only.
pub const PASSPHRASE: &str = "saved wallet passphrase";

/// Writes `<name>.owtbackup`, its `<name>.recovery-key`, and `<name>.wallet.json` restored from it.
#[allow(dead_code)]
pub fn save(name: &str, agent: &Agent) {
    let Some(folder) = std::env::var_os("OWT_SAVE_WALLETS").map(PathBuf::from) else { return };
    let recovery_key = agent.set_up_backup(None).unwrap().display();
    let backup_file = folder.join(format!("{name}.owtbackup"));
    agent.export_backup(&backup_file).unwrap();
    std::fs::write(folder.join(format!("{name}.recovery-key")), format!("{recovery_key}\n")).unwrap();
    let wallet = folder.join(format!("{name}.wallet.json"));
    let _ = std::fs::remove_file(&wallet);
    backup::restore(&std::fs::read(&backup_file).unwrap(), &recovery_key, &wallet, &Unlock::passphrase(PASSPHRASE)).unwrap();
}
