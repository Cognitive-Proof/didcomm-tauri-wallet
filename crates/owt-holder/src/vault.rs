//! The wallet file at rest: encrypted with a random wallet key, which the OS keychain or a passphrase unlocks.
//!
//! ```json
//! { "owt_wallet": 1, "id": "<uuid>", "cipher": "XChaCha20-Poly1305", "nonce": "<b64>",
//!   "slots": [ { "type": "keychain", "service": "org.openwallet.owt" },
//!              { "type": "passphrase", "kdf": "argon2id", "m_kib": 65536, "t": 3, "p": 1,
//!                "salt": "<b64>", "nonce": "<b64>", "wrapped_key": "<b64>" } ],
//!   "ciphertext": "<b64>" }
//! ```
//!
//! The ciphertext is the wallet's JSON, sealed with the wallet key and the wallet id as associated data, under a
//! fresh nonce on every save. Each slot is a way to get the wallet key: from the keychain entry named by the wallet
//! id, or by unwrapping `wrapped_key` with a key derived from a passphrase. A wallet can have both, so a passphrase
//! can stand in for a lost keychain (a new machine, a restored backup).
//!
//! Everything is encrypted, not only private keys: connections, messages and credentials are personal data too.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{AgentError, Result};

pub const FORMAT_VERSION: u32 = 1;
pub const CIPHER: &str = "XChaCha20-Poly1305";
/// The keychain service our entries go under (the account is the wallet id).
pub const KEYCHAIN_SERVICE: &str = "org.openwallet.owt";

type WalletKey = Zeroizing<[u8; 32]>;

/// Where wallet keys are kept: the OS keychain, or anything the app supplies (a mobile keystore, Stronghold, a test).
pub trait KeyStore: Send + Sync {
    /// The key stored for `wallet_id`, or None when there is none.
    fn load(&self, wallet_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn store(&self, wallet_id: &str, key: &[u8]) -> Result<()>;
    /// Removes the key for `wallet_id`; no error when there is none.
    fn delete(&self, wallet_id: &str) -> Result<()>;
    /// The service name recorded in the wallet file, so the slot says where to look.
    fn service(&self) -> String;
}

/// The OS keychain: macOS / iOS Keychain, Windows Credential Manager, the Secret Service on Linux.
pub struct OsKeychain {
    service: String,
}

impl OsKeychain {
    pub fn new() -> Self {
        Self::with_service(KEYCHAIN_SERVICE)
    }
    pub fn with_service(service: &str) -> Self {
        Self { service: service.to_string() }
    }
    fn entry(&self, wallet_id: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(&self.service, wallet_id).map_err(keychain_error)
    }
}

impl Default for OsKeychain {
    fn default() -> Self {
        Self::new()
    }
}

fn keychain_error(e: keyring::Error) -> AgentError {
    AgentError::Unlock(format!("OS keychain: {e}"))
}

impl KeyStore for OsKeychain {
    fn load(&self, wallet_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self.entry(wallet_id)?.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(keychain_error(e)),
        }
    }
    fn store(&self, wallet_id: &str, key: &[u8]) -> Result<()> {
        self.entry(wallet_id)?.set_secret(key).map_err(keychain_error)
    }
    fn delete(&self, wallet_id: &str) -> Result<()> {
        match self.entry(wallet_id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keychain_error(e)),
        }
    }
    fn service(&self) -> String {
        self.service.clone()
    }
}

/// Keys kept in memory: for tests, and for apps that hold the key elsewhere and hand it over at startup.
#[derive(Default, Clone)]
pub struct MemoryKeyStore {
    keys: Arc<Mutex<HashMap<String, Zeroizing<Vec<u8>>>>>,
}

impl KeyStore for MemoryKeyStore {
    fn load(&self, wallet_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.keys.lock().unwrap().get(wallet_id).cloned())
    }
    fn store(&self, wallet_id: &str, key: &[u8]) -> Result<()> {
        self.keys.lock().unwrap().insert(wallet_id.to_string(), Zeroizing::new(key.to_vec()));
        Ok(())
    }
    fn delete(&self, wallet_id: &str) -> Result<()> {
        self.keys.lock().unwrap().remove(wallet_id);
        Ok(())
    }
    fn service(&self) -> String {
        "memory".into()
    }
}

/// How to open (or create) a wallet file.
#[derive(Clone)]
pub enum Unlock {
    /// The wallet key is in a key store, under the wallet's id.
    KeyStore(Arc<dyn KeyStore>),
    /// The wallet key is wrapped with a key derived from this passphrase.
    Passphrase(Zeroizing<String>),
}

impl Unlock {
    pub fn os_keychain() -> Self {
        Self::KeyStore(Arc::new(OsKeychain::new()))
    }
    pub fn passphrase(passphrase: impl Into<String>) -> Self {
        Self::Passphrase(Zeroizing::new(passphrase.into()))
    }
}

impl std::fmt::Debug for Unlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyStore(store) => write!(f, "Unlock::KeyStore({})", store.service()),
            Self::Passphrase(_) => f.write_str("Unlock::Passphrase(..)"),
        }
    }
}

/// Argon2id cost: 64 MiB, 3 passes (above OWASP's minimum of 19 MiB, 2 passes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { m_kib: 64 * 1024, t: 3, p: 1 }
    }
}

/// One way to get the wallet key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Slot {
    Keychain {
        service: String,
    },
    Passphrase {
        kdf: String,
        #[serde(flatten)]
        params: KdfParams,
        salt: String,
        nonce: String,
        wrapped_key: String,
    },
}

impl Slot {
    pub fn kind(&self) -> SlotKind {
        match self {
            Self::Keychain { .. } => SlotKind::Keychain,
            Self::Passphrase { .. } => SlotKind::Passphrase,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlotKind {
    Keychain,
    Passphrase,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    owt_wallet: u32,
    id: String,
    cipher: String,
    nonce: String,
    slots: Vec<Slot>,
    ciphertext: String,
}

/// Whether a wallet file's bytes are an encrypted wallet (as opposed to the plaintext JSON of earlier versions).
pub fn is_encrypted(bytes: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Probe {
        owt_wallet: u32,
    }
    serde_json::from_slice::<Probe>(bytes).is_ok_and(|p| p.owt_wallet > 0)
}

/// An unlocked wallet key, with the slots that open it.
pub struct Vault {
    id: String,
    key: WalletKey,
    slots: Vec<Slot>,
    kdf: KdfParams,
}

impl Vault {
    /// A new wallet key, reachable through `unlock`.
    pub fn create(unlock: &Unlock) -> Result<Self> {
        Self::create_with(unlock, KdfParams::default())
    }

    pub fn create_with(unlock: &Unlock, kdf: KdfParams) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut());
        let mut vault = Self { id: uuid::Uuid::new_v4().to_string(), key, slots: Vec::new(), kdf };
        vault.add_slot(unlock)?;
        Ok(vault)
    }

    /// Opens an encrypted wallet file: the vault and the wallet's JSON.
    pub fn open(bytes: &[u8], unlock: &Unlock) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        let envelope: Envelope = serde_json::from_slice(bytes).map_err(|e| AgentError::Storage(e.to_string()))?;
        if envelope.owt_wallet != FORMAT_VERSION || envelope.cipher != CIPHER {
            return Err(AgentError::Storage(format!(
                "wallet format {} with {} is not supported",
                envelope.owt_wallet, envelope.cipher
            )));
        }
        let key = unwrap_key(&envelope, unlock)?;
        let plaintext = Zeroizing::new(
            XChaCha20Poly1305::new(key.as_ref().into())
                .decrypt(
                    XNonce::from_slice(&decode(&envelope.nonce, 24)?),
                    Payload { msg: &B64.decode(&envelope.ciphertext).map_err(storage)?, aad: aad(&envelope.id).as_bytes() },
                )
                .map_err(|_| AgentError::Storage("the wallet file is damaged or was changed".into()))?,
        );
        let kdf = envelope
            .slots
            .iter()
            .find_map(|s| match s {
                Slot::Passphrase { params, .. } => Some(*params),
                _ => None,
            })
            .unwrap_or_default();
        Ok((Self { id: envelope.id, key, slots: envelope.slots, kdf }, plaintext))
    }

    /// The encrypted wallet file for the wallet's JSON.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = XChaCha20Poly1305::new(self.key.as_ref().into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: aad(&self.id).as_bytes() })
            .map_err(|e| AgentError::Storage(e.to_string()))?;
        let envelope = Envelope {
            owt_wallet: FORMAT_VERSION,
            id: self.id.clone(),
            cipher: CIPHER.into(),
            nonce: B64.encode(nonce),
            slots: self.slots.clone(),
            ciphertext: B64.encode(ciphertext),
        };
        serde_json::to_vec_pretty(&envelope).map_err(|e| AgentError::Storage(e.to_string()))
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// The keychain service of the keychain slot, if the wallet has one.
    pub fn keychain_service(&self) -> Option<String> {
        self.slots.iter().find_map(|s| match s {
            Slot::Keychain { service } => Some(service.clone()),
            _ => None,
        })
    }

    pub fn slots(&self) -> Vec<SlotKind> {
        self.slots.iter().map(Slot::kind).collect()
    }

    /// Makes the wallet key reachable through `unlock` too, replacing a slot of the same kind (so this also changes
    /// the passphrase). Save the wallet afterwards: the slots are in the file.
    pub fn add_slot(&mut self, unlock: &Unlock) -> Result<()> {
        let slot = match unlock {
            Unlock::KeyStore(store) => {
                store.store(&self.id, self.key.as_ref())?;
                Slot::Keychain { service: store.service() }
            }
            Unlock::Passphrase(passphrase) => {
                let mut salt = [0u8; 16];
                let mut nonce = [0u8; 24];
                OsRng.fill_bytes(&mut salt);
                OsRng.fill_bytes(&mut nonce);
                let kek = derive(passphrase, &salt, self.kdf)?;
                let wrapped = XChaCha20Poly1305::new(kek.as_ref().into())
                    .encrypt(XNonce::from_slice(&nonce), Payload { msg: self.key.as_ref(), aad: aad(&self.id).as_bytes() })
                    .map_err(|e| AgentError::Storage(e.to_string()))?;
                Slot::Passphrase {
                    kdf: "argon2id".into(),
                    params: self.kdf,
                    salt: B64.encode(salt),
                    nonce: B64.encode(nonce),
                    wrapped_key: B64.encode(wrapped),
                }
            }
        };
        let kind = slot.kind();
        self.slots.retain(|s| s.kind() != kind);
        self.slots.push(slot);
        Ok(())
    }

    /// Stops `kind` from opening the wallet (and deletes the key from the key store). The last slot can't go: the
    /// wallet could never be opened again. Save the wallet afterwards.
    pub fn remove_slot(&mut self, kind: SlotKind, key_store: Option<&dyn KeyStore>) -> Result<()> {
        if !self.slots.iter().any(|s| s.kind() == kind) {
            return Err(AgentError::NotFound(format!("{kind:?} unlock")));
        }
        if self.slots.len() == 1 {
            return Err(AgentError::Unlock("that is the only way to open this wallet; add another first".into()));
        }
        if kind == SlotKind::Keychain {
            if let Some(store) = key_store {
                store.delete(&self.id)?;
            }
        }
        self.slots.retain(|s| s.kind() != kind);
        Ok(())
    }
}

/// A vault's key and slots, to keep inside another encrypted file (the wallet keeps its backup vault this way, so it
/// can seal backups without the recovery key).
#[derive(Clone, Serialize, Deserialize)]
pub struct SavedVault {
    id: String,
    key: String,
    slots: Vec<Slot>,
    kdf: KdfParams,
}

impl std::fmt::Debug for SavedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SavedVault({})", self.id)
    }
}

impl Vault {
    pub fn save_key(&self) -> SavedVault {
        SavedVault { id: self.id.clone(), key: B64.encode(self.key.as_ref()), slots: self.slots.clone(), kdf: self.kdf }
    }

    pub fn from_saved(saved: &SavedVault) -> Result<Self> {
        let bytes = Zeroizing::new(decode(&saved.key, 32)?);
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bytes);
        Ok(Self { id: saved.id.clone(), key, slots: saved.slots.clone(), kdf: saved.kdf })
    }
}

impl SavedVault {
    pub fn id(&self) -> &str {
        &self.id
    }
}

fn aad(id: &str) -> String {
    format!("owt-wallet/{FORMAT_VERSION}/{id}")
}

fn storage(e: impl std::fmt::Display) -> AgentError {
    AgentError::Storage(e.to_string())
}

fn decode(b64: &str, len: usize) -> Result<Vec<u8>> {
    let bytes = B64.decode(b64).map_err(storage)?;
    if bytes.len() != len {
        return Err(AgentError::Storage(format!("expected {len} bytes, found {}", bytes.len())));
    }
    Ok(bytes)
}

fn derive(passphrase: &str, salt: &[u8], params: KdfParams) -> Result<WalletKey> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(storage)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(storage)?;
    Ok(key)
}

fn wallet_key(bytes: &[u8]) -> Result<WalletKey> {
    let key: [u8; 32] = bytes.try_into().map_err(|_| AgentError::Unlock("the stored wallet key is not 32 bytes".into()))?;
    Ok(Zeroizing::new(key))
}

fn unwrap_key(envelope: &Envelope, unlock: &Unlock) -> Result<WalletKey> {
    match unlock {
        Unlock::KeyStore(store) => {
            if !envelope.slots.iter().any(|s| s.kind() == SlotKind::Keychain) {
                return Err(AgentError::Unlock("this wallet is not kept in the keychain; open it with its passphrase".into()));
            }
            let key = store.load(&envelope.id)?.ok_or_else(|| {
                AgentError::Unlock(format!(
                    "the keychain has no key for wallet {}; open it with its passphrase, if it has one",
                    envelope.id
                ))
            })?;
            wallet_key(&key)
        }
        Unlock::Passphrase(passphrase) => {
            let Some(Slot::Passphrase { kdf, params, salt, nonce, wrapped_key }) =
                envelope.slots.iter().find(|s| s.kind() == SlotKind::Passphrase)
            else {
                return Err(AgentError::Unlock("this wallet has no passphrase; open it from the keychain".into()));
            };
            if kdf != "argon2id" {
                return Err(AgentError::Storage(format!("key derivation {kdf} is not supported")));
            }
            let kek = derive(passphrase, &B64.decode(salt).map_err(storage)?, *params)?;
            let key = Zeroizing::new(
                XChaCha20Poly1305::new(kek.as_ref().into())
                    .decrypt(
                        XNonce::from_slice(&decode(nonce, 24)?),
                        Payload { msg: &B64.decode(wrapped_key).map_err(storage)?, aad: aad(&envelope.id).as_bytes() },
                    )
                    .map_err(|_| AgentError::Unlock("wrong passphrase".into()))?,
            );
            wallet_key(&key)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };

    fn keystore() -> (Arc<MemoryKeyStore>, Unlock) {
        let store = Arc::new(MemoryKeyStore::default());
        (store.clone(), Unlock::KeyStore(store))
    }

    #[test]
    fn keychain_round_trip() {
        let (store, unlock) = keystore();
        let vault = Vault::create_with(&unlock, FAST).unwrap();
        let file = vault.seal(br#"{"secret":"did:peer:4 keys"}"#).unwrap();
        assert!(is_encrypted(&file));
        assert!(!String::from_utf8_lossy(&file).contains("did:peer"));
        assert_eq!(store.load(vault.id()).unwrap().unwrap().len(), 32);

        let (opened, json) = Vault::open(&file, &unlock).unwrap();
        assert_eq!(&json[..], br#"{"secret":"did:peer:4 keys"}"#);
        assert_eq!(opened.id(), vault.id());
        // a fresh nonce every save
        assert_ne!(vault.seal(b"x").unwrap(), vault.seal(b"x").unwrap());
    }

    #[test]
    fn passphrase_round_trip_and_wrong_passphrase() {
        let vault = Vault::create_with(&Unlock::passphrase("correct horse"), FAST).unwrap();
        let file = vault.seal(b"{}").unwrap();
        assert!(Vault::open(&file, &Unlock::passphrase("correct horse")).is_ok());
        let err = Vault::open(&file, &Unlock::passphrase("wrong")).err().unwrap();
        assert_eq!(err.to_string(), "cannot unlock the wallet: wrong passphrase");
        let err = Vault::open(&file, &keystore().1).err().unwrap();
        assert!(err.to_string().contains("not kept in the keychain"), "{err}");
    }

    #[test]
    fn missing_keychain_entry() {
        let (store, unlock) = keystore();
        let vault = Vault::create_with(&unlock, FAST).unwrap();
        let file = vault.seal(b"{}").unwrap();
        store.delete(vault.id()).unwrap();
        let err = Vault::open(&file, &unlock).err().unwrap();
        assert!(err.to_string().contains("the keychain has no key"), "{err}");
    }

    #[test]
    fn tampering_is_detected() {
        let (_, unlock) = keystore();
        let vault = Vault::create_with(&unlock, FAST).unwrap();
        let mut envelope: Envelope = serde_json::from_slice(&vault.seal(b"{\"a\":1}").unwrap()).unwrap();
        let mut ciphertext = B64.decode(&envelope.ciphertext).unwrap();
        ciphertext[0] ^= 1;
        envelope.ciphertext = B64.encode(ciphertext);
        let err = Vault::open(&serde_json::to_vec(&envelope).unwrap(), &unlock).err().unwrap();
        assert!(err.to_string().contains("damaged"), "{err}");

        // the ciphertext is bound to the wallet id: it can't be passed off as another wallet's
        let mut envelope: Envelope = serde_json::from_slice(&vault.seal(b"{}").unwrap()).unwrap();
        envelope.id = uuid::Uuid::new_v4().to_string();
        assert!(Vault::open(&serde_json::to_vec(&envelope).unwrap(), &unlock).is_err());
    }

    #[test]
    fn slots_add_change_and_remove() {
        let (store, unlock) = keystore();
        let mut vault = Vault::create_with(&unlock, FAST).unwrap();
        // the only slot can't go
        assert!(vault.remove_slot(SlotKind::Keychain, Some(store.as_ref())).is_err());

        vault.add_slot(&Unlock::passphrase("one")).unwrap();
        vault.add_slot(&Unlock::passphrase("two")).unwrap();
        assert_eq!(vault.slots(), vec![SlotKind::Keychain, SlotKind::Passphrase]);
        let file = vault.seal(b"{}").unwrap();
        assert!(Vault::open(&file, &Unlock::passphrase("one")).is_err());
        assert!(Vault::open(&file, &Unlock::passphrase("two")).is_ok());
        assert!(Vault::open(&file, &unlock).is_ok());

        // off the keychain: the entry goes, the passphrase still opens it
        vault.remove_slot(SlotKind::Keychain, Some(store.as_ref())).unwrap();
        assert!(store.load(vault.id()).unwrap().is_none());
        let file = vault.seal(b"{}").unwrap();
        assert!(Vault::open(&file, &Unlock::passphrase("two")).is_ok());
        assert!(Vault::open(&file, &unlock).is_err());
    }

    #[test]
    fn plaintext_wallets_are_not_encrypted() {
        assert!(!is_encrypted(br#"{"dids":[],"connections":[]}"#));
        assert!(!is_encrypted(b"not json"));
    }

    /// Stores, reads and deletes one entry in the real OS keychain. Run with `--ignored` on a machine with one.
    #[test]
    #[ignore]
    fn os_keychain() {
        let keychain = OsKeychain::with_service("org.openwallet.owt.test");
        let id = uuid::Uuid::new_v4().to_string();
        keychain.store(&id, &[7u8; 32]).unwrap();
        assert_eq!(keychain.load(&id).unwrap().unwrap().as_slice(), &[7u8; 32]);
        keychain.delete(&id).unwrap();
        assert!(keychain.load(&id).unwrap().is_none());
    }
}
