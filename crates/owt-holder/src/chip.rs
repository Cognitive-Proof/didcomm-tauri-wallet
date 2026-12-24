//! Credential keys in the device's secure hardware (Android's Keystore, Apple's Secure Enclave), which makes them, signs
//! with them, and never gives them out. The wallet file has only their names, so a credential bound to one works on this
//! device alone: neither a copy of the file nor a backup takes it elsewhere.
//!
//! An app that has such a chip gives it in [`AgentConfig::chip`](crate::AgentConfig::chip). Then OpenID4VCI credentials are
//! bound to keys in it whenever the issuer takes ES256, all that these chips do. Keys for Ed25519 stay in the wallet file:
//! those of DIDComm, of the credentials that come over it, and of CAWG certificates; and so do an offer's DPoP and client
//! attestation keys.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use owt_didcomm::{Ed25519KeyPair, P256KeyPair, PublicKey, SigningKey};
use owt_vc::signing::Unsigned;
use serde::{Deserialize, Serialize};

use crate::agent::{Agent, AgentEvent};
use crate::credentials::CredentialSummary;
use crate::error::{problem, Result};
use crate::store::HolderKey;

/// Secure hardware that keeps P-256 keys.
#[async_trait]
pub trait KeyChip: fmt::Debug + Send + Sync {
    /// Make a key: the name to ask for it by, and its public key.
    async fn make_key(&self) -> Result<(String, PublicKey)>;
    /// Sign `message` with ECDSA over its SHA-256, as `r ‖ s` (64 bytes; not DER, which the platforms give). This may take as
    /// long as the person takes to approve it, and is an error if they don't. An issuer that gives several copies of a
    /// credential has a signature by each one's key: ask the person once for signatures that come in a row.
    async fn sign(&self, name: &str, message: &[u8]) -> Result<Vec<u8>>;
    /// Whether it has the key, without asking the person anything. An error if it can't tell now.
    fn has(&self, name: &str) -> Result<bool>;
    /// Remove a key, without asking the person anything; no error when there is none.
    fn delete(&self, name: &str) -> Result<()>;
}

/// The key of a credential: in the wallet file, or in the device's chip. Untagged, so keys saved before chips read as they were.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CredentialKey {
    Here(SigningKey),
    InChip(ChipKey),
}

/// What the wallet knows of a key in the chip.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChipKey {
    chip_key: String,
    #[serde(with = "as_jwk")]
    public: PublicKey,
}

impl CredentialKey {
    pub fn alg(&self) -> &'static str {
        match self {
            Self::Here(key) => key.alg(),
            Self::InChip(_) => "ES256",
        }
    }

    /// As [`SigningKey::alg_among`].
    pub fn alg_among(&self, listed: &[String]) -> &'static str {
        match self {
            Self::Here(key) => key.alg_among(listed),
            Self::InChip(_) => self.alg(),
        }
    }

    /// As [`SigningKey::fits`].
    pub fn fits(&self, listed: &[String]) -> bool {
        match self {
            Self::Here(key) => key.fits(listed),
            Self::InChip(_) => listed.is_empty() || listed.iter().any(|alg| alg == self.alg()),
        }
    }

    pub fn public(&self) -> PublicKey {
        match self {
            Self::Here(key) => key.public(),
            Self::InChip(key) => key.public.clone(),
        }
    }

    /// The Ed25519 key, for what only signs with Ed25519: never one in a chip.
    pub fn ed25519(&self) -> Option<&Ed25519KeyPair> {
        match self {
            Self::Here(key) => key.ed25519(),
            Self::InChip(_) => None,
        }
    }

    fn chip_name(&self) -> Option<&str> {
        match self {
            Self::Here(_) => None,
            Self::InChip(key) => Some(&key.chip_key),
        }
    }
}

impl<K: Into<SigningKey>> From<K> for CredentialKey {
    fn from(key: K) -> Self {
        Self::Here(key.into())
    }
}

impl Agent {
    /// A new key for a credential: in the chip, if there is one and it does `alg`.
    pub(crate) async fn new_credential_key(&self, alg: &str) -> Result<CredentialKey> {
        match (&self.inner.chip, alg) {
            (Some(chip), "ES256") => {
                let (chip_key, public) = chip.make_key().await?;
                if !matches!(public, PublicKey::P256(_)) {
                    return Err(problem("the device's chip made a key that isn't P-256"));
                }
                Ok(CredentialKey::InChip(ChipKey { chip_key, public }))
            }
            _ => Ok(crate::oid4vci::new_key(alg).into()),
        }
    }

    /// Sign with a credential's key. The store must not be locked: the person may have to approve it first.
    pub(crate) async fn sign_with<T: 'static>(&self, key: &CredentialKey, unsigned: Unsigned<T>) -> Result<T> {
        let key = match key {
            CredentialKey::Here(key) => return Ok(unsigned.sign(key)),
            CredentialKey::InChip(key) => key,
        };
        let message = unsigned.bytes().to_vec();
        let signed = match &self.inner.chip {
            Some(chip) => chip.sign(&key.chip_key, &message).await,
            None => Err(problem("this device has no chip")),
        };
        let signature = match signed {
            Ok(signature) => signature,
            // Platforms drop keys, when the screen lock is taken off for one
            Err(error) => {
                let gone = self.chip_lacks(&key.chip_key);
                self.find_lost_keys()?;
                return Err(if gone { problem("the credential's key is not on this device any more: get the credential again") } else { error });
            }
        };
        key.public.verify("ES256", &message, &signature).map_err(|_| problem("the device's chip gave a signature that isn't its key's"))?;
        Ok(unsigned.finish(&signature))
    }

    /// Whether the key is surely not in the chip.
    fn chip_lacks(&self, name: &str) -> bool {
        self.inner.chip.as_ref().is_none_or(|chip| matches!(chip.has(name), Ok(false)))
    }

    /// Mark the credentials whose keys aren't on this device: those of a restored backup, for one.
    pub(crate) fn find_lost_keys(&self) -> Result<()> {
        let mut changed = vec![];
        let mut store = self.store();
        let data = &mut store.data;
        let lost: HashSet<&String> = data.holder_keys.iter().filter(|k| k.key.chip_name().is_some_and(|name| self.chip_lacks(name))).map(|k| &k.id).collect();
        for record in &mut data.credentials {
            let is_lost = record.holder_key_ids().any(|id| lost.contains(id));
            if std::mem::replace(&mut record.key_lost, is_lost) != is_lost {
                changed.push(CredentialSummary::from(&*record));
            }
        }
        drop(store);
        for credential in changed {
            self.emit(AgentEvent::CredentialStatusChanged { credential });
        }
        Ok(())
    }

    /// Remove from the chip those of `keys` that nothing in the wallet needs any more. Best effort: a key that stays is of
    /// no use to anybody.
    pub(crate) fn forget_keys(&self, keys: &[HolderKey]) {
        let Some(chip) = &self.inner.chip else { return };
        let needed: HashSet<String> = {
            let store = self.store();
            let waiting = store.data.openid_offers.iter().flat_map(|offer| offer.waiting_keys());
            store.data.holder_keys.iter().chain(waiting).filter_map(|k| k.key.chip_name()).map(str::to_string).collect()
        };
        for name in keys.iter().filter_map(|k| k.key.chip_name()).filter(|name| !needed.contains(*name)) {
            if let Err(error) = chip.delete(name) {
                tracing::warn!(%error, "a key stays in the device's chip");
            }
        }
    }
}

/// A stand-in for a chip, for tests: its keys are in this process's memory, and gone with it. **It protects nothing.**
#[derive(Clone, Debug, Default)]
pub struct StandInChip(Arc<Mutex<StandIn>>);

#[derive(Debug, Default)]
struct StandIn {
    keys: HashMap<String, P256KeyPair>,
    signatures: usize,
    refusing: bool,
}

impl StandInChip {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many keys it has.
    pub fn keys(&self) -> usize {
        self.0.lock().unwrap().keys.len()
    }

    /// How many signatures it made.
    pub fn signatures(&self) -> usize {
        self.0.lock().unwrap().signatures
    }

    /// Whether the person refuses to approve signatures.
    pub fn refuse(&self, refusing: bool) {
        self.0.lock().unwrap().refusing = refusing;
    }

    /// Drop all keys, as platforms may.
    pub fn lose_keys(&self) {
        self.0.lock().unwrap().keys.clear();
    }
}

#[async_trait]
impl KeyChip for StandInChip {
    async fn make_key(&self) -> Result<(String, PublicKey)> {
        let (name, key) = (uuid::Uuid::new_v4().to_string(), P256KeyPair::generate());
        let public = key.public();
        self.0.lock().unwrap().keys.insert(name.clone(), key);
        Ok((name, public))
    }

    async fn sign(&self, name: &str, message: &[u8]) -> Result<Vec<u8>> {
        // As with a real one, others get their turn meanwhile
        tokio::task::yield_now().await;
        let mut chip = self.0.lock().unwrap();
        if chip.refusing {
            return Err(problem("not approved"));
        }
        let signature = chip.keys.get(name).ok_or_else(|| problem("no such key"))?.sign(message).to_vec();
        chip.signatures += 1;
        Ok(signature)
    }

    fn has(&self, name: &str) -> Result<bool> {
        Ok(self.0.lock().unwrap().keys.contains_key(name))
    }

    fn delete(&self, name: &str) -> Result<()> {
        self.0.lock().unwrap().keys.remove(name);
        Ok(())
    }
}

mod as_jwk {
    use owt_didcomm::PublicKey;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_json::Value;

    pub fn serialize<S: Serializer>(key: &PublicKey, s: S) -> Result<S::Ok, S::Error> {
        key.to_jwk().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PublicKey, D::Error> {
        PublicKey::from_jwk(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
