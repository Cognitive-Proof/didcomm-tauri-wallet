//! Resolving DIDs and finding our keys while packing and unpacking.
//!
//! `owt-didcomm` does no I/O: it asks for DIDs and keys through synchronous traits. [`Agent::with_dids`] runs a step of
//! it, loads what the step asked for and did not get, and runs it again.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

use owt_didcomm::did::peer::{is_peer4_long_form, peer4_short_form};
use owt_didcomm::did::{did_of, resolve_local, DidDoc, DidResolver};
use owt_didcomm::{SecretsResolver, X25519KeyPair};

use crate::agent::Agent;
use crate::error::Result;
use crate::records::{canonical_did, OwnDid, PeerDid};

/// More than the DIDs one message can need: sender, signer, `from_prior`, recipient, and a few mediators.
const MAX_ROUNDS: usize = 12;

/// What was loaded for a step, and what it still missed.
#[derive(Default)]
pub(crate) struct Known {
    long_forms: HashMap<String, String>,
    own: HashMap<String, OwnDid>,
    /// Fetched did:web documents, or why there is none.
    web: HashMap<String, Result<DidDoc, String>>,
    missing: Mutex<Missing>,
}

#[derive(Default)]
struct Missing {
    long_forms: BTreeSet<String>,
    own: BTreeSet<String>,
    web: BTreeSet<String>,
}

impl DidResolver for Known {
    fn resolve(&self, did: &str) -> owt_didcomm::Result<DidDoc> {
        let did = did_of(did);
        if did.starts_with("did:web:") {
            let failed = |reason: &str| owt_didcomm::Error::DidResolution { did: did.into(), reason: reason.into() };
            return match self.web.get(did) {
                Some(found) => found.clone().map_err(|reason| failed(&reason)),
                None => {
                    self.missing.lock().unwrap().web.insert(did.to_string());
                    Err(failed("not fetched"))
                }
            };
        }
        match peer4_short_form(did) {
            Some(short) if !is_peer4_long_form(did) => match self.long_forms.get(&short) {
                Some(long) => resolve_local(long),
                None => {
                    self.missing.lock().unwrap().long_forms.insert(short);
                    resolve_local(did)
                }
            },
            _ => resolve_local(did),
        }
    }
}

impl SecretsResolver for Known {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        let (did, fragment) = kid.split_once('#')?;
        let id = canonical_did(did);
        let Some(own) = self.own.get(&id) else {
            self.missing.lock().unwrap().own.insert(id);
            return None;
        };
        (fragment == own.key_agreement_id).then(|| own.key_agreement.clone())
    }
}

impl Agent {
    /// Run `step` until it has the DIDs and keys it asks for, or they can't be had.
    pub(crate) async fn with_dids<T>(&self, step: impl Fn(&Known) -> Result<T> + Send + Sync) -> Result<T>
    where
        T: Send,
    {
        let mut known = Known::default();
        for _ in 0..MAX_ROUNDS {
            let result = step(&known);
            let missing = std::mem::take(&mut *known.missing.lock().unwrap());
            if !self.load(&mut known, missing).await? {
                return result;
            }
        }
        step(&known)
    }

    /// Load what is missing; whether there was any of it.
    async fn load(&self, known: &mut Known, missing: Missing) -> Result<bool> {
        let mut found = false;
        for id in missing.own {
            if let Some(own) = self.own_did(&id).await? {
                known.own.insert(id, own);
                found = true;
            }
        }
        for short in missing.long_forms {
            let long = match self.storage().load::<PeerDid>(&short).await? {
                Some(peer) => Some(peer.value.long),
                None => self.own_did(&short).await?.map(|own| own.did),
            };
            if let Some(long) = long {
                known.long_forms.insert(short, long);
                found = true;
            }
        }
        for did in missing.web {
            // A failure counts as found: the step then reports it, or does without the DID
            let fetched = self.web().peers_did_web(&did).await;
            known.web.insert(did, fetched);
            found = true;
        }
        Ok(found)
    }

    /// Our DID `did`, in either form.
    pub async fn own_did(&self, did: &str) -> Result<Option<OwnDid>> {
        Ok(self.storage().load::<OwnDid>(&canonical_did(did)).await?.map(|own| own.value))
    }

    /// The document of a DID we know or can resolve.
    pub async fn resolve(&self, did: &str) -> Result<DidDoc> {
        self.with_dids(|known| Ok(known.resolve(did)?)).await
    }
}
