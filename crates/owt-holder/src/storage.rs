//! The wallet as the framework's [`Storage`]: its records are parts of [`WalletData`], and a commit saves the wallet.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use owt_agent::records::{BasicMessageRecord, Connection, Invitation, OwnDid, PeerDid};
use owt_agent::storage::{record_of, Entity, Record, Storage, Tags, Write};

use crate::error::{AgentError, Result};
use crate::store::{Store, WalletData};

pub(crate) struct WalletStorage {
    store: Arc<Mutex<Store>>,
    /// How often this run wrote each record. The wallet file has one reader, so versions needn't outlive the run; and
    /// only this type writes the framework's kinds. A deleted record keeps its count.
    writes: Mutex<HashMap<(String, String), u64>>,
}

/// Where one kind is in the wallet.
trait Kept: Entity {
    fn all(data: &WalletData) -> Vec<Self>;
    fn put(data: &mut WalletData, value: Self);
    fn delete(data: &mut WalletData, id: &str);
}

macro_rules! kept_in_list {
    ($($entity:ty => $list:ident),*) => {$(
        impl Kept for $entity {
            fn all(data: &WalletData) -> Vec<Self> {
                data.$list.clone()
            }
            fn put(data: &mut WalletData, value: Self) {
                let id = value.id();
                match data.$list.iter_mut().find(|e| e.id() == id) {
                    Some(place) => *place = value,
                    None => data.$list.push(value),
                }
            }
            fn delete(data: &mut WalletData, id: &str) {
                data.$list.retain(|e| e.id() != id);
            }
        }
    )*};
}

kept_in_list!(OwnDid => dids, Connection => connections, Invitation => invitations, BasicMessageRecord => basic_messages);

impl Kept for PeerDid {
    fn all(data: &WalletData) -> Vec<Self> {
        data.long_forms.iter().map(|(short, long)| Self { short: short.clone(), long: long.clone() }).collect()
    }
    fn put(data: &mut WalletData, value: Self) {
        data.long_forms.insert(value.short, value.long);
    }
    fn delete(data: &mut WalletData, id: &str) {
        data.long_forms.remove(id);
    }
}

/// Call `$body` with `$entity` as the type of `$kind`.
macro_rules! with_kind {
    ($kind:expr, $entity:ident => $body:expr) => {
        match $kind {
            OwnDid::KIND => { type $entity = OwnDid; $body }
            Connection::KIND => { type $entity = Connection; $body }
            Invitation::KIND => { type $entity = Invitation; $body }
            BasicMessageRecord::KIND => { type $entity = BasicMessageRecord; $body }
            PeerDid::KIND => { type $entity = PeerDid; $body }
            other => return Err(AgentError::Storage(format!("the wallet has no place for {other} records"))),
        }
    };
}

impl WalletStorage {
    pub fn new(store: Arc<Mutex<Store>>) -> Self {
        Self { store, writes: Default::default() }
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().expect("store lock poisoned")
    }

    /// The records of a kind that `wanted` takes. Records from before this run are at version 1.
    fn read(&self, data: &WalletData, kind: &str, wanted: impl Fn(&str, &Tags) -> bool) -> Result<Vec<Record>> {
        with_kind!(kind, T => <T as Kept>::all(data).iter().filter(|e| wanted(&e.id(), &e.tags())).map(|e| {
            record_of(e, 1 + self.writes_of(kind, &e.id()))
        }).collect())
    }

    fn writes_of(&self, kind: &str, id: &str) -> u64 {
        self.writes.lock().unwrap().get(&(kind.to_string(), id.to_string())).copied().unwrap_or(0)
    }

    fn write(data: &mut WalletData, write: Write) -> Result<()> {
        match write {
            Write::Put(record) => with_kind!(record.kind.as_str(), T => {
                let value: T = serde_json::from_value(record.value).map_err(|e| AgentError::Storage(e.to_string()))?;
                <T as Kept>::put(data, value);
            }),
            Write::Delete { kind, id, .. } => with_kind!(kind.as_str(), T => <T as Kept>::delete(data, &id)),
        }
        Ok(())
    }
}

#[async_trait]
impl Storage for WalletStorage {
    async fn get(&self, kind: &str, id: &str) -> Result<Option<Record>> {
        Ok(self.read(&self.store().data, kind, |i, _| i == id)?.into_iter().next())
    }

    async fn find(&self, kind: &str, tags: &Tags) -> Result<Vec<Record>> {
        self.read(&self.store().data, kind, |_, has| tags.iter().all(|tag| has.contains(tag)))
    }

    async fn commit(&self, writes: Vec<Write>) -> Result<()> {
        let mut store = self.store();
        for write in &writes {
            let (kind, id, version) = write.key();
            let now = self.read(&store.data, kind, |i, _| i == id)?.first().map_or(0, |r| r.version);
            if now != version {
                return Err(AgentError::Conflict);
            }
        }
        let keys: Vec<_> = writes.iter().map(|w| (w.key().0.to_string(), w.key().1.to_string())).collect();
        let before = store.data.clone();
        let written = writes.into_iter().try_for_each(|w| Self::write(&mut store.data, w)).and_then(|()| store.save());
        if let Err(error) = written {
            store.data = before;
            return Err(error);
        }
        let mut counts = self.writes.lock().unwrap();
        for key in keys {
            *counts.entry(key).or_insert(0) += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use owt_agent::storage::check_storage;

    fn storage() -> WalletStorage {
        WalletStorage::new(Arc::new(Mutex::new(Store::in_memory())))
    }

    #[tokio::test]
    async fn keeps_the_rules_of_storage() {
        let message = |n: usize| {
            let id = format!("m{n}");
            BasicMessageRecord { id, connection_id: "c".into(), sent: true, content: String::new(), created_time: None, thid: None }
        };
        check_storage(&storage(), message).await;
        let peer = |n: usize| PeerDid { short: format!("did:peer:4zQm{n}"), long: format!("did:peer:4zQm{n}:z") };
        check_storage(&storage(), peer).await;
        let invitation = |n: usize| {
            let (id, did) = (format!("i{n}"), format!("did:example:{n}"));
            Invitation { id, did, reusable: true, used: false, goal: None, url: String::new(), created_at: n as u64 }
        };
        check_storage(&storage(), invitation).await;
    }

    #[tokio::test]
    async fn a_commit_that_cannot_be_saved_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("owt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let store = Store::open(&dir.join("wallet.json"), &crate::vault::Unlock::passphrase("test only")).unwrap();
        let storage = WalletStorage::new(Arc::new(Mutex::new(store)));
        std::fs::remove_dir_all(&dir).unwrap();
        let storage: &dyn Storage = &storage;
        let peer = PeerDid { short: "did:peer:4zQm1".into(), long: "did:peer:4zQm1:z".into() };
        assert!(storage.insert(peer.clone()).await.is_err());
        assert!(storage.load::<PeerDid>(&peer.short).await.unwrap().is_none());
    }
}
