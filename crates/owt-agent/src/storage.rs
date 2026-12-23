//! Where an agent keeps its records: JSON values by kind and id, found by tags, written in all-or-nothing commits.
//!
//! Nothing holds a lock between reading a record and writing it. Each write names the version it read, and a commit
//! with a stale one fails with [`AgentError::Conflict`]: read again and retry.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::error::{AgentError, Result};

/// Names and values a record is found by. A record may have several values under one name.
pub type Tags = Vec<(&'static str, String)>;

/// A stored record. Its value may hold private keys, so it has no `Debug`.
#[derive(Clone)]
pub struct Record {
    pub kind: String,
    pub id: String,
    pub tags: Vec<(String, String)>,
    pub value: Value,
    /// Which write of the record this is, from 1. 0: a record not stored yet.
    pub version: u64,
}

impl Record {
    pub fn has_tags(&self, tags: &Tags) -> bool {
        tags.iter().all(|(name, value)| self.tags.iter().any(|(n, v)| n == name && v == value))
    }
}

#[derive(Clone)]
pub enum Write {
    /// Store the record over the version it was read at, or as a new one (version 0) if there is none with its id.
    Put(Record),
    Delete { kind: String, id: String, version: u64 },
}

impl Write {
    pub fn key(&self) -> (&str, &str, u64) {
        match self {
            Self::Put(r) => (&r.kind, &r.id, r.version),
            Self::Delete { kind, id, version } => (kind, id, *version),
        }
    }
}

#[async_trait]
pub trait Storage: Send + Sync {
    async fn get(&self, kind: &str, id: &str) -> Result<Option<Record>>;
    /// The records of a kind that have all of `tags`, oldest first.
    async fn find(&self, kind: &str, tags: &Tags) -> Result<Vec<Record>>;
    /// All of `writes`, or, if one's version is stale, none and [`AgentError::Conflict`].
    async fn commit(&self, writes: Vec<Write>) -> Result<()>;
}

/// A type kept as records of one kind.
pub trait Entity: Serialize + DeserializeOwned {
    const KIND: &'static str;
    fn id(&self) -> String;
    fn tags(&self) -> Tags {
        vec![]
    }
}

/// The record that holds `value` at `version`.
pub fn record_of<T: Entity>(value: &T, version: u64) -> Result<Record> {
    Ok(Record {
        kind: T::KIND.into(),
        id: value.id(),
        tags: value.tags().into_iter().map(|(n, v)| (n.to_string(), v)).collect(),
        value: serde_json::to_value(value).map_err(|e| AgentError::Storage(e.to_string()))?,
        version,
    })
}

/// An entity and the version it was read at.
#[derive(Clone, Debug)]
pub struct Stored<T> {
    pub value: T,
    version: u64,
}

impl<T: Entity> Stored<T> {
    /// One to be stored for the first time.
    pub fn new(value: T) -> Self {
        Self { value, version: 0 }
    }
    fn read(record: Record) -> Result<Self> {
        let value = serde_json::from_value(record.value).map_err(|e| AgentError::Storage(format!("{} {}: {e}", record.kind, record.id)))?;
        Ok(Self { value, version: record.version })
    }
    pub fn put(&self) -> Result<Write> {
        Ok(Write::Put(record_of(&self.value, self.version)?))
    }
    pub fn delete(&self) -> Write {
        Write::Delete { kind: T::KIND.into(), id: self.value.id(), version: self.version }
    }
}

/// Reading and changing entities in any [`Storage`].
impl dyn Storage + '_ {
    pub async fn load<T: Entity>(&self, id: &str) -> Result<Option<Stored<T>>> {
        self.get(T::KIND, id).await?.map(Stored::read).transpose()
    }

    pub async fn select<T: Entity>(&self, tags: &Tags) -> Result<Vec<Stored<T>>> {
        self.find(T::KIND, tags).await?.into_iter().map(Stored::read).collect()
    }

    pub async fn insert<T: Entity>(&self, value: T) -> Result<()> {
        self.commit(vec![Stored::new(value).put()?]).await
    }

    /// Change one entity, again from the start if something else changed it meanwhile.
    pub async fn update<T: Entity + Send>(&self, id: &str, change: impl Fn(&mut T) + Send + Sync) -> Result<T> {
        for _ in 0..MAX_ATTEMPTS {
            let mut stored = self.load::<T>(id).await?.ok_or_else(|| AgentError::NotFound(format!("{} {id}", T::KIND)))?;
            change(&mut stored.value);
            match self.commit(vec![stored.put()?]).await {
                Err(AgentError::Conflict) => continue,
                done => return done.map(|()| stored.value),
            }
        }
        Err(AgentError::Conflict)
    }
}

/// How often to retry a change that lost to another.
pub const MAX_ATTEMPTS: usize = 16;

/// Keeps records in memory, for tests and for services whose state may go with the process.
#[derive(Default)]
pub struct MemoryStorage(Mutex<Records>);

#[derive(Default)]
struct Records {
    next: u64,
    /// In the order they were first stored.
    records: BTreeMap<u64, Record>,
    places: HashMap<(String, String), u64>,
}

#[async_trait]
impl Storage for MemoryStorage {
    async fn get(&self, kind: &str, id: &str) -> Result<Option<Record>> {
        let r = self.0.lock().unwrap();
        Ok(r.places.get(&(kind.into(), id.into())).map(|place| r.records[place].clone()))
    }

    async fn find(&self, kind: &str, tags: &Tags) -> Result<Vec<Record>> {
        Ok(self.0.lock().unwrap().records.values().filter(|r| r.kind == kind && r.has_tags(tags)).cloned().collect())
    }

    async fn commit(&self, writes: Vec<Write>) -> Result<()> {
        let mut r = self.0.lock().unwrap();
        for write in &writes {
            let (kind, id, version) = write.key();
            let now = r.places.get(&(kind.into(), id.into())).map_or(0, |place| r.records[place].version);
            if now != version {
                return Err(AgentError::Conflict);
            }
        }
        for write in writes {
            match write {
                Write::Put(mut record) => {
                    record.version += 1;
                    let key = (record.kind.clone(), record.id.clone());
                    let next = r.next;
                    let place = *r.places.entry(key).or_insert(next);
                    r.next += 1;
                    r.records.insert(place, record);
                }
                Write::Delete { kind, id, .. } => {
                    if let Some(place) = r.places.remove(&(kind, id)) {
                        r.records.remove(&place);
                    }
                }
            }
        }
        Ok(())
    }
}

/// What every [`Storage`] must do, for the tests of each. Uses entities of type `T` made by `make(n)`.
#[doc(hidden)]
pub async fn check_storage<T: Entity>(storage: &dyn Storage, make: impl Fn(usize) -> T) {
    let conflict = |r: Result<()>| matches!(r, Err(AgentError::Conflict));
    storage.insert(make(1)).await.unwrap();
    storage.insert(make(2)).await.unwrap();
    assert!(conflict(storage.insert(make(1)).await), "an id is stored once");
    let id = make(1).id();
    let one = storage.load::<T>(&id).await.unwrap().unwrap();
    let stale = one.clone_version(make(1));
    // The order is that of the first write, and a change keeps its place
    storage.commit(vec![one.put().unwrap()]).await.unwrap();
    let ids = |all: Vec<Stored<T>>| all.iter().map(|s| s.value.id()).collect::<Vec<_>>();
    assert_eq!(ids(storage.select(&vec![]).await.unwrap()), [make(1).id(), make(2).id()]);
    // A stale write fails, with all that came with it
    assert!(conflict(storage.commit(vec![Stored::new(make(3)).put().unwrap(), stale.put().unwrap()]).await));
    assert!(conflict(storage.commit(vec![stale.delete()]).await));
    assert!(storage.load::<T>(&make(3).id()).await.unwrap().is_none(), "all or nothing");
    // Found by its tags only
    for tag in make(1).tags() {
        assert!(ids(storage.select(&vec![tag.clone()]).await.unwrap()).contains(&id));
        assert!(storage.select::<T>(&vec![(tag.0, "nothing has this".into())]).await.unwrap().is_empty());
    }
    let one = storage.load::<T>(&id).await.unwrap().unwrap();
    storage.commit(vec![one.delete()]).await.unwrap();
    assert!(storage.load::<T>(&id).await.unwrap().is_none());
}

impl<T: Entity> Stored<T> {
    fn clone_version(&self, value: T) -> Self {
        Self { value, version: self.version }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::BasicMessageRecord;

    fn message(n: usize) -> BasicMessageRecord {
        let id = format!("m{n}");
        BasicMessageRecord { id, connection_id: "c".into(), sent: true, content: String::new(), created_time: None, thid: None }
    }

    #[tokio::test]
    async fn memory() {
        check_storage(&MemoryStorage::default(), message).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_update_is_lost() {
        let storage: std::sync::Arc<dyn Storage> = std::sync::Arc::new(MemoryStorage::default());
        storage.insert(message(1)).await.unwrap();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let storage = storage.clone();
                tokio::spawn(async move { storage.update::<BasicMessageRecord>("c/sent/m1", |m| m.content.push('x')).await.unwrap() })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(storage.load::<BasicMessageRecord>("c/sent/m1").await.unwrap().unwrap().value.content.len(), 8);
    }
}
