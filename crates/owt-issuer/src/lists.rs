//! Status lists: giving out their entries, changing them, and publishing them.
//!
//! - **Entries** are given out in the order of a table that was shuffled when the list was made, and is secret: an index
//!   says nothing about when a credential was issued. No entry is given out twice, nor again.
//! - **Publishing** compares with what is published, and refuses to take a revocation back. It writes only over the
//!   version it compared with, so of several processes that publish at once, none undoes what another did.
//! - A change of status is recorded first. If publishing fails, [`Issuer::refresh_lists`] makes up for it.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, State as Extracted};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use owt_agent::error::problem;
use owt_agent::storage::{Entity, Stored, Tags, Write, MAX_ATTEMPTS};
use owt_agent::{Agent, AgentError, Result};
use owt_didcomm::message::now_seconds;
use owt_vc::ldp::{ProofOptions, ASSERTION_METHOD, ECDSA_RDFC_2019, EDDSA_RDFC_2022};
use owt_vc::status::{Status, STATUS_LIST_CWT_TYP, STATUS_LIST_JWT_TYP};
use owt_vc::status_list::{ListKind, StatusList, Validity, MIN_LIST_SIZE};
use owt_vc::time::format_datetime;
use owt_vc::{ldp, signing, w3c};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Mutex, MutexGuard};

use crate::credential::{Issuance, State};
use crate::keys::{Named, Signer};
use crate::{fault, invalid, Inner, Issuer};

/// Entries of the shuffled table in one record: what giving one out has to read.
const CHUNK: u32 = 1024;

#[derive(Clone)]
pub struct ListConfig {
    /// Where lists are, each under a name of its own. It goes into every credential, and can't change after.
    pub url: String,
    /// Entries a list, [`MIN_LIST_SIZE`] or more.
    pub size: u32,
    /// How long verifiers may keep a list: how long a revocation may go unnoticed.
    pub ttl: Duration,
    /// How long a list is valid, and so how long it lasts without [`Issuer::refresh_lists`].
    pub validity: Duration,
    /// Where to put them. None: in the agent's storage, for [`Issuer::lists_router`] to serve.
    pub publisher: Option<Arc<dyn ListPublisher>>,
}

impl ListConfig {
    pub fn new(url: impl Into<String>) -> Self {
        let (ttl, validity) = (Duration::from_secs(5 * 60), Duration::from_secs(7 * 24 * 60 * 60));
        Self { url: url.into(), size: MIN_LIST_SIZE, ttl, validity, publisher: None }
    }
}

/// A signed list.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedList {
    /// Text (a JWT or JSON), or for mdocs a CWT, which is binary.
    #[serde(with = "body")]
    pub body: Vec<u8>,
    pub content_type: String,
    /// Seconds, for `Cache-Control: public, max-age=…`.
    pub max_age: u64,
}

/// A list's body as stored: text as it is, or else in base64 after `base64:`, which no JWT or JSON begins with.
mod body {
    use super::{Engine, STANDARD};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    const BINARY: &str = "base64:";

    pub fn serialize<S: Serializer>(body: &[u8], to: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(body) {
            Ok(text) => to.serialize_str(text),
            Err(_) => to.serialize_str(&format!("{BINARY}{}", STANDARD.encode(body))),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(from)?;
        match text.strip_prefix(BINARY) {
            Some(encoded) => STANDARD.decode(encoded).map_err(D::Error::custom),
            None => Ok(text.into_bytes()),
        }
    }
}

/// Where lists are published: a bucket, say.
#[async_trait]
pub trait ListPublisher: Send + Sync {
    /// The list published under this name, and which version it is.
    async fn published(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>>;
    /// Publish a list over that version (None: as the first), or fail with [`AgentError::Conflict`] if it is no longer
    /// the one published.
    async fn publish(&self, name: &str, list: SignedList, over: Option<u64>) -> Result<()>;
}

/// How a list is secured: as the credentials that use it are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Form {
    Jwt,
    JsonLd,
    /// For mdocs. Those issued before there was this one have a list that is a JWT, and it stays one.
    Cwt,
}

/// What a credential needs a list for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ListUse {
    pub kind: ListKind,
    pub form: Form,
    /// See [`Signer::identity`].
    pub signer: String,
}

impl ListUse {
    fn tag(&self) -> (&'static str, String) {
        ("open", format!("{:?} {:?} {}", self.kind, self.form, self.signer))
    }
}

/// An entry given out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub list: String,
    pub index: u32,
}

/// An entry as a credential names it.
#[derive(Clone, Debug)]
pub(crate) struct Place {
    pub uri: String,
    pub entry: Entry,
    pub kind: ListKind,
}

#[derive(Clone, Serialize, Deserialize)]
struct ListRecord {
    id: String,
    #[serde(flatten)]
    used: ListUse,
    size: u32,
    /// How many entries were given out.
    taken: u32,
}

impl Entity for ListRecord {
    const KIND: &'static str = "status-list";
    fn id(&self) -> String {
        self.id.clone()
    }
    fn tags(&self) -> Tags {
        if self.taken < self.size { vec![self.used.tag()] } else { vec![] }
    }
}

/// A piece of a list's shuffled table: the entries from `n * CHUNK`, 4 bytes each, big endian, in base64.
#[derive(Serialize, Deserialize)]
struct TableChunk {
    list: String,
    n: u32,
    entries: String,
}

impl TableChunk {
    fn id_of(list: &str, n: u32) -> String {
        format!("{list}/{n}")
    }
}

impl Entity for TableChunk {
    const KIND: &'static str = "status-list-table";
    fn id(&self) -> String {
        Self::id_of(&self.list, self.n)
    }
}

/// Whether what is published is up to date. Apart from [`ListRecord`], which changes with every credential issued.
#[derive(Clone, Serialize, Deserialize)]
struct Publication {
    id: String,
    /// Counts the changes of status in the list, and up to which one was published.
    changes: u64,
    published: u64,
    /// 0: never.
    signed_at: u64,
}

impl Entity for Publication {
    const KIND: &'static str = "status-list-publication";
    fn id(&self) -> String {
        self.id.clone()
    }
}

pub(crate) struct Lists {
    config: ListConfig,
    publisher: Arc<dyn ListPublisher>,
    turn: Mutex<()>,
    /// To change statuses and to publish, one at a time: only another process can come between.
    changing: Mutex<()>,
}

impl Lists {
    pub fn new(agent: &Agent, config: &ListConfig) -> Result<Self> {
        let mut config = config.clone();
        config.url = crate::openid::our_url(&config.url)?.as_str().trim_end_matches('/').to_string();
        if config.size < MIN_LIST_SIZE {
            return Err(problem(format!("a status list has at least {MIN_LIST_SIZE} entries, or it tells whose status is asked for")));
        }
        if config.validity <= config.ttl {
            return Err(problem("a status list is valid for longer than it is kept"));
        }
        let publisher = config.publisher.clone().unwrap_or_else(|| Arc::new(StoredLists(agent.clone())));
        Ok(Self { config, publisher, turn: Mutex::new(()), changing: Mutex::new(()) })
    }

    /// To give out entries one at a time.
    pub async fn turn(&self) -> MutexGuard<'_, ()> {
        self.turn.lock().await
    }

    fn uri(&self, id: &str) -> String {
        format!("{}/{id}", self.config.url)
    }
}

/// Fisher–Yates over 0..size, with the system's randomness.
fn shuffled(size: u32) -> Vec<u32> {
    let mut table: Vec<u32> = (0..size).collect();
    let mut random = vec![0u8; size as usize * 8];
    OsRng.fill_bytes(&mut random);
    for (i, bytes) in (1..size as usize).rev().zip(random.as_chunks::<8>().0) {
        // 64 bits for a choice among at most 2^32: the bias is below 2^-32
        table.swap(i, (u64::from_be_bytes(*bytes) % (i as u64 + 1)) as usize);
    }
    table
}

impl Inner {
    /// The next free entries of lists: one for each use, for each of so many `copies` of a credential. And what records that
    /// they are taken.
    pub(crate) async fn next_entries(&self, agent: &Agent, lists: &Lists, uses: &[ListUse], copies: usize) -> Result<(Vec<Vec<Place>>, Vec<Write>)> {
        let (mut places, mut writes) = (vec![vec![]; copies], vec![]);
        for used in uses {
            // The oldest first: a new one is made before the last is full
            let mut open = agent.storage().select::<ListRecord>(&vec![used.tag()]).await?.into_iter();
            let mut current: Option<Stored<ListRecord>> = None;
            for places in &mut places {
                let mut list = match current.take() {
                    Some(list) if list.value.taken < list.value.size => list,
                    full => {
                        writes.extend(full.map(|list| list.put()).transpose()?);
                        match open.next() {
                            Some(list) => list,
                            None => self.new_list(agent, lists, used).await?,
                        }
                    }
                };
                let ListRecord { id, taken, .. } = list.value.clone();
                let chunk: Option<Stored<TableChunk>> = agent.storage().load(&TableChunk::id_of(&id, taken / CHUNK)).await?;
                let entries = chunk.and_then(|chunk| STANDARD.decode(&chunk.value.entries).ok()).unwrap_or_default();
                let at = (taken % CHUNK) as usize * 4;
                let index = entries.get(at..at + 4).ok_or_else(|| fault(format!("the table of the status list {id} is damaged")))?;
                let index = u32::from_be_bytes(index.try_into().expect("4 bytes"));
                list.value.taken += 1;
                places.push(Place { uri: lists.uri(&id), entry: Entry { list: id, index }, kind: used.kind.clone() });
                current = Some(list);
            }
            writes.extend(current.map(|list| list.put()).transpose()?);
        }
        Ok((places, writes))
    }

    /// Make a list, and publish it: no credential may name one that isn't there.
    async fn new_list(&self, agent: &Agent, lists: &Lists, used: &ListUse) -> Result<Stored<ListRecord>> {
        let list = ListRecord { id: uuid::Uuid::new_v4().to_string(), used: used.clone(), size: lists.config.size, taken: 0 };
        let mut writes = vec![
            Stored::new(list.clone()).put()?,
            Stored::new(Publication { id: list.id.clone(), changes: 0, published: 0, signed_at: 0 }).put()?,
        ];
        for (n, chunk) in shuffled(list.size).chunks(CHUNK as usize).enumerate() {
            let bytes: Vec<u8> = chunk.iter().flat_map(|index| index.to_be_bytes()).collect();
            writes.push(Stored::new(TableChunk { list: list.id.clone(), n: n as u32, entries: STANDARD.encode(bytes) }).put()?);
        }
        // Published first. If the rest fails, there is a list that nothing names
        self.publish_as(agent, lists, &list).await?;
        agent.storage().commit(writes).await?;
        agent.storage().update::<Publication>(&list.id, |publication| publication.signed_at = now_seconds()).await?;
        agent.storage().load(&list.id).await?.ok_or(AgentError::Conflict)
    }

    /// Build, check, sign and publish a list.
    async fn publish_as(&self, agent: &Agent, lists: &Lists, list: &ListRecord) -> Result<()> {
        for _ in 0..MAX_ATTEMPTS {
            // What is published is read before what to publish: if that changes afterwards, this loses to who published it
            let published = lists.publisher.published(&list.id).await?;
            let mut ours = StatusList::new(lists.uri(&list.id), list.used.kind.clone(), list.size);
            for issuance in agent.storage().select::<Issuance>(&vec![("listed", list.id.clone())]).await? {
                let status = match (issuance.value.state, &list.used.kind) {
                    (Some(State::Revoked), ListKind::Token | ListKind::TokenRevocation | ListKind::Revocation) => Status::Revoked,
                    (Some(State::Suspended), ListKind::Token | ListKind::Suspension) => Status::Suspended,
                    _ => continue,
                };
                for entry in issuance.value.entries.iter().filter(|entry| entry.list == list.id) {
                    ours.set(entry.index, &status).map_err(invalid)?;
                }
            }
            if let Some((body, _)) = &published {
                let theirs = StatusList::read(body).map_err(|error| fault(format!("what is published as the status list {}: {error}", list.id)))?;
                ours.may_replace(&theirs).map_err(|error| {
                    tracing::error!(list = list.id, %error, "refused to publish a status list");
                    fault(error.to_string())
                })?;
            }
            let signed = self.sign_list(agent, lists, list, &ours).await?;
            match lists.publisher.publish(&list.id, signed, published.map(|(_, version)| version)).await {
                Err(AgentError::Conflict) => continue,
                done => return done,
            }
        }
        Err(AgentError::Conflict)
    }

    async fn sign_list(&self, agent: &Agent, lists: &Lists, list: &ListRecord, contents: &StatusList) -> Result<SignedList> {
        let ours = self.config.kinds.iter().map(|kind| &kind.signer).chain(&self.config.retired);
        let is_theirs = |signer: &&Signer| signer.identity(self.public(signer)) == list.used.signer;
        let signer = ours.into_iter().find(is_theirs).ok_or_else(|| fault(format!("no signer is {}, whose the status list {} is", list.used.signer, list.id)))?;
        let alg = self.alg(signer);
        let ttl = lists.config.ttl.as_secs();
        let now = now_seconds();
        let validity = Validity { from: now, until: now + lists.config.validity.as_secs(), ttl };
        let signed = |body: Vec<u8>, content_type: &str| SignedList { body, content_type: content_type.into(), max_age: ttl };
        Ok(match (&list.used.kind, list.used.form, &signer.named) {
            (ListKind::Token | ListKind::TokenRevocation, Form::Cwt, Named::Certificate { chain, .. }) => {
                signed(self.sign(agent, signer, contents.token_cwt(validity, chain, alg).map_err(invalid)?).await?, STATUS_LIST_CWT_TYP)
            }
            (_, Form::Cwt, _) => return Err(fault("a status list for mdocs is signed by a certificate")),
            (ListKind::Token | ListKind::TokenRevocation, ..) => {
                let mut header = signer.header();
                header.insert("typ".into(), json!(STATUS_LIST_JWT_TYP));
                let claims = contents.token_claims(signer.issuer_did(), validity);
                signed(self.sign(agent, signer, signing::jwt(&header, &claims, alg).map_err(invalid)?).await?.into_bytes(), "application/statuslist+jwt")
            }
            (_, form, Named::Did(kid)) => {
                let credential = contents.credential(signer.issuer_did().unwrap_or_default(), validity);
                if form == Form::Jwt {
                    let unsigned = w3c::prepare_jwt(&credential, kid, alg).map_err(invalid)?;
                    signed(self.sign(agent, signer, unsigned).await?.into_bytes(), "application/vc+jwt")
                } else {
                    let options = ProofOptions {
                        proof_type: if alg == "ES256" { ECDSA_RDFC_2019 } else { EDDSA_RDFC_2022 }.into(),
                        verification_method: kid.clone(),
                        proof_purpose: ASSERTION_METHOD.into(),
                        created: format_datetime(now as i64),
                        challenge: None,
                        domain: None,
                    };
                    let unsigned = ldp::prepare(&credential, &options, &self.config.contexts).map_err(invalid)?;
                    signed(self.sign(agent, signer, unsigned).await?.to_string().into_bytes(), "application/vc")
                }
            }
            (_, _, Named::Certificate { .. }) => return Err(fault("a Bitstring Status List is signed by a DID")),
        })
    }

    fn lists(&self) -> Result<&Lists> {
        self.lists.as_ref().ok_or_else(|| problem("this issuer has no status lists"))
    }

    /// Publish a list that has changes which weren't, or was signed before `older_than`; and record up to which change that
    /// was. Returns whether there was anything to publish.
    async fn publish(&self, agent: &Agent, id: &str, older_than: u64) -> Result<bool> {
        let missing = || fault(format!("no record of the status list {id}"));
        let _changing = self.lists()?.changing.lock().await;
        let list = agent.storage().load::<ListRecord>(id).await?.ok_or_else(missing)?.value;
        let Publication { changes, published, signed_at, .. } = agent.storage().load(id).await?.ok_or_else(missing)?.value;
        if changes == published && signed_at >= older_than {
            return Ok(false);
        }
        self.publish_as(agent, self.lists()?, &list).await?;
        let published = |publication: &mut Publication| {
            publication.published = publication.published.max(changes);
            publication.signed_at = now_seconds();
        };
        agent.storage().update(id, published).await.map(|_| true)
    }
}

impl Issuer {
    /// Change a credential's status, and publish the lists that say so before returning. Revoked is for good.
    ///
    /// If this fails after the change was recorded, because a list can't be signed or published, it can be called again,
    /// or left to [`Self::refresh_lists`].
    pub async fn set_status(&self, id: &str, state: State) -> Result<Issuance> {
        let storage = self.agent.storage();
        let mut changed = None;
        let changing = self.inner.lists()?.changing.lock().await;
        for _ in 0..MAX_ATTEMPTS {
            let mut stored = storage.load::<Issuance>(id).await?.ok_or_else(|| AgentError::NotFound(format!("issuance {id}")))?;
            let before = stored.value.state.ok_or_else(|| problem("this credential was issued without a status: it can't be revoked"))?;
            if state == State::Suspended && !stored.value.suspendable {
                return Err(problem("this credential can be revoked, not suspended"));
            }
            if before == State::Revoked && state != State::Revoked {
                return Err(problem("this credential is revoked: that can't be undone"));
            }
            if before == state {
                changed = Some(stored.value);
                break;
            }
            stored.value.state = Some(state);
            let mut writes = vec![stored.put()?];
            for entry in &stored.value.entries {
                let mut publication = storage.load::<Publication>(&entry.list).await?.ok_or_else(|| fault(format!("no record of the status list {}", entry.list)))?;
                publication.value.changes += 1;
                writes.push(publication.put()?);
            }
            match storage.commit(writes).await {
                Err(AgentError::Conflict) => continue,
                done => done?,
            }
            changed = Some(stored.value);
            break;
        }
        drop(changing);
        let issuance = changed.ok_or(AgentError::Conflict)?;
        for entry in &issuance.entries {
            self.inner.publish(&self.agent, &entry.list, 0).await?;
        }
        Ok(issuance)
    }

    /// Publish the lists with changes that weren't, sign those anew that are past half their validity, and make a list
    /// ready for each that is nearly full. Returns how many it published. Goes through all of them, and then fails if one did.
    pub async fn refresh_lists(&self) -> Result<usize> {
        let lists = self.inner.lists()?;
        let storage = self.agent.storage();
        let (mut done, mut failed) = (0, None);
        let half = lists.config.validity.as_secs() / 2;
        for Stored { value: Publication { id, .. }, .. } in storage.select(&vec![]).await? {
            match self.inner.publish(&self.agent, &id, now_seconds().saturating_sub(half)).await {
                Ok(published) => done += usize::from(published),
                Err(error) => {
                    tracing::error!(list = id, %error, "could not publish a status list");
                    failed = Some(error);
                }
            }
        }
        let _turn = lists.turn().await;
        for Stored { value: list, .. } in storage.select::<ListRecord>(&vec![]).await? {
            let last = storage.select::<ListRecord>(&vec![list.used.tag()]).await?.len() == 1;
            if last && list.taken < list.size && u64::from(list.taken) * 5 >= u64::from(list.size) * 4 {
                self.inner.new_list(&self.agent, lists, &list.used).await?;
                done += 1;
            }
        }
        failed.map_or(Ok(done), Err)
    }

    /// Serves the lists that are published in the agent's storage: `/{name}`, to nest at [`ListConfig::url`]'s path.
    pub fn lists_router(&self) -> Router {
        Router::new().route("/{name}", get(serve)).with_state(self.agent.clone())
    }
}

/// Lists published in the agent's own storage.
struct StoredLists(Agent);

#[derive(Serialize, Deserialize)]
struct PublishedList {
    name: String,
    #[serde(flatten)]
    list: SignedList,
    version: u64,
}

impl Entity for PublishedList {
    const KIND: &'static str = "published-status-list";
    fn id(&self) -> String {
        self.name.clone()
    }
}

#[async_trait]
impl ListPublisher for StoredLists {
    async fn published(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>> {
        Ok(self.0.storage().load::<PublishedList>(name).await?.map(|stored| (stored.value.list.body, stored.value.version)))
    }

    async fn publish(&self, name: &str, list: SignedList, over: Option<u64>) -> Result<()> {
        let stored = self.0.storage().load::<PublishedList>(name).await?;
        if stored.as_ref().map(|stored| stored.value.version) != over {
            return Err(AgentError::Conflict);
        }
        let next = PublishedList { name: name.into(), list, version: over.unwrap_or(0) + 1 };
        let write = match stored {
            Some(mut stored) => {
                stored.value = next;
                stored.put()?
            }
            None => Stored::new(next).put()?,
        };
        self.0.storage().commit(vec![write]).await
    }
}

async fn serve(Extracted(agent): Extracted<Agent>, Path(name): Path<String>) -> Response {
    match agent.storage().load::<PublishedList>(&name).await {
        Ok(Some(Stored { value: PublishedList { list, .. }, .. })) => {
            let headers = [(header::CONTENT_TYPE, list.content_type), (header::CACHE_CONTROL, format!("public, max-age={}", list.max_age))];
            (headers, list.body).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::error!(%error, "reading a status list");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
