//! The wallet's records, kept in memory and, optionally, in a file encrypted at rest (see [`crate::vault`]).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use owt_didcomm::did::{did_of, same_did, DidDoc, DidResolver};
use owt_didcomm::{Ed25519KeyPair, SecretsResolver, X25519KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{AgentError, Result};
use crate::backup::BackupSettings;
use crate::vault::{is_encrypted, KeyStore, OsKeychain, SlotKind, Unlock, Vault};

/// A DID we control.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnDid {
    /// The long form of the did:peer:4.
    pub did: String,
    pub short_did: String,
    pub authentication: Ed25519KeyPair,
    pub key_agreement: X25519KeyPair,
    /// The DIDComm v2 service endpoint in the DID document: a URL, a mediator's routing DID, or none.
    #[serde(default)]
    pub service: Option<String>,
    pub created_at: u64,
}

impl OwnDid {
    pub fn authentication_kid(&self) -> String {
        format!("{}#key-1", self.did)
    }
    pub fn key_agreement_kid(&self) -> String {
        format!("{}#key-2", self.did)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectionRole {
    /// We accepted their invitation.
    Invitee,
    /// They accepted our invitation.
    Inviter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectionState {
    /// We sent our first message and have not heard back.
    Requested,
    /// Both sides have sent a message.
    Active,
}

/// A DIDComm v2 connection: a pair of DIDs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Connection {
    pub id: String,
    pub our_did: String,
    pub their_did: String,
    /// DIDs the peer rotated away from (`from_prior`).
    #[serde(default)]
    pub previous_their_dids: Vec<String>,
    /// Our DIDs of this connection before we rotated (we still accept messages to them).
    #[serde(default)]
    pub previous_our_dids: Vec<String>,
    /// The `from_prior` of our last rotation, sent with each message until the peer writes to our new DID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_from_prior: Option<String>,
    pub role: ConnectionRole,
    pub state: ConnectionState,
    /// The out-of-band invitation (message id) the connection came from.
    pub invitation_id: Option<String>,
    /// What the invitation says about the peer (out-of-band 2.0 has no label: its goal).
    pub label: Option<String>,
    pub created_at: u64,
}

impl Connection {
    /// Whether `did` is our DID of this connection, now or before a rotation.
    pub fn is_ours(&self, did: &str) -> bool {
        same_did(&self.our_did, did) || self.previous_our_dids.iter().any(|d| same_did(d, did))
    }
}

/// An out-of-band 2.0 invitation we made.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invitation {
    pub id: String,
    pub did: String,
    pub reusable: bool,
    pub used: bool,
    pub goal: Option<String>,
    pub url: String,
    pub created_at: u64,
}

/// A basic message, sent or received.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BasicMessageRecord {
    pub id: String,
    pub connection_id: String,
    pub sent: bool,
    pub content: String,
    pub created_time: Option<u64>,
    pub thid: Option<String>,
}

/// Our mediator (Coordinate Mediation 2.0).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Mediation {
    /// The connection to the mediator.
    pub connection_id: String,
    /// The mediator's routing DID: the service endpoint of our DIDs.
    pub routing_did: String,
    /// Our DIDs the mediator takes messages for.
    #[serde(default)]
    pub recipient_dids: Vec<String>,
    /// Whether we asked for live delivery (re-asked when the WebSocket reopens).
    #[serde(default)]
    pub live_delivery: bool,
    pub granted_at: u64,
}

/// A key a credential is bound to (its `cnf`): a fresh Ed25519 key per credential, named by a did:key or a JWK.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HolderKey {
    pub id: String,
    /// The DID URL of the key, when the binding names it by DID.
    pub kid: Option<String>,
    /// The public JWK, when the binding carries the key itself.
    pub jwk: Option<Value>,
    /// Ed25519, or P-256 for an OpenID4VCI issuer that takes ES256 proofs only.
    pub key: owt_didcomm::SigningKey,
    pub created_at: u64,
}

/// A credential we hold.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialRecord {
    pub id: String,
    pub connection_id: Option<String>,
    pub exchange_id: Option<String>,
    /// The [`HolderKey`] it is bound to.
    pub holder_key_id: Option<String>,
    pub credential: StoredCredential,
    pub received_at: u64,
    /// Its last status check, if it has a status (revocation, suspension).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<crate::status::CredentialStatus>,
    /// What trust registries said about its issuer, at the last check (see [`crate::trqp`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_trust: Option<crate::trqp::IssuerTrust>,
}

impl CredentialRecord {
    /// Whether it may be presented: not known to be revoked or suspended.
    pub fn is_usable(&self) -> bool {
        if let StoredCredential::Mdoc(doc) = &self.credential {
            let now = owt_didcomm::message::now_seconds();
            if now < doc.valid_from || now >= doc.valid_until || (doc.status.is_some()
                && !matches!(self.status.as_ref().and_then(|s| s.status.as_ref()), Some(owt_vc::status::Status::Valid))) {
                return false;
            }
        }
        self.status.as_ref().is_none_or(crate::status::CredentialStatus::is_usable)
    }
}

/// A held credential in any format. Untagged, so records saved before JSON-LD support still read.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StoredCredential {
    Mdoc(owt_vc::mdoc::VerifiedMdoc),
    SdJwt(owt_vc::VerifiedSdJwt),
    JsonLd(owt_vc::VerifiedLdCredential),
    Sd(owt_vc::sdvc::VerifiedSdCredential),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialFormat {
    #[serde(rename = "mso_mdoc")]
    Mdoc,
    /// SD-JWT VC (`dc+sd-jwt`, Aries RFC 0884).
    #[default]
    SdJwtVc,
    /// W3C JSON-LD with a Linked Data Proof (Aries RFC 0593).
    JsonLd,
    /// W3C VC 2.0 with selective disclosure (`ecdsa-sd-2023`, Utopia World's `utopia/sd-vc@v1`).
    SdVc,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProofFormat {
    #[default]
    Dcql,
    /// DIF Presentation Exchange, answered with a JSON-LD presentation.
    PresentationExchange,
    /// Utopia World's `utopia/sd-vp-request@v1`: claims by JSON pointer, answered with derived credentials.
    SdVp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialExchangeState {
    /// We proposed a credential; its offer is accepted when it is what we proposed.
    ProposalSent,
    OfferReceived,
    RequestSent,
    Done,
    Declined,
    Abandoned,
}

/// An Issue Credential 2.0 exchange, as holder.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialExchange {
    pub id: String,
    pub thid: String,
    pub connection_id: String,
    #[serde(default)]
    pub format: CredentialFormat,
    pub state: CredentialExchangeState,
    pub comment: Option<String>,
    /// The offer. SD-JWT VC: the claims of the credential (`credential`), which of them are selectively
    /// disclosable, binding. JSON-LD: the credential to be signed and the proof `options`; while a proposal of
    /// ours is out, what we proposed. Selective disclosure: `credential`, `challenge`, `domain`.
    pub offer: Value,
    pub holder_key_id: Option<String>,
    pub credential_id: Option<String>,
    pub error: Option<String>,
    pub created_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProofExchangeState {
    RequestReceived,
    PresentationSent,
    Done,
    Declined,
    Abandoned,
}

/// A Present Proof 2.0 exchange, as prover.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofExchange {
    pub id: String,
    pub thid: String,
    pub connection_id: String,
    #[serde(default)]
    pub format: ProofFormat,
    pub state: ProofExchangeState,
    pub comment: Option<String>,
    /// The request. DCQL: `dcql_query`, `nonce`, `audience`. Presentation Exchange: `presentation_definition`
    /// and `options` (`challenge`, `domain`). Selective disclosure: `query`, `challenge`, `domain`.
    pub request: Value,
    /// What we presented: for each Credential Query, the credential and the claims disclosed.
    pub shared: Option<Value>,
    pub error: Option<String>,
    pub created_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WalletData {
    #[serde(default)]
    pub holder_keys: Vec<HolderKey>,
    /// The one of `holder_keys` that selective-disclosure credentials are all bound to (see [`crate::sdvc`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sd_holder_key_id: Option<String>,
    #[serde(default)]
    pub credentials: Vec<CredentialRecord>,
    #[serde(default)]
    pub credential_exchanges: Vec<CredentialExchange>,
    #[serde(default)]
    pub proof_exchanges: Vec<ProofExchange>,
    /// JSON-LD contexts fetched for credentials, kept so a credential reads the same later.
    #[serde(default)]
    pub jsonld_contexts: BTreeMap<String, Value>,
    #[serde(default)]
    pub mediation: Option<Mediation>,
    /// Mediators we moved away from that still hold DIDs of ours (messages may still arrive there).
    #[serde(default)]
    pub retired_mediations: Vec<Mediation>,
    #[serde(default)]
    pub dids: Vec<OwnDid>,
    #[serde(default)]
    pub connections: Vec<Connection>,
    #[serde(default)]
    pub invitations: Vec<Invitation>,
    #[serde(default)]
    pub basic_messages: Vec<BasicMessageRecord>,
    /// Long forms of peers' did:peer:4, by short form: a peer may name its DID in the short form once it sent the long.
    #[serde(default)]
    pub long_forms: BTreeMap<String, String>,
    /// OpenID4VCI credential offers (see [`crate::oid4vci`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub openid_offers: Vec<crate::oid4vci::OpenIdOffer>,
    /// OpenID4VP presentation requests (see [`crate::oid4vp`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub openid_requests: Vec<crate::oid4vp::OpenIdRequest>,
    /// Certificates trusted to vouch for OpenID4VP verifiers (see [`crate::oid4vp`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_certificates: Vec<crate::oid4vp::TrustedCertificate>,
    /// CAWG certificate enrollments and the signing certificates they got (see [`crate::cawg`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enrollments: Vec<crate::cawg::Enrollment>,
    /// Governance frameworks whose trust registries the user trusts (see [`crate::trqp`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_frameworks: Vec<crate::trqp::TrustFramework>,
    /// CAWG Sign-off exchanges (see [`crate::signoff`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signoffs: Vec<crate::signoff::Signoff>,
    /// Delegations we granted in CAWG Sign-off, with the notices of what was signed under them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<crate::signoff::Grant>,
    /// Backups, if set up (see [`crate::backup`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupSettings>,
}

/// The wallet file and the key that encrypts it.
struct WalletFile {
    path: PathBuf,
    vault: Vault,
    /// The key store the wallet key is in, when the wallet was opened from one or added to one.
    key_store: Option<Arc<dyn KeyStore>>,
}

pub struct Store {
    file: Option<WalletFile>,
    /// Whether opening found a plaintext wallet (from before encryption) and encrypted it.
    migrated: bool,
    /// The folder backup: when this run last wrote it, and why the last write failed.
    backup_state: std::sync::Mutex<(Option<u64>, Option<String>)>,
    pub data: WalletData,
}

impl Store {
    pub fn in_memory() -> Self {
        Self { file: None, migrated: false, backup_state: Default::default(), data: WalletData::default() }
    }

    /// Opens the wallet at `path` with `unlock`, or creates it there (reachable through `unlock`). A plaintext wallet
    /// from an earlier version is encrypted in place.
    pub fn open(path: &Path, unlock: &Unlock) -> Result<Self> {
        let key_store = match unlock {
            Unlock::KeyStore(store) => Some(store.clone()),
            Unlock::Passphrase(_) => None,
        };
        let bytes = match std::fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let (vault, data, migrated) = match bytes {
            Some(bytes) if is_encrypted(&bytes) => {
                let (vault, json) = Vault::open(&bytes, unlock)?;
                (vault, serde_json::from_slice(&json).map_err(|e| AgentError::Storage(e.to_string()))?, false)
            }
            Some(bytes) => {
                let data = serde_json::from_slice(&bytes).map_err(|e| AgentError::Storage(e.to_string()))?;
                (Vault::create(unlock)?, data, true)
            }
            None => (Vault::create(unlock)?, WalletData::default(), false),
        };
        let store = Self {
            file: Some(WalletFile { path: path.to_path_buf(), vault, key_store }),
            migrated,
            backup_state: Default::default(),
            data,
        };
        if migrated {
            store.save()?;
            tracing::warn!(path = %path.display(), "encrypted a plaintext wallet; copies of the old file (backups) still hold its keys");
        }
        Ok(store)
    }

    /// A new wallet file at `path` holding `data`, with a new key reachable through `unlock` (a restored backup).
    pub fn create(path: &Path, unlock: &Unlock, data: WalletData) -> Result<Self> {
        let key_store = match unlock {
            Unlock::KeyStore(store) => Some(store.clone()),
            Unlock::Passphrase(_) => None,
        };
        let store = Self {
            file: Some(WalletFile { path: path.to_path_buf(), vault: Vault::create(unlock)?, key_store }),
            migrated: false,
            backup_state: Default::default(),
            data,
        };
        store.save()?;
        Ok(store)
    }

    /// Writes the wallet file, then the backup in the backup folder, if there is one. A backup that can't be written
    /// (a missing drive, say) doesn't fail the save: [`Store::backup_error`] says why.
    pub fn save(&self) -> Result<()> {
        if let Some(file) = &self.file {
            let json = zeroize::Zeroizing::new(serde_json::to_vec(&self.data).map_err(|e| AgentError::Storage(e.to_string()))?);
            write_private(&file.path, &file.vault.seal(&json)?)?;
        }
        if let Some(settings) = &self.data.backup {
            if let Some(folder) = &settings.folder {
                let written = settings.seal(&self.data).and_then(|sealed| write_private(&folder.join(settings.file_name()), &sealed));
                let mut state = self.backup_state.lock().unwrap();
                match written {
                    Ok(()) => *state = (Some(owt_didcomm::message::now_seconds()), None),
                    Err(error) => {
                        tracing::warn!(%error, folder = %folder.display(), "could not write the backup");
                        state.1 = Some(error.to_string());
                    }
                }
            }
        }
        Ok(())
    }

    /// When this run of the wallet last wrote the backup folder.
    pub fn last_backup_at(&self) -> Option<u64> {
        self.backup_state.lock().unwrap().0
    }

    /// Why the last write to the backup folder failed, if it did.
    pub fn backup_error(&self) -> Option<String> {
        self.backup_state.lock().unwrap().1.clone()
    }

    /// Whether opening encrypted a plaintext wallet from an earlier version.
    pub fn migrated_from_plaintext(&self) -> bool {
        self.migrated
    }

    /// The ways the wallet file opens (none for a wallet in memory).
    pub fn unlock_methods(&self) -> Vec<SlotKind> {
        self.file.as_ref().map(|f| f.vault.slots()).unwrap_or_default()
    }

    /// Lets `unlock` open the wallet too (replacing a passphrase changes it), and saves.
    pub fn add_unlock(&mut self, unlock: &Unlock) -> Result<()> {
        let file = self.file.as_mut().ok_or_else(|| AgentError::Storage("the wallet is in memory".into()))?;
        file.vault.add_slot(unlock)?;
        if let Unlock::KeyStore(store) = unlock {
            file.key_store = Some(store.clone());
        }
        self.save()
    }

    /// Stops `kind` from opening the wallet, and saves. Taking it off the keychain deletes the keychain entry.
    pub fn remove_unlock(&mut self, kind: SlotKind) -> Result<()> {
        let file = self.file.as_mut().ok_or_else(|| AgentError::Storage("the wallet is in memory".into()))?;
        let key_store: Option<Arc<dyn KeyStore>> = match (&file.key_store, file.vault.keychain_service()) {
            (Some(store), _) => Some(store.clone()),
            (None, Some(service)) => Some(Arc::new(OsKeychain::with_service(&service))),
            (None, None) => None,
        };
        file.vault.remove_slot(kind, key_store.as_deref())?;
        if kind == SlotKind::Keychain {
            file.key_store = None;
        }
        self.save()
    }

    /// Whether a connection or a live invitation still uses our DID `did`.
    pub fn did_in_use(&self, did: &str) -> bool {
        self.data.connections.iter().any(|c| same_did(&c.our_did, did))
            || self.data.invitations.iter().any(|i| same_did(&i.did, did) && (i.reusable || !i.used))
    }

    /// The mediation (current or retired) that has connection `connection_id` to its mediator.
    pub fn mediation_mut(&mut self, connection_id: &str) -> Option<&mut Mediation> {
        let data = &mut self.data;
        data.mediation.iter_mut().chain(data.retired_mediations.iter_mut()).find(|m| m.connection_id == connection_id)
    }

    pub fn own_did(&self, did: &str) -> Option<&OwnDid> {
        self.data.dids.iter().find(|d| same_did(&d.did, did))
    }

    pub fn connection(&self, id: &str) -> Result<&Connection> {
        self.data
            .connections
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| AgentError::NotFound(format!("connection {id}")))
    }

    pub fn connection_mut(&mut self, id: &str) -> Result<&mut Connection> {
        self.data
            .connections
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| AgentError::NotFound(format!("connection {id}")))
    }

    /// Remember the long form of a peer's did:peer:4.
    pub fn remember_did(&mut self, did: &str) {
        if let Some(short) = owt_didcomm::did::peer::peer4_short_form(did) {
            if owt_didcomm::did::peer::is_peer4_long_form(did) {
                self.data.long_forms.insert(short, did.to_string());
            }
        }
    }

    /// The long form of a did:peer:4 we know, or the DID as it is.
    pub fn long_form(&self, did: &str) -> String {
        let did = did_of(did);
        owt_didcomm::did::peer::peer4_short_form(did)
            .and_then(|short| {
                self.data
                    .long_forms
                    .get(&short)
                    .cloned()
                    .or_else(|| self.data.dids.iter().find(|d| d.short_did == short).map(|d| d.did.clone()))
            })
            .unwrap_or_else(|| did.to_string())
    }
}

/// Writes `bytes` to `path` readable by its owner only, through a temporary file, so a crash leaves the old file.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out = options.open(&tmp)?;
        out.write_all(bytes)?;
        out.sync_all()?;
    }
    std::fs::rename(tmp, path)?;
    Ok(())
}

impl DidResolver for Store {
    fn resolve(&self, did: &str) -> owt_didcomm::Result<DidDoc> {
        owt_didcomm::did::resolve_local(&self.long_form(did))
    }
}

impl SecretsResolver for Store {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        let (did, fragment) = kid.split_once('#')?;
        let own = self.own_did(did)?;
        (fragment == "key-2").then(|| own.key_agreement.clone())
    }
}
