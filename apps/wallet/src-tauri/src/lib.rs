//! Open Wallet: a Tauri window over [`owt_holder::Agent`].
//!
//! The wallet file is `wallet.owt` in the app's data folder, encrypted; the window opens it with the OS keychain or,
//! for a wallet that only has one, its passphrase (`open_wallet`). Agent events reach the window as `agent-event`.
//!
//! The app doesn't listen for DIDComm messages (a desktop is usually behind NAT): peers reach it through a mediator.
//! For local testing, `OWT_BIND=127.0.0.1:7070` opens an HTTP endpoint instead, and `OWT_HOSTS` maps published hosts to
//! services on this machine ([`owt_holder::Hosts`]).

mod links;

use std::collections::BTreeMap;
use std::path::PathBuf;

use owt_holder::{
    backup, Agent, AgentConfig, BackupStatus, BasicMessageRecord, Connection, CredentialExchange, CredentialSummary, Hosts, Invitation, Mediation,
    Migration, ProofExchange, SharedCredential, SlotKind, TransactionType, Unlock,
};
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Builder, Emitter, Manager, Runtime, State};
use tokio::sync::RwLock;

type CmdResult<T> = Result<T, String>;

struct Wallet {
    path: PathBuf,
    agent: RwLock<Option<Agent>>,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

async fn agent(wallet: &State<'_, Wallet>) -> CmdResult<Agent> {
    wallet.agent.read().await.clone().ok_or_else(|| "the wallet is locked".to_string())
}

#[derive(Serialize)]
struct Status {
    /// Whether the wallet is open.
    open: bool,
    /// Whether a wallet file exists yet (when locked: open it, or make a new one).
    exists: bool,
    path: String,
    unlock_methods: Vec<SlotKind>,
    mediation: Option<Mediation>,
    endpoint: Option<String>,
    /// Opening found a plaintext wallet from an earlier version and encrypted it.
    migrated: bool,
    /// Backups, if set up.
    backup: Option<BackupStatus>,
}

async fn status_of(wallet: &Wallet) -> Status {
    let agent = wallet.agent.read().await.clone();
    Status {
        open: agent.is_some(),
        exists: wallet.path.exists(),
        path: wallet.path.display().to_string(),
        unlock_methods: agent.as_ref().map(Agent::unlock_methods).unwrap_or_default(),
        mediation: agent.as_ref().and_then(Agent::mediation),
        endpoint: agent.as_ref().and_then(|agent| agent.endpoint()),
        migrated: agent.as_ref().is_some_and(Agent::migrated_from_plaintext),
        backup: agent.as_ref().and_then(Agent::backup_status),
    }
}

#[tauri::command]
async fn status(wallet: State<'_, Wallet>) -> CmdResult<Status> {
    Ok(status_of(&wallet).await)
}

/// Where the system keeps keys for apps: that of Android is behind a plugin.
#[cfg(target_os = "android")]
fn keystore<R: Runtime>(app: &AppHandle<R>) -> std::sync::Arc<tauri_plugin_owt_keystore::Keystore<R>> {
    app.state::<std::sync::Arc<tauri_plugin_owt_keystore::Keystore<R>>>().inner().clone()
}

fn keychain<R: Runtime>(_app: &AppHandle<R>) -> Unlock {
    #[cfg(target_os = "android")]
    return Unlock::KeyStore(keystore(_app));
    #[cfg(not(target_os = "android"))]
    Unlock::os_keychain()
}

fn config<R: Runtime>(_app: &AppHandle<R>, wallet: PathBuf, unlock: Unlock) -> AgentConfig {
    AgentConfig {
        data_file: Some(wallet),
        unlock: Some(unlock),
        hosts: Hosts::from_env(),
        transaction_types: TransactionType::known(),
        #[cfg(target_os = "android")]
        chip: Some(keystore(_app)),
        ..Default::default()
    }
}

/// Opens the wallet: from the keychain without a passphrase, else with it. A new wallet's key goes to the keychain,
/// or, given a passphrase, behind it only.
#[tauri::command]
async fn open_wallet<R: Runtime>(app: AppHandle<R>, wallet: State<'_, Wallet>, passphrase: Option<String>) -> CmdResult<Status> {
    let mut slot = wallet.agent.write().await;
    if slot.is_none() {
        let unlock = match passphrase {
            Some(p) if !p.is_empty() => Unlock::passphrase(p),
            _ => keychain(&app),
        };
        let config = config(&app, wallet.path.clone(), unlock);
        // Argon2id and the keychain block: off the async workers
        let agent = tokio::task::spawn_blocking(move || Agent::open(config)).await.map_err(err)?.map_err(err)?;
        start(&app, &agent).await;
        *slot = Some(agent);
    }
    drop(slot);
    Ok(status_of(&wallet).await)
}

/// Makes the wallet from a backup file, with its recovery key, and opens it. The restored wallet gets a new key: in
/// the keychain, or behind `passphrase` if given.
#[tauri::command]
async fn restore_backup<R: Runtime>(
    app: AppHandle<R>,
    wallet: State<'_, Wallet>,
    file: String,
    recovery_key: String,
    passphrase: Option<String>,
) -> CmdResult<Status> {
    let mut slot = wallet.agent.write().await;
    if slot.is_some() {
        return Err("a wallet is open; restoring makes a new one".into());
    }
    let unlock = match passphrase {
        Some(p) if p.chars().count() >= 8 => Unlock::passphrase(p),
        Some(p) if !p.is_empty() => return Err("use at least 8 characters".into()),
        _ => keychain(&app),
    };
    let path = wallet.path.clone();
    let config = config(&app, path.clone(), unlock.clone());
    let agent = tokio::task::spawn_blocking(move || {
        let bytes = std::fs::read(&file).map_err(|e| format!("cannot read {file}: {e}"))?;
        backup::restore(&bytes, &recovery_key, &path, &unlock).map_err(err)?;
        Agent::open(config).map_err(err)
    })
    .await
    .map_err(err)??;
    start(&app, &agent).await;
    *slot = Some(agent);
    drop(slot);
    Ok(status_of(&wallet).await)
}

/// Forwards events to the window and brings the transports up.
async fn start<R: Runtime>(app: &AppHandle<R>, agent: &Agent) {
    let mut events = agent.subscribe();
    let window = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            match events.recv().await {
                Ok(event) => {
                    let _ = window.emit("agent-event", &event);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });
    if let Ok(bind) = std::env::var("OWT_BIND") {
        match bind.parse() {
            Ok(addr) => {
                if let Err(e) = agent.start_http_inbound(addr).await {
                    tracing::warn!("OWT_BIND {bind}: {e}");
                }
            }
            Err(e) => tracing::warn!("OWT_BIND {bind}: {e}"),
        }
    }
    let agent = agent.clone();
    tauri::async_runtime::spawn(async move {
        agent.resume_live_delivery().await;
        let mut picked_up = std::time::Instant::now();
        loop {
            // Now and then with live delivery too: the mediator may have stopped pushing, and neither side would know
            let due = !agent.live_delivery_connected() || picked_up.elapsed() >= LIVE_PICKUP_INTERVAL;
            if agent.mediation().is_some() && due {
                picked_up = std::time::Instant::now();
                if let Err(e) = agent.pickup().await {
                    tracing::debug!("pickup: {e}");
                }
            }
            tokio::time::sleep(pickup_interval()).await;
        }
    });
}

/// How often to pick up although the mediator pushes messages to us.
const LIVE_PICKUP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// How often to pick up from a mediator without live delivery: `OWT_PICKUP_SECONDS`, else 20 s.
pub fn pickup_interval() -> std::time::Duration {
    let seconds = std::env::var("OWT_PICKUP_SECONDS").ok().and_then(|s| s.parse().ok()).filter(|s| *s >= 1);
    std::time::Duration::from_secs(seconds.unwrap_or(20))
}

// Security of the wallet file

#[tauri::command]
async fn set_passphrase(wallet: State<'_, Wallet>, passphrase: String) -> CmdResult<Vec<SlotKind>> {
    if passphrase.chars().count() < 8 {
        return Err("use at least 8 characters".into());
    }
    let agent = agent(&wallet).await?;
    tokio::task::spawn_blocking(move || {
        agent.add_unlock(&Unlock::passphrase(passphrase))?;
        Ok(agent.unlock_methods())
    })
    .await
    .map_err(err)?
    .map_err(|e: owt_holder::AgentError| e.to_string())
}

#[tauri::command]
async fn use_keychain<R: Runtime>(app: AppHandle<R>, wallet: State<'_, Wallet>, on: bool) -> CmdResult<Vec<SlotKind>> {
    let agent = agent(&wallet).await?;
    let keychain = keychain(&app);
    tokio::task::spawn_blocking(move || {
        if on {
            agent.add_unlock(&keychain)?;
        } else {
            agent.remove_unlock(SlotKind::Keychain)?;
        }
        Ok(agent.unlock_methods())
    })
    .await
    .map_err(err)?
    .map_err(|e: owt_holder::AgentError| e.to_string())
}

#[tauri::command]
async fn remove_passphrase(wallet: State<'_, Wallet>) -> CmdResult<Vec<SlotKind>> {
    let agent = agent(&wallet).await?;
    agent.remove_unlock(SlotKind::Passphrase).map_err(err)?;
    Ok(agent.unlock_methods())
}

// Connections and messages

#[tauri::command]
async fn connections(wallet: State<'_, Wallet>) -> CmdResult<Vec<Connection>> {
    Ok(agent(&wallet).await?.connections())
}

#[tauri::command]
async fn create_invitation(wallet: State<'_, Wallet>, goal: Option<String>, reusable: bool) -> CmdResult<Invitation> {
    agent(&wallet).await?.create_invitation(goal.as_deref().filter(|g| !g.is_empty()), None, reusable).await.map_err(err)
}

#[tauri::command]
async fn accept_invitation(wallet: State<'_, Wallet>, invitation: String) -> CmdResult<Connection> {
    agent(&wallet).await?.accept_invitation(invitation.trim()).await.map_err(err)
}

/// The agents that act for the person or ask to, the sites they ask about, and the sites' requests they passed on.
#[tauri::command]
async fn agents(wallet: State<'_, Wallet>) -> CmdResult<serde_json::Value> {
    let agent = agent(&wallet).await?;
    Ok(serde_json::json!({ "agents": agent.agents(), "questions": agent.site_questions(), "approvals": agent.approvals() }))
}

#[tauri::command]
async fn answer_agent(wallet: State<'_, Wallet>, connection_id: String, allowed: bool) -> CmdResult<()> {
    agent(&wallet).await?.answer_agent(&connection_id, allowed).await.map_err(err)
}

#[tauri::command]
async fn answer_site(wallet: State<'_, Wallet>, id: String, allowed: bool) -> CmdResult<()> {
    agent(&wallet).await?.answer_site(&id, allowed).await.map_err(err)
}

#[tauri::command]
async fn remove_agent_site(wallet: State<'_, Wallet>, connection_id: String, site: String) -> CmdResult<()> {
    agent(&wallet).await?.remove_agent_site(&connection_id, &site).await.map_err(err)
}

#[tauri::command]
async fn disconnect_agent(wallet: State<'_, Wallet>, connection_id: String) -> CmdResult<()> {
    agent(&wallet).await?.disconnect_agent(&connection_id).await.map_err(err)
}

/// Take back the agreement to a site's terms.
#[tauri::command]
async fn withdraw_agreement(wallet: State<'_, Wallet>, id: String) -> CmdResult<()> {
    agent(&wallet).await?.withdraw_agreement(&id).await.map_err(err)
}

#[tauri::command]
async fn delete_connection(wallet: State<'_, Wallet>, connection_id: String) -> CmdResult<()> {
    // An agent is told that it may not act for the person any more, if it can be
    if let Err(error) = agent(&wallet).await?.disconnect_agent(&connection_id).await {
        tracing::warn!(%error, "could not tell the agent");
    }
    agent(&wallet).await?.delete_connection(&connection_id).await.map_err(err)
}

#[tauri::command]
async fn messages(wallet: State<'_, Wallet>, connection_id: Option<String>) -> CmdResult<Vec<BasicMessageRecord>> {
    Ok(agent(&wallet).await?.basic_messages(connection_id.as_deref()))
}

#[tauri::command]
async fn send_message(wallet: State<'_, Wallet>, connection_id: String, content: String) -> CmdResult<BasicMessageRecord> {
    agent(&wallet).await?.send_basic_message(&connection_id, &content).await.map_err(err)
}

#[tauri::command]
async fn ping(wallet: State<'_, Wallet>, connection_id: String) -> CmdResult<()> {
    agent(&wallet).await?.send_ping(&connection_id).await.map(|_| ()).map_err(err)
}

// Mediator

#[tauri::command]
async fn connect_mediator(wallet: State<'_, Wallet>, invitation: String) -> CmdResult<Migration> {
    let agent = agent(&wallet).await?;
    let (_, migration) = agent.connect_mediator(invitation.trim()).await.map_err(err)?;
    if let Err(e) = agent.start_live_delivery().await {
        tracing::warn!("live delivery: {e}");
    }
    Ok(migration)
}

#[tauri::command]
async fn pickup(wallet: State<'_, Wallet>) -> CmdResult<usize> {
    agent(&wallet).await?.pickup().await.map_err(err)
}

#[tauri::command]
async fn set_live_delivery(wallet: State<'_, Wallet>, on: bool) -> CmdResult<()> {
    let agent = agent(&wallet).await?;
    if on { agent.start_live_delivery().await } else { agent.stop_live_delivery().await }.map_err(err)
}

// Backups

/// Sets up backups (into `folder`, if given) and returns the new recovery key, to show once.
#[tauri::command]
async fn set_up_backup(wallet: State<'_, Wallet>, folder: Option<String>) -> CmdResult<String> {
    let agent = agent(&wallet).await?;
    let key = tokio::task::spawn_blocking(move || agent.set_up_backup(folder.map(PathBuf::from))).await.map_err(err)?;
    key.map(|k| k.display()).map_err(err)
}

#[tauri::command]
async fn set_backup_folder(wallet: State<'_, Wallet>, folder: Option<String>) -> CmdResult<()> {
    agent(&wallet).await?.set_backup_folder(folder.map(PathBuf::from)).map_err(err)
}

#[tauri::command]
async fn export_backup(wallet: State<'_, Wallet>, path: String) -> CmdResult<()> {
    agent(&wallet).await?.export_backup(std::path::Path::new(&path)).map_err(err)
}

#[tauri::command]
async fn turn_off_backup(wallet: State<'_, Wallet>) -> CmdResult<()> {
    agent(&wallet).await?.turn_off_backup().map_err(err)
}

// Credentials

#[tauri::command]
async fn credentials(wallet: State<'_, Wallet>) -> CmdResult<Vec<CredentialSummary>> {
    Ok(agent(&wallet).await?.credentials())
}

/// A credential as issued: the JSON-LD document, or the SD-JWT.
#[tauri::command]
async fn credential_detail(wallet: State<'_, Wallet>, id: String) -> CmdResult<Value> {
    let agent = agent(&wallet).await?;
    match agent.credential_document(&id) {
        Ok(document) => Ok(document),
        Err(_) => agent.credential_sd_jwt(&id).map(Value::String).map_err(err),
    }
}

#[tauri::command]
async fn delete_credential(wallet: State<'_, Wallet>, id: String) -> CmdResult<()> {
    agent(&wallet).await?.delete_credential(&id).map_err(err)
}

/// Check a credential's status with its issuer now (`null` if it has none).
#[tauri::command]
async fn check_credential_status(wallet: State<'_, Wallet>, id: String) -> CmdResult<Option<owt_holder::status::CredentialStatus>> {
    let agent = agent(&wallet).await?;
    // Asked for by the user: fetch the list again rather than trust the cached one
    agent.forget_status_lists();
    agent.check_credential_status(&id).await.map_err(err)
}

/// Check every credential that has a status; returns how many are revoked or suspended.
#[tauri::command]
async fn check_credential_statuses(wallet: State<'_, Wallet>) -> CmdResult<usize> {
    agent(&wallet).await?.check_credential_statuses().await.map_err(err)
}

#[tauri::command]
async fn credential_exchanges(wallet: State<'_, Wallet>) -> CmdResult<Vec<CredentialExchange>> {
    Ok(agent(&wallet).await?.credential_exchanges())
}

#[tauri::command]
async fn accept_offer(wallet: State<'_, Wallet>, id: String) -> CmdResult<CredentialExchange> {
    agent(&wallet).await?.accept_credential_offer(&id).await.map_err(err)
}

#[tauri::command]
async fn decline_offer(wallet: State<'_, Wallet>, id: String) -> CmdResult<()> {
    agent(&wallet).await?.decline_credential_offer(&id, None).await.map(|_| ()).map_err(err)
}

#[tauri::command]
async fn openid_offers(wallet: State<'_, Wallet>) -> CmdResult<Vec<Value>> {
    Ok(agent(&wallet).await?.openid_offers().iter().map(|o| o.public()).collect())
}

/// Read an OpenID4VCI offer link: the offer waits in Requests for the user.
#[tauri::command]
async fn receive_openid_offer(wallet: State<'_, Wallet>, link: String) -> CmdResult<Value> {
    agent(&wallet).await?.receive_openid_offer(&link).await.map(|o| o.public()).map_err(err)
}

#[tauri::command]
async fn accept_openid_offer(wallet: State<'_, Wallet>, id: String, tx_code: Option<String>) -> CmdResult<Value> {
    agent(&wallet).await?.accept_openid_offer(&id, tx_code.as_deref()).await.map(|o| o.public()).map_err(err)
}

/// Ask an offer's issuer again for the credentials it gives later.
#[tauri::command]
async fn collect_openid_offer(wallet: State<'_, Wallet>, id: String) -> CmdResult<Value> {
    agent(&wallet).await?.collect_openid_offer(&id).await.map(|o| o.public()).map_err(err)
}

/// Ask all issuers that give credentials later and are due; returns how many credentials came.
#[tauri::command]
async fn collect_openid_offers(wallet: State<'_, Wallet>) -> CmdResult<usize> {
    Ok(agent(&wallet).await?.collect_openid_offers().await)
}

#[tauri::command]
async fn decline_openid_offer(wallet: State<'_, Wallet>, id: String) -> CmdResult<()> {
    agent(&wallet).await?.decline_openid_offer(&id).map(|_| ()).map_err(err)
}

#[tauri::command]
async fn openid_requests(wallet: State<'_, Wallet>) -> CmdResult<Vec<Value>> {
    Ok(agent(&wallet).await?.openid_requests().iter().map(|r| r.public()).collect())
}

/// Read an OpenID4VP request link: the request waits in Requests for the user.
#[tauri::command]
async fn receive_openid_request(wallet: State<'_, Wallet>, link: String) -> CmdResult<Value> {
    agent(&wallet).await?.receive_openid_request(&link).await.map(|r| r.public()).map_err(err)
}

#[tauri::command]
async fn openid_request_preview(wallet: State<'_, Wallet>, id: String) -> CmdResult<Value> {
    let preview = agent(&wallet).await?.openid_request_preview(&id, &Default::default()).map_err(err)?;
    Ok(serde_json::to_value(preview).unwrap_or_default())
}

/// `chosen` is what the window showed: the credential for each query.
#[tauri::command]
async fn present_openid_request(wallet: State<'_, Wallet>, id: String, chosen: BTreeMap<String, String>) -> CmdResult<Value> {
    agent(&wallet).await?.accept_openid_request(&id, &chosen).await.map(|r| r.public()).map_err(err)
}

#[tauri::command]
async fn decline_openid_request(wallet: State<'_, Wallet>, id: String) -> CmdResult<()> {
    agent(&wallet).await?.decline_openid_request(&id).await.map(|_| ()).map_err(err)
}

/// The certificates verifiers and issuers are trusted through (their CAs, or their own).
#[tauri::command]
async fn trusted_certificates(wallet: State<'_, Wallet>) -> CmdResult<Vec<owt_holder::oid4vp::TrustedCertificate>> {
    Ok(agent(&wallet).await?.trusted_certificates())
}

/// Trust a certificate for the verifiers, or the issuers (`uses`; verifiers if not given), that chain to it: given as
/// text (PEM, or base64 DER) or as a file (PEM or DER).
#[tauri::command]
async fn trust_certificate(
    wallet: State<'_, Wallet>,
    certificate: Option<String>,
    path: Option<PathBuf>,
    uses: Option<Vec<owt_holder::oid4vp::TrustUse>>,
) -> CmdResult<owt_holder::oid4vp::TrustedCertificate> {
    let text = match (certificate, path) {
        (Some(text), _) => text,
        (None, Some(path)) => {
            let bytes = std::fs::read(&path).map_err(|e| format!("couldn't read {}: {e}", path.display()))?;
            match String::from_utf8(bytes) {
                Ok(pem) if pem.contains("-----BEGIN") => pem,
                Ok(text) => text,
                // DER: the agent reads base64
                Err(e) => owt_holder::oid4vp::der_to_base64(e.as_bytes()),
            }
        }
        (None, None) => return Err("give a certificate".into()),
    };
    let uses = uses.unwrap_or_else(|| vec![owt_holder::oid4vp::TrustUse::Verifiers]);
    agent(&wallet).await?.trust_certificate_for(&text, &uses).map_err(err)
}

/// CAWG certificate enrollments and the signing certificates they got.
#[tauri::command]
async fn enrollments(wallet: State<'_, Wallet>) -> CmdResult<Vec<Value>> {
    Ok(agent(&wallet).await?.enrollments().iter().map(owt_holder::Enrollment::public).collect())
}

/// Ask a CA (its invitation) for a signing certificate for a new key, for `email`; with `renews`, renewing that
/// enrollment's certificate.
#[tauri::command]
async fn enroll_certificate(wallet: State<'_, Wallet>, invitation: String, email: String, renews: Option<String>) -> CmdResult<Value> {
    agent(&wallet).await?.enroll_certificate(&invitation, &email, renews.as_deref()).await.map(|e| e.public()).map_err(err)
}

/// What the CA at `url` offers (its invitation, or any address of its site): per offer, what will be public, what only the
/// CA sees, and what it keeps.
#[tauri::command]
async fn ca_offers(wallet: State<'_, Wallet>, url: String) -> CmdResult<Value> {
    agent(&wallet).await?.ca_offers(&url).await.map(|o| o.public()).map_err(err)
}

/// Ask a CA (its invitation) for a certificate under one of its offers, in the version (`sha256`) that was shown.
#[tauri::command]
async fn enroll_with_offer(wallet: State<'_, Wallet>, invitation: String, offer: String, sha256: String) -> CmdResult<Value> {
    agent(&wallet).await?.enroll_with_offer(&invitation, &offer, &sha256).await.map(|e| e.public()).map_err(err)
}

/// Approve the certificate and the agreement that were shown: `preview` is the digest of the preview.
#[tauri::command]
async fn approve_certificate(wallet: State<'_, Wallet>, id: String, preview: String) -> CmdResult<Value> {
    agent(&wallet).await?.approve_certificate(&id, &preview).await.map(|e| e.public()).map_err(err)
}

#[tauri::command]
async fn submit_enrollment_code(wallet: State<'_, Wallet>, id: String, code: String, matches: bool) -> CmdResult<Value> {
    agent(&wallet).await?.submit_enrollment_code(&id, &code, matches).await.map(|e| e.public()).map_err(err)
}

/// Go on with a CA that proved which site it is, and that this wallet has no certificate of yet.
#[tauri::command]
async fn approve_enrollment_ca(wallet: State<'_, Wallet>, id: String) -> CmdResult<Value> {
    agent(&wallet).await?.approve_enrollment_ca(&id).await.map(|e| e.public()).map_err(err)
}

/// Stop an enrollment before there is a certificate.
#[tauri::command]
async fn decline_enrollment(wallet: State<'_, Wallet>, id: String) -> CmdResult<Value> {
    agent(&wallet).await?.decline_enrollment(&id, None).await.map(|e| e.public()).map_err(err)
}

/// Revoke an enrollment's certificate, with a fresh invitation of its CA.
#[tauri::command]
async fn revoke_certificate(wallet: State<'_, Wallet>, id: String, invitation: String, reason: Option<String>) -> CmdResult<Value> {
    let reason = reason.unwrap_or_else(|| "keyCompromise".into());
    agent(&wallet).await?.revoke_certificate(&id, &invitation, &reason).await.map(|e| e.public()).map_err(err)
}

/// Governance frameworks whose trust registries (TRQP) the user trusts.
#[tauri::command]
async fn trust_frameworks(wallet: State<'_, Wallet>) -> CmdResult<Vec<owt_holder::TrustFramework>> {
    Ok(agent(&wallet).await?.trust_frameworks())
}

/// Trust a framework's registry; without `endpoint`, a did:web authority's DID document must name it.
#[tauri::command]
async fn add_trust_framework(wallet: State<'_, Wallet>, authority_id: String, endpoint: Option<String>, label: Option<String>) -> CmdResult<owt_holder::TrustFramework> {
    agent(&wallet).await?.add_trust_framework(&authority_id, endpoint.as_deref(), label.as_deref()).await.map_err(err)
}

#[tauri::command]
async fn remove_trust_framework(wallet: State<'_, Wallet>, authority_id: String) -> CmdResult<()> {
    agent(&wallet).await?.remove_trust_framework(&authority_id).map_err(err)
}

/// Ask the trusted registries about every held credential's issuer; returns how many are authorized.
#[tauri::command]
async fn check_credential_issuers(wallet: State<'_, Wallet>) -> CmdResult<usize> {
    agent(&wallet).await?.check_credential_issuers().await.map_err(err)
}

/// Ask a trust registry directly (`kind`: authorization or recognition).
#[tauri::command]
async fn trqp_query(wallet: State<'_, Wallet>, kind: owt_holder::trqp::QueryKind, query: owt_holder::trqp::Query, endpoint: Option<String>) -> CmdResult<owt_holder::trqp::Answer> {
    agent(&wallet).await?.trqp_query(kind, &query, endpoint.as_deref()).await.map_err(err)
}

/// CAWG sign-off requests, newest last.
#[tauri::command]
async fn signoffs(wallet: State<'_, Wallet>) -> CmdResult<Vec<Value>> {
    Ok(agent(&wallet).await?.signoffs().iter().map(owt_holder::Signoff::public).collect())
}

/// Sign (or grant a delegation) for a sign-off request, with an enrollment's certificate (default: the newest that
/// fits).
#[tauri::command]
async fn approve_signoff(wallet: State<'_, Wallet>, id: String, enrollment: Option<String>) -> CmdResult<Value> {
    agent(&wallet).await?.approve_signoff(&id, enrollment.as_deref()).await.map(|s| s.public()).map_err(err)
}

/// The identity cards that can answer a sign-off request instead of a certificate.
#[tauri::command]
async fn signoff_cards(wallet: State<'_, Wallet>, id: String) -> CmdResult<Vec<CredentialSummary>> {
    agent(&wallet).await?.signoff_cards(&id).map_err(err)
}

#[tauri::command]
async fn approve_signoff_with_card(wallet: State<'_, Wallet>, id: String, credential: String) -> CmdResult<Value> {
    agent(&wallet).await?.approve_signoff_with_card(&id, &credential).await.map(|s| s.public()).map_err(err)
}

/// What can answer a request for a permission (ZCAP), and what files would then say of the person.
#[tauri::command]
async fn grant_identities(wallet: State<'_, Wallet>, id: String) -> CmdResult<Vec<owt_holder::GrantIdentity>> {
    agent(&wallet).await?.grant_identities(&id).map_err(err)
}

/// Give a permission (ZCAP), with a certificate or a card. `attribution` says whether files say who the person is; a
/// card needs it.
#[tauri::command]
async fn approve_grant(wallet: State<'_, Wallet>, id: String, evidence: owt_holder::Evidence, attribution: Option<owt_holder::Attribution>) -> CmdResult<Value> {
    agent(&wallet).await?.approve_grant(&id, &evidence, attribution).await.map(|s| s.public()).map_err(err)
}

#[tauri::command]
async fn decline_signoff(wallet: State<'_, Wallet>, id: String, reason: Option<String>) -> CmdResult<Value> {
    agent(&wallet).await?.decline_signoff(&id, reason.as_deref()).await.map(|s| s.public()).map_err(err)
}

/// Delegations granted through sign-off, with the notices of what was signed under them.
#[tauri::command]
async fn grants(wallet: State<'_, Wallet>) -> CmdResult<Vec<owt_holder::Grant>> {
    Ok(agent(&wallet).await?.grants())
}

#[tauri::command]
async fn revoke_grant(wallet: State<'_, Wallet>, id: String, reason: Option<String>) -> CmdResult<owt_holder::Grant> {
    agent(&wallet).await?.revoke_grant(&id, reason.as_deref()).await.map_err(err)
}

#[tauri::command]
async fn check_grant_notices(wallet: State<'_, Wallet>, id: String) -> CmdResult<()> {
    agent(&wallet).await?.check_grant_notices(&id).await.map_err(err)
}

#[tauri::command]
async fn untrust_certificate(wallet: State<'_, Wallet>, sha256: String) -> CmdResult<()> {
    agent(&wallet).await?.untrust_certificate(&sha256).map_err(err)
}

#[tauri::command]
async fn proof_exchanges(wallet: State<'_, Wallet>) -> CmdResult<Vec<ProofExchange>> {
    Ok(agent(&wallet).await?.proof_exchanges())
}

/// What answering a proof request would share, per query (credential chosen per query, or the first that fits).
#[tauri::command]
async fn proof_preview(
    wallet: State<'_, Wallet>,
    id: String,
    chosen: Option<BTreeMap<String, String>>,
) -> CmdResult<BTreeMap<String, SharedCredential>> {
    agent(&wallet).await?.proof_request_preview(&id, &chosen.unwrap_or_default()).map_err(err)
}

/// `chosen` is what the window showed: the credential for each query.
#[tauri::command]
async fn present_proof(
    wallet: State<'_, Wallet>,
    id: String,
    chosen: BTreeMap<String, String>,
) -> CmdResult<ProofExchange> {
    agent(&wallet).await?.accept_proof_request(&id, &chosen).await.map_err(err)
}

#[tauri::command]
async fn decline_proof(wallet: State<'_, Wallet>, id: String) -> CmdResult<()> {
    agent(&wallet).await?.decline_proof_request(&id, None).await.map(|_| ()).map_err(err)
}

/// The app's state and commands on a builder: the real app's, or a test's on the mock runtime. The wallet file is
/// `wallet` if given, else `OWT_WALLET`, else `wallet.owt` in the app's data folder.
pub fn setup<R: Runtime>(builder: Builder<R>, wallet: Option<PathBuf>) -> Builder<R> {
    let builder = match wallet.or_else(|| std::env::var_os("OWT_WALLET").map(PathBuf::from)) {
        Some(path) => builder.manage(Wallet { path, agent: RwLock::new(None) }),
        None => builder.setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            app.manage(Wallet { path: dir.join("wallet.owt"), agent: RwLock::new(None) });
            Ok(())
        }),
    };
    builder
        .manage(links::Links::default())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            status,
            open_wallet,
            set_passphrase,
            use_keychain,
            remove_passphrase,
            restore_backup,
            set_up_backup,
            set_backup_folder,
            export_backup,
            turn_off_backup,
            openid_offers,
            receive_openid_offer,
            accept_openid_offer,
            decline_openid_offer,
            collect_openid_offer,
            collect_openid_offers,
            openid_requests,
            receive_openid_request,
            openid_request_preview,
            present_openid_request,
            decline_openid_request,
            trusted_certificates,
            trust_certificate,
            untrust_certificate,
            enrollments,
            enroll_certificate,
            ca_offers,
            enroll_with_offer,
            approve_certificate,
            submit_enrollment_code,
            approve_enrollment_ca,
            decline_enrollment,
            trust_frameworks,
            add_trust_framework,
            remove_trust_framework,
            check_credential_issuers,
            trqp_query,
            signoffs,
            approve_signoff,
            signoff_cards,
            approve_signoff_with_card,
            grant_identities,
            approve_grant,
            links::open_grant_link,
            links::open_offer_page,
            decline_signoff,
            grants,
            revoke_grant,
            check_grant_notices,
            revoke_certificate,
            links::take_links,
            links::open_link,
            links::sign_in_openid_offer,
            links::scan_image,
            links::scan_frame,
            connections,
            create_invitation,
            accept_invitation,
            delete_connection,
            agents,
            answer_agent,
            answer_site,
            remove_agent_site,
            disconnect_agent,
            withdraw_agreement,
            messages,
            send_message,
            ping,
            connect_mediator,
            pickup,
            set_live_delivery,
            credentials,
            credential_detail,
            delete_credential,
            check_credential_status,
            check_credential_statuses,
            credential_exchanges,
            accept_offer,
            decline_offer,
            proof_exchanges,
            proof_preview,
            present_proof,
            decline_proof,
        ])
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("OWT_LOG").unwrap_or_else(|_| "warn".into()))
        .init();
    let builder = tauri::Builder::default();
    // A link opened while the app runs goes to the running app (single instance), which takes it through the
    // deep-link plugin
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
    }));
    #[cfg(target_os = "android")]
    let builder = builder.plugin(tauri_plugin_owt_keystore::init()).plugin(tauri_plugin_opener::init());
    let builder = builder.plugin(tauri_plugin_deep_link::init()).plugin(
        tauri::plugin::Builder::<tauri::Wry>::new("owt-links")
            .setup(|app, _| {
                use tauri_plugin_deep_link::DeepLinkExt;
                // Windows and Linux register schemes when the app runs (macOS from the bundle's Info.plist)
                #[cfg(any(windows, target_os = "linux"))]
                if let Err(e) = app.deep_link().register_all() {
                    tracing::warn!("couldn't register the wallet's link schemes: {e}");
                }
                let links = app.state::<links::Links>();
                if let Ok(Some(urls)) = app.deep_link().get_current() {
                    links::arrived(app, &links, urls.into_iter().map(|u| u.to_string()));
                }
                let handle = app.clone();
                app.deep_link().on_open_url(move |event| {
                    let links = handle.state::<links::Links>();
                    links::arrived(&handle, &links, event.urls().into_iter().map(|u| u.to_string()));
                });
                Ok(())
            })
            .build(),
    );
    setup(builder, None)
        .run(tauri::generate_context!())
        .expect("error while running Open Wallet");
}
