//! `owt`: a command line DIDComm v2 wallet, until the Tauri UI exists.
//!
//!   owt [--data wallet.owt.json] [--passphrase | --passphrase-env VAR] [--bind 127.0.0.1:7070 | --no-listen]
//!       [--endpoint https://public.example/didcomm] [--mediator <invitation-url>] [--restore <file.owtbackup>]
//!
//! The wallet file is encrypted. Its key is in the OS keychain, unless `--passphrase` (asked for at startup) or
//! `--passphrase-env` opens it instead; a new wallet made that way has only the passphrase.
//!
//! `--restore` makes the `--data` wallet (which must not exist yet) from a backup, asking for its recovery key
//! (or reading it from OWT_RECOVERY_KEY). The `backup` commands set backups up.
//!
//! With a mediator, `--no-listen` is the usual choice: messages wait at the mediator, and `live` has it push them.
//!
//! Then type commands (`help` lists them). Events print as they arrive.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{bail, Context};
use owt_agent::{backup, Agent, AgentConfig, SlotKind, Unlock};
use tokio::io::{AsyncBufReadExt, BufReader};

const HELP: &str = "\
commands:
  invite [--reusable] [goal…]   make an out-of-band 2.0 invitation URL
  accept <url-or-json>          accept an invitation (sends a trust ping), or read an OpenID4VCI credential offer
                                or OpenID4VP presentation request link
  connections                   list connections
  send <conn> <text…>           send a basic message
  ping <conn>                   send a trust ping
  features <conn> [pattern]     ask which protocols the peer supports (default https://didcomm.org/*)
  messages [conn]               list basic messages
  mediator <url>                connect to a mediator (Coordinate Mediation 2.0); new DIDs route through it and
                                existing connections move to it (replacing the mediator we had, if any)
  keylist                       the DIDs the mediator takes messages for, as it says
  rotate <conn>                 move a connection to a new DID of ours (from_prior)
  delete <conn>                 forget a connection (its DID comes off the mediator's keylist)
  credentials                   list credentials held (SD-JWT VC and W3C JSON-LD)
  show <cred>                   a credential as issued (SD-JWT, or JSON-LD with its proof)
  status [cred]                 check whether credentials were revoked or suspended (all that have a status)
  offers                        list credential offers and exchanges
  propose <conn> <file.json> [Ed25519Signature2020]
                                ask for a JSON-LD credential (the file is the credential: issuer DID, @context,
                                type, credentialSubject claims); its subject is a new did:key of ours
  accept-offer <id> [code]      ask for an offered credential (OpenID4VCI: with the issuer's transaction code;
                                an offer that needs a sign-in opens the issuer's page in the browser)
  decline-offer <id> [reason]   decline a credential offer
  proofs                        list proof requests and exchanges
  preview <id> [query=cred …]   what answering a proof request would share
  present <id> [query=cred …]   answer a proof request (optionally choosing a credential per DCQL query or
                                Presentation Exchange input descriptor)
  decline-proof <id> [reason]   decline a proof request
  trusted                       list the certificates X.509 verifiers are trusted through
  trust <file>                  trust a CA (or verifier) certificate, PEM or DER, for OpenID4VP verifiers
  untrust <sha256>              stop trusting a certificate
  security                      how the wallet file opens (keychain, passphrase)
  passphrase [remove]           set or change the wallet's passphrase (a way in without the keychain), or remove it
  keychain [remove]             keep the wallet key in the OS keychain, or take it out (the passphrase stays)
  backup                        whether and where the wallet is backed up
  backup setup [folder]         set up backups: shows a new recovery key once (write it down); with a folder (a
                                synced drive, say) an up-to-date backup is kept there
  backup folder <dir> | off     keep the up-to-date backup in another folder, or stop
  backup export <file>          write a backup file now
  backup off                    stop backing up (existing backup files still open with their recovery key)
  pickup                        fetch the messages the mediator holds (Message Pickup 4.0)
  live [off]                    have the mediator push messages as they arrive (needs its WebSocket)
  help | quit
<conn> is a connection id or the start of one.";

struct Args {
    config: AgentConfig,
    bind: Option<SocketAddr>,
    mediator: Option<String>,
    restore: Option<PathBuf>,
}

fn parse_args() -> anyhow::Result<Args> {
    let mut config = AgentConfig { data_file: Some(PathBuf::from("wallet.owt.json")), ..Default::default() };
    let mut bind = Some(SocketAddr::from(([127, 0, 0, 1], 7070)));
    let mut mediator = None;
    let mut restore = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data" => config.data_file = Some(args.next().context("--data needs a file")?.into()),
            "--memory" => config.data_file = None,
            "--passphrase" => {
                config.unlock = Some(Unlock::passphrase(rpassword::prompt_password("wallet passphrase: ")?))
            }
            "--passphrase-env" => {
                let var = args.next().context("--passphrase-env needs a variable name")?;
                config.unlock = Some(Unlock::passphrase(std::env::var(&var).with_context(|| format!("{var} is not set"))?));
            }
            "--bind" => bind = Some(args.next().context("--bind needs an address")?.parse()?),
            "--port" => {
                let port = args.next().context("--port needs a number")?.parse()?;
                bind = Some(SocketAddr::from(([127, 0, 0, 1], port)));
            }
            "--no-listen" => bind = None,
            "--mediator" => mediator = Some(args.next().context("--mediator needs an invitation URL")?),
            "--restore" => restore = Some(args.next().context("--restore needs a backup file")?.into()),
            "--endpoint" => config.endpoint = Some(args.next().context("--endpoint needs a URL")?),
            "-h" | "--help" => {
                println!("owt [--data FILE | --memory] [--passphrase | --passphrase-env VAR] [--bind ADDR:PORT | --port N | --no-listen] [--endpoint URL] [--mediator URL] [--restore FILE]\n\n{HELP}");
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args { config, bind, mediator, restore })
}

/// The one id in `ids` that starts with `prefix`.
fn find_id(kind: &str, ids: impl IntoIterator<Item = String>, prefix: &str) -> anyhow::Result<String> {
    let matches: Vec<String> = ids.into_iter().filter(|id| id.starts_with(prefix)).collect();
    match matches.as_slice() {
        [one] => Ok(one.clone()),
        [] => bail!("no {kind} starts with {prefix}"),
        _ => bail!("{prefix} matches {} {kind}s", matches.len()),
    }
}

/// `query=credential-prefix` choices for a proof request.
fn choices(agent: &Agent, words: &[&str]) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
    words
        .iter()
        .map(|w| {
            let (query, credential) = w.split_once('=').context("choices are query=credential")?;
            let id = find_id("credential", agent.credentials().into_iter().map(|c| c.id), credential)?;
            Ok((query.to_string(), id))
        })
        .collect()
}

fn find_connection(agent: &Agent, prefix: &str) -> anyhow::Result<String> {
    let matches: Vec<_> = agent.connections().into_iter().filter(|c| c.id.starts_with(prefix)).collect();
    match matches.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => bail!("no connection starts with {prefix}"),
        _ => bail!("{prefix} matches {} connections", matches.len()),
    }
}

async fn run(agent: &Agent, line: &str) -> anyhow::Result<bool> {
    let mut words = line.split_whitespace();
    let Some(command) = words.next() else { return Ok(true) };
    let rest: Vec<&str> = words.collect();
    match command {
        "help" => println!("{HELP}"),
        "security" => match agent.unlock_methods().as_slice() {
            [] => println!("the wallet is in memory"),
            methods => println!("the wallet file opens with: {methods:?}"),
        },
        "passphrase" if rest.first() == Some(&"remove") => {
            agent.remove_unlock(SlotKind::Passphrase)?;
            println!("passphrase removed");
        }
        "passphrase" => {
            let passphrase = rpassword::prompt_password("new passphrase: ")?;
            if passphrase.len() < 8 {
                bail!("use at least 8 characters");
            }
            if rpassword::prompt_password("again: ")? != passphrase {
                bail!("the passphrases differ");
            }
            agent.add_unlock(&Unlock::passphrase(passphrase))?;
            println!("passphrase set");
        }
        "keychain" if rest.first() == Some(&"remove") => {
            agent.remove_unlock(SlotKind::Keychain)?;
            println!("wallet key removed from the keychain; open the wallet with --passphrase");
        }
        "keychain" => {
            agent.add_unlock(&Unlock::os_keychain())?;
            println!("wallet key stored in the keychain");
        }
        "backup" => match rest.as_slice() {
            [] => match agent.backup_status() {
                None => println!("not backed up: `backup setup [folder]`"),
                Some(status) => {
                    match (&status.file, status.last_backup_at) {
                        (Some(file), Some(_)) => println!("backed up to {}", file.display()),
                        (Some(file), None) => println!("backing up to {} (not written yet this run)", file.display()),
                        (None, _) => println!("backups set up, no folder: `backup export <file>` or `backup folder <dir>`"),
                    }
                    if let Some(error) = status.error {
                        println!("the last backup failed: {error}");
                    }
                }
            },
            ["setup", folder @ ..] => {
                let folder = folder.first().map(PathBuf::from);
                let key = agent.set_up_backup(folder)?;
                println!("recovery key (write it down; it is not shown again, and the backup can't be opened without it):\n\n    {}\n", key.display());
                if let Some(file) = agent.backup_status().and_then(|s| s.file) {
                    println!("backed up to {}", file.display());
                }
            }
            ["folder", "off"] => {
                agent.set_backup_folder(None)?;
                println!("no longer keeping a backup in a folder");
            }
            ["folder", folder] => {
                agent.set_backup_folder(Some(PathBuf::from(folder)))?;
                println!("backed up to {}", agent.backup_status().and_then(|s| s.file).unwrap_or_default().display());
            }
            ["export", file] => {
                agent.export_backup(std::path::Path::new(file))?;
                println!("wrote {file}; it opens with the recovery key");
            }
            ["off"] => {
                agent.turn_off_backup()?;
                println!("backups off; backup files already written still open with their recovery key");
            }
            _ => bail!("backup [setup [folder] | folder <dir>|off | export <file> | off]"),
        },
        "quit" | "exit" => return Ok(false),
        "invite" => {
            let reusable = rest.first() == Some(&"--reusable");
            let goal = rest.iter().skip(usize::from(reusable)).copied().collect::<Vec<_>>().join(" ");
            let goal = if goal.is_empty() { None } else { Some(goal.as_str()) };
            let invitation = agent.create_invitation(goal, None, reusable).await?;
            println!("{}", invitation.url);
        }
        "accept" if rest.first().is_some_and(|link| owt_agent::oid4vci::is_offer_link(link)) => {
            let offer = agent.receive_openid_offer(rest[0]).await?;
            print_openid_offer(&offer);
            let how = if offer.sign_in { " (opens the issuer's sign-in page)" } else if offer.tx_code.is_some() { " <code>" } else { "" };
            println!("accept-offer {}{how} to take it", &offer.id[..8]);
        }
        "accept" if rest.first().is_some_and(|link| owt_agent::oid4vp::is_request_link(link)) => {
            let request = agent.receive_openid_request(rest[0]).await?;
            print_openid_request(&request);
            println!("preview {0} to see what answering shares, present {0} to answer", &request.id[..8]);
        }
        "accept" => {
            let connection = agent.accept_invitation(&rest.join(" ")).await?;
            println!("connection {} (ping sent)", connection.id);
        }
        "connections" => {
            for c in agent.connections() {
                println!(
                    "{}  {:?}/{:?}  {}  them: {}",
                    c.id,
                    c.role,
                    c.state,
                    c.label.as_deref().unwrap_or("-"),
                    Agent::short_did(&c.their_did)
                );
            }
        }
        "send" => {
            let [conn, text @ ..] = rest.as_slice() else { bail!("send <conn> <text>") };
            agent.send_basic_message(&find_connection(agent, conn)?, &text.join(" ")).await?;
        }
        "ping" => {
            let [conn] = rest.as_slice() else { bail!("ping <conn>") };
            agent.send_ping(&find_connection(agent, conn)?).await?;
        }
        "features" => {
            let [conn, pattern @ ..] = rest.as_slice() else { bail!("features <conn> [pattern]") };
            let pattern = pattern.first().copied().unwrap_or("https://didcomm.org/*");
            agent.query_features(&find_connection(agent, conn)?, pattern).await?;
        }
        "messages" => {
            let conn = match rest.first() {
                Some(prefix) => Some(find_connection(agent, prefix)?),
                None => None,
            };
            for m in agent.basic_messages(conn.as_deref()) {
                println!("{} {} {}", &m.connection_id[..8], if m.sent { "→" } else { "←" }, m.content);
            }
        }
        "credentials" => {
            for c in agent.credentials() {
                println!("{}  {:?}  {}  from {}{}", &c.id[..8], c.format, c.credential_type, Agent::short_did(&c.issuer), status_text(&c));
                println!("          {}", serde_json::Value::Object(c.claims));
            }
        }
        "status" => {
            match rest.as_slice() {
                [] => {
                    let unusable = agent.check_credential_statuses().await?;
                    for c in agent.credentials().into_iter().filter(|c| c.has_status) {
                        println!("{}  {}{}", &c.id[..8], c.credential_type, status_text(&c));
                    }
                    println!("{unusable} revoked or suspended");
                }
                [id] => {
                    let id = find_id("credential", agent.credentials().into_iter().map(|c| c.id), id)?;
                    if agent.check_credential_status(&id).await?.is_none() {
                        println!("this credential has no status: its issuer can't revoke it");
                    }
                    let c = agent.credentials().into_iter().find(|c| c.id == id).unwrap();
                    println!("{}  {}{}", &c.id[..8], c.credential_type, status_text(&c));
                }
                _ => bail!("status [cred]"),
            }
        }
        "show" => {
            let [id] = rest.as_slice() else { bail!("show <cred>") };
            let id = find_id("credential", agent.credentials().into_iter().map(|c| c.id), id)?;
            match agent.credential_document(&id)? {
                serde_json::Value::String(compact) => println!("{compact}"),
                document => println!("{}", serde_json::to_string_pretty(&document)?),
            }
        }
        "offers" => {
            for e in agent.credential_exchanges() {
                let kind = e
                    .offer
                    .pointer("/credential/vct")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| e.offer.pointer("/credential/type").map(|t| t.to_string()))
                    .unwrap_or_else(|| "?".into());
                println!("{}  {:?}  {:?}  {}  {}", &e.id[..8], e.format, e.state, kind, e.error.unwrap_or_default());
            }
            for offer in agent.openid_offers() {
                print_openid_offer(&offer);
            }
        }
        "propose" => {
            let [conn, file, proof_type @ ..] = rest.as_slice() else { bail!("propose <conn> <file.json> [proof type]") };
            let credential: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            let exchange = agent.propose_ld_credential(&find_connection(agent, conn)?, credential, proof_type.first().copied(), None).await?;
            println!("proposed ({})", &exchange.id[..8]);
        }
        "trusted" => {
            for t in agent.trusted_certificates() {
                let uses: Vec<&str> = t.uses.iter().map(|u| if *u == owt_agent::oid4vp::TrustUse::Issuers { "issuers" } else { "verifiers" }).collect();
                println!("{}  {}  {}  for {}  until {}", &t.sha256[..12], if t.is_ca { "CA  " } else { "cert" }, t.subject, uses.join(", "), t.not_after);
            }
        }
        "trust" => {
            let (file, uses) = match rest.as_slice() {
                [file] => (file, vec![owt_agent::oid4vp::TrustUse::Verifiers]),
                [file, "verifiers"] => (file, vec![owt_agent::oid4vp::TrustUse::Verifiers]),
                [file, "issuers"] => (file, vec![owt_agent::oid4vp::TrustUse::Issuers]),
                [file, "both"] => (file, vec![owt_agent::oid4vp::TrustUse::Verifiers, owt_agent::oid4vp::TrustUse::Issuers]),
                _ => bail!("trust <file> [verifiers|issuers|both]"),
            };
            let bytes = std::fs::read(file)?;
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(e) => owt_agent::oid4vp::der_to_base64(e.as_bytes()),
            };
            let t = agent.trust_certificate_for(&text, &uses)?;
            println!("trusting {:?} certified by {} ({})", t.uses, t.subject, &t.sha256[..12]);
        }
        "untrust" => {
            let [prefix] = rest.as_slice() else { bail!("untrust <sha256>") };
            let sha256 = find_id("certificate", agent.trusted_certificates().into_iter().map(|t| t.sha256), prefix)?;
            agent.untrust_certificate(&sha256)?;
            println!("no longer trusted");
        }
        "accept-offer" if rest.first().is_some_and(|id| agent.openid_offers().iter().any(|o| o.id.starts_with(id))) => {
            let [id, code @ ..] = rest.as_slice() else { bail!("accept-offer <id> [code]") };
            let id = find_id("offer", agent.openid_offers().into_iter().map(|o| o.id), id)?;
            let offer = if agent.openid_offer(&id)?.sign_in {
                let redirect = owt_agent::oid4vci::LoopbackRedirect::bind().await?;
                let page = agent.begin_openid_sign_in(&id, &redirect.redirect_uri()).await?;
                println!("Sign in with the issuer in your browser:\n  {page}");
                let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
                let _ = std::process::Command::new(opener).arg(&page).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
                let back = redirect.wait().await?;
                agent.complete_openid_sign_in(&back).await?
            } else {
                agent.accept_openid_offer(&id, code.first().copied()).await?
            };
            println!("received {} credential(s)", offer.credential_ids.len());
        }
        "decline-offer" if rest.first().is_some_and(|id| agent.openid_offers().iter().any(|o| o.id.starts_with(id))) => {
            let id = find_id("offer", agent.openid_offers().into_iter().map(|o| o.id), rest[0])?;
            agent.decline_openid_offer(&id)?;
            println!("declined (the issuer is not told)");
        }
        "accept-offer" => {
            let [id] = rest.as_slice() else { bail!("accept-offer <id>") };
            let id = find_id("offer", agent.credential_exchanges().into_iter().map(|e| e.id), id)?;
            agent.accept_credential_offer(&id).await?;
            println!("credential requested");
        }
        "decline-offer" => {
            let [id, reason @ ..] = rest.as_slice() else { bail!("decline-offer <id> [reason]") };
            let id = find_id("offer", agent.credential_exchanges().into_iter().map(|e| e.id), id)?;
            let reason = reason.join(" ");
            agent.decline_credential_offer(&id, (!reason.is_empty()).then_some(reason.as_str())).await?;
        }
        "proofs" => {
            for e in agent.proof_exchanges() {
                let query = e.request.get("dcql_query").or_else(|| e.request.get("presentation_definition")).cloned().unwrap_or_default();
                println!("{}  {:?}  {:?}  {}  {}", &e.id[..8], e.format, e.state, query, e.error.unwrap_or_default());
            }
            for request in agent.openid_requests() {
                print_openid_request(&request);
            }
        }
        "preview" | "present" if rest.first().is_some_and(|id| agent.openid_requests().iter().any(|r| r.id.starts_with(id))) => {
            let [id, picks @ ..] = rest.as_slice() else { bail!("{command} <id> [query=credential …]") };
            let id = find_id("request", agent.openid_requests().into_iter().map(|r| r.id), id)?;
            let chosen = choices(agent, picks)?;
            for (query, shared) in agent.openid_request_preview(&id, &chosen)? {
                println!("{query}: credential {} ({})", &shared.credential_id[..8], shared.credential_type);
                for (path, value) in shared.disclosed {
                    println!("    {} = {value}", serde_json::to_string(&path)?);
                }
            }
            if command == "present" {
                let sent = agent.accept_openid_request(&id, &chosen).await?;
                println!("presentation sent{}", sent.redirect_uri.map(|u| format!("; the verifier continues at {u}")).unwrap_or_default());
            }
        }
        "decline-proof" if rest.first().is_some_and(|id| agent.openid_requests().iter().any(|r| r.id.starts_with(id))) => {
            let id = find_id("request", agent.openid_requests().into_iter().map(|r| r.id), rest[0])?;
            agent.decline_openid_request(&id).await?;
            println!("declined");
        }
        "preview" | "present" => {
            let [id, picks @ ..] = rest.as_slice() else { bail!("{command} <id> [query=credential …]") };
            let id = find_id("proof request", agent.proof_exchanges().into_iter().map(|e| e.id), id)?;
            let chosen = choices(agent, picks)?;
            for (query, shared) in agent.proof_request_preview(&id, &chosen)? {
                println!("{query}: credential {} ({})", &shared.credential_id[..8], shared.credential_type);
                for (path, value) in shared.disclosed {
                    println!("    {} = {value}", serde_json::to_string(&path)?);
                }
            }
            if command == "present" {
                agent.accept_proof_request(&id, &chosen).await?;
                println!("presentation sent");
            }
        }
        "decline-proof" => {
            let [id, reason @ ..] = rest.as_slice() else { bail!("decline-proof <id> [reason]") };
            let id = find_id("proof request", agent.proof_exchanges().into_iter().map(|e| e.id), id)?;
            let reason = reason.join(" ");
            agent.decline_proof_request(&id, (!reason.is_empty()).then_some(reason.as_str())).await?;
        }
        "mediator" => {
            let [url] = rest.as_slice() else { bail!("mediator <invitation-url>") };
            connect_mediator(agent, url).await?;
        }
        "keylist" => {
            for did in agent.mediator_keylist().await? {
                println!("{}", Agent::short_did(&did));
            }
        }
        "rotate" => {
            let [conn] = rest.as_slice() else { bail!("rotate <conn>") };
            let connection = agent.rotate_did(&find_connection(agent, conn)?).await?;
            println!("now {}", Agent::short_did(&connection.our_did));
        }
        "delete" => {
            let [conn] = rest.as_slice() else { bail!("delete <conn>") };
            agent.delete_connection(&find_connection(agent, conn)?).await?;
            println!("deleted");
        }
        "pickup" => println!("{} message(s) picked up", agent.pickup().await?),
        "live" => {
            if rest.first() == Some(&"off") {
                agent.stop_live_delivery().await?;
                println!("live delivery off");
            } else {
                agent.start_live_delivery().await?;
                println!("live delivery on");
            }
        }
        other => bail!("unknown command {other}; try help"),
    }
    Ok(true)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("OWT_LOG").unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();
    let Args { config, bind, mediator, restore } = parse_args()?;
    let file = config.data_file.clone();
    if let Some(backup_file) = restore {
        let target = file.as_ref().context("--restore needs a wallet file (--data), not --memory")?;
        let bytes = std::fs::read(&backup_file).with_context(|| format!("read {}", backup_file.display()))?;
        let recovery_key = match std::env::var("OWT_RECOVERY_KEY") {
            Ok(key) => key,
            Err(_) => rpassword::prompt_password("recovery key: ")?,
        };
        let unlock = config.unlock.clone().unwrap_or_else(Unlock::os_keychain);
        backup::restore(&bytes, &recovery_key, target, &unlock)?;
        println!("owt: restored {} into {}", backup_file.display(), target.display());
    }
    let agent = Agent::open(config)?;
    if let Some(file) = file {
        if agent.migrated_from_plaintext() {
            println!(
                "owt: {} was a plaintext wallet; it is now encrypted. Backups or copies of the old file still hold its keys.",
                file.display()
            );
        }
        if agent.unlock_methods() == [SlotKind::Keychain] {
            println!("owt: the wallet key is only in this machine's keychain; `passphrase` adds a way in without it");
        }
    }
    match bind {
        Some(bind) => {
            let addr = agent.start_http_inbound(bind).await?;
            println!("owt: DIDComm v2 on {addr}, endpoint {}", agent.endpoint().unwrap_or_default());
        }
        None => println!("owt: not listening; peers reach this wallet through its mediator"),
    }
    if let Some(url) = mediator {
        if agent.mediation().is_none() {
            connect_mediator(&agent, &url).await?;
        }
    }
    if agent.mediation().is_some_and(|m| m.live_delivery) {
        if let Err(error) = agent.start_live_delivery().await {
            println!("could not restart live delivery: {error}");
        }
    }
    println!("type help for commands");

    let mut events = agent.subscribe();
    tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            println!("\n[event] {}", serde_json::to_string(&event).unwrap_or_default());
            print!("> ");
            let _ = std::io::stdout().flush();
        }
    });

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        print!("> ");
        std::io::stdout().flush()?;
        let Some(line) = lines.next_line().await? else { break };
        match run(&agent, &line).await {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) => println!("error: {error:#}"),
        }
    }
    Ok(())
}

async fn connect_mediator(agent: &Agent, url: &str) -> anyhow::Result<()> {
    let (mediation, migration) = agent.connect_mediator(url).await?;
    println!("mediation granted; routing DID {}", Agent::short_did(&mediation.routing_did));
    if !migration.moved.is_empty() {
        println!("{} connection(s) moved to the mediator", migration.moved.len());
    }
    for (connection, error) in &migration.failed {
        println!("connection {connection} did not move: {error}");
    }
    Ok(())
}

/// A credential's last status check, for listings.
fn status_text(c: &owt_agent::CredentialSummary) -> String {
    use owt_vc::status::Status;
    let Some(checked) = &c.status else { return String::new() };
    let status = match &checked.status {
        Some(Status::Valid) => "valid".to_string(),
        Some(Status::Revoked) => "REVOKED".to_string(),
        Some(Status::Suspended) => "SUSPENDED".to_string(),
        Some(Status::Other { value, message }) => format!("status {value}{}", message.as_deref().map(|m| format!(" ({m})")).unwrap_or_default()),
        None => "status unknown".to_string(),
    };
    let error = checked.error.as_deref().map(|e| format!(", last check failed: {e}")).unwrap_or_default();
    format!("  [{status}{error}]")
}

fn print_openid_offer(offer: &owt_agent::OpenIdOffer) {
    let what: Vec<String> = offer
        .credentials
        .iter()
        .map(|c| {
            let name = c.name.clone().or_else(|| c.vct.clone()).unwrap_or_else(|| c.configuration_id.clone());
            match &c.unsupported {
                Some(why) => format!("{name} (can't take: {why})"),
                None => name,
            }
        })
        .collect();
    let code = if offer.sign_in { "  needs a sign-in" } else if offer.tx_code.is_some() { "  needs a code" } else { "" };
    println!(
        "{}  OpenID4VCI  {:?}  {}  from {}{code}  {}",
        &offer.id[..8],
        offer.state,
        what.join(", "),
        offer.issuer_name.as_deref().unwrap_or(&offer.credential_issuer),
        offer.error.as_deref().unwrap_or_default()
    );
}

fn print_openid_request(request: &owt_agent::OpenIdRequest) {
    let who = match &request.verifier_name {
        Some(name) => format!("{} (says it is {name})", request.verifier),
        None => request.verifier.clone(),
    };
    let signed = match (&request.certificate, request.signed) {
        (Some(c), _) => format!("  certificate {} under {}", c.subject, c.trusted_via),
        (None, true) => String::new(),
        (None, false) => "  unsigned".to_string(),
    };
    println!(
        "{}  OpenID4VP  {:?}  {}  from {who}{signed}  {}",
        &request.id[..8],
        request.state,
        request.dcql_query,
        request.error.as_deref().unwrap_or_default()
    );
}
