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
use owt_holder::{backup, Agent, AgentConfig, SlotKind, TransactionType, Unlock};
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
  decline-offer <id> [reason]   decline a credential offer, or stop waiting for one the issuer gives later
  collect [offer]               ask issuers again for the credentials they give later (also done now and then)
  proofs                        list proof requests and exchanges
  preview <id> [query=cred …]   what answering a proof request would share
  present <id> [query=cred …] [--agree]
                                answer a proof request (optionally choosing a credential per DCQL query or
                                Presentation Exchange input descriptor); --agree if it also asks you to agree to
                                something, such as a payment
  decline-proof <id> [reason]   decline a proof request
  trusted                       list the certificates X.509 verifiers are trusted through
  trust <file> [verifiers|issuers|both|signing]
                                trust a CA (or verifier) certificate, PEM or DER, for OpenID4VP verifiers (default),
                                X.509 credential issuers, or CAs of our signing certificates (CAWG)
  enroll <url> <email>          get a CAWG signing certificate for a new key from a CA's invitation; then confirm
                                the fingerprint on the CA's site, or give the emailed code with `code`
  ca-offers <url>               what the CA at this address (or of this invitation) offers: per certificate, what
                                everyone will see, what only the CA sees, and what it keeps
  enroll-offer <url> <offer-url>
                                get a certificate under one of these offers, with a CA's invitation; confirm the
                                fingerprint on the CA's site, and then look at `certificate-preview`
  certificate-preview <enrollment>
                                exactly what the certificate will say, and the agreement for it
  approve-certificate <enrollment> <code>
                                accept both and get the certificate; the code is at the end of the preview
  decline-enrollment <enrollment> [reason]
                                stop an enrollment before its certificate is issued
  approve-ca <enrollment>       go on with the CA that `certificates` shows, if it is the one you meant
  code <enrollment> <code> <fingerprint>
                                the code the CA emailed, and the fingerprint in that email; the email must also name
                                the CA that `certificates` shows
  renew <enrollment> <url>      renew an enrollment's certificate (new key) with a fresh invitation
  revoke <enrollment> <url> [reason]
                                revoke an enrollment's certificate with a fresh invitation (default keyCompromise)
  certificates                  list enrollments and signing certificates
  chain <enrollment>            print a certificate's PEM chain
  signoff <url>                 answer a CAWG sign-off (or delegation) invitation; its request follows
  signoffs                      list sign-off requests: what to sign, under which delegation, and how they ended
  approve <signoff> [enrollment]
                                sign (or grant) with a signing certificate (default: the newest that fits)
  approve-card <signoff> <credential>
                                sign in, or sign a consent, with an identity card instead of a certificate
  grant-with <signoff> [<certificate or card> [public|pseudonymous]]
                                let an agent sign for you (without an id: list what can answer, and what files would
                                say of you). A card needs the last word: whether files say your name
  decline-signoff <id> [reason] decline a sign-off request
  grants                        list delegations we granted, with notices of what was signed under them
  revoke-grant <grant> [reason] revoke a delegation we granted
  check-grant <grant>           reconnect to a grant's requester to receive notices it kept
  untrust <sha256>              stop trusting a certificate
  frameworks                    list the governance frameworks whose trust registries (TRQP) you trust
  framework <authority-id> [registry-url] [label]
                                trust a framework's registry (a did:web authority's DID document can name it)
  untrust-framework <authority-id>
                                stop trusting a framework's registry
  issuers                       ask the trusted registries about every held credential's issuer
  trqp <authorization|recognition> <entity-id> <authority-id> <action> <resource> [time] [registry-url]
                                ask a trust registry directly (TRQP 2.0 over HTTPS)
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
    let mut config = AgentConfig { data_file: Some(PathBuf::from("wallet.owt.json")), hosts: owt_holder::Hosts::from_env(), transaction_types: TransactionType::known(), ..Default::default() };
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

/// Text from elsewhere, without what could change the terminal or how the rest reads.
fn plain(text: &str) -> String {
    let hidden = |c: char| (c.is_control() && c != '\n') || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    text.chars().filter(|c| !hidden(*c)).collect()
}

/// An offer, as [`owt_holder::Offer::public`] has it.
fn print_offer(offer: &serde_json::Value) {
    let text = |value: &serde_json::Value| plain(value.as_str().unwrap_or_default());
    println!("{}\n  {}, from {}{}", text(&offer["id"]), text(&offer["title"]), text(&offer["ca_host"]), if offer["open"] == true { "" } else { "  (not open now)" });
    if offer["test"] == true {
        println!("  This is a test. The certificate proves nothing about anyone.");
    }
    println!("  It says: {}", text(&offer["summary"]));
    for (title, list) in [("Everyone sees, in every file you sign", "public"), ("Only the CA sees", "private"), ("Know that", "notes")] {
        println!("  {title}:");
        offer[list].as_array().into_iter().flatten().for_each(|line| println!("    - {}", text(line)));
    }
    println!("  What the CA says it keeps: {}\n    {}", text(&offer["kept"]["summary"]), text(&offer["kept"]["url"]));
    println!("  At most {} days. Rules: {}", offer["max_days"], text(&offer["practice_statement"]));
    println!("  Agreement: {}", text(&offer["agreement"]["url"]));
    if let Some(page) = offer["page"].as_str() {
        println!("  The CA checks your ID at {}", plain(page));
    }
    println!();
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
        "accept" if rest.first().is_some_and(|link| owt_holder::oid4vci::is_offer_link(link)) => {
            let offer = agent.receive_openid_offer(rest[0]).await?;
            print_openid_offer(&offer);
            let how = if offer.sign_in { " (opens the issuer's sign-in page)" } else if offer.tx_code.is_some() { " <code>" } else { "" };
            println!("accept-offer {}{how} to take it", &offer.id[..8]);
        }
        "accept" if rest.first().is_some_and(|link| owt_holder::oid4vp::is_request_link(link)) => {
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
                let copies = if c.copies > 1 { format!("  [{} copies, {} not shown yet]", c.copies, c.unused_copies) } else { String::new() };
                let lost = if c.key_lost { "  [its key is not on this device: get it again]" } else { "" };
                println!("{}  {:?}  {}  from {}{}{}{copies}{lost}", &c.id[..8], c.format, c.credential_type, Agent::short_did(&c.issuer), status_text(&c), issuer_text(&c));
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
                let uses: Vec<&str> = t.uses.iter().map(|u| match u {
                    owt_holder::oid4vp::TrustUse::Verifiers => "verifiers",
                    owt_holder::oid4vp::TrustUse::Issuers => "issuers",
                    owt_holder::oid4vp::TrustUse::Signing => "signing certificates",
                }).collect();
                println!("{}  {}  {}  for {}  until {}", &t.sha256[..12], if t.is_ca { "CA  " } else { "cert" }, t.subject, uses.join(", "), t.not_after);
            }
        }
        "trust" => {
            let (file, uses) = match rest.as_slice() {
                [file] => (file, vec![owt_holder::oid4vp::TrustUse::Verifiers]),
                [file, "verifiers"] => (file, vec![owt_holder::oid4vp::TrustUse::Verifiers]),
                [file, "issuers"] => (file, vec![owt_holder::oid4vp::TrustUse::Issuers]),
                [file, "both"] => (file, vec![owt_holder::oid4vp::TrustUse::Verifiers, owt_holder::oid4vp::TrustUse::Issuers]),
                [file, "signing"] => (file, vec![owt_holder::oid4vp::TrustUse::Signing]),
                _ => bail!("trust <file> [verifiers|issuers|both|signing]"),
            };
            let bytes = std::fs::read(file)?;
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(e) => owt_holder::oid4vp::der_to_base64(e.as_bytes()),
            };
            let t = agent.trust_certificate_for(&text, &uses)?;
            println!("trusting {:?} certified by {} ({})", t.uses, t.subject, &t.sha256[..12]);
        }
        "enroll" => {
            let [url, email] = rest.as_slice() else { bail!("enroll <invitation-url> <email>") };
            let e = agent.enroll_certificate(url, email, None).await?;
            println!("enrollment {} for {}: key {}, fingerprint {}", &e.id[..8], e.email, e.key_did(), e.fingerprint());
        }
        "ca-offers" => {
            let [url] = rest.as_slice() else { bail!("ca-offers <url>") };
            let found = agent.ca_offers(url).await?;
            if found.offers.is_empty() {
                println!("{} has no offers for this wallet", found.ca_host);
            }
            found.offers.iter().for_each(|offer| print_offer(&offer.public()));
            for (id, why) in &found.unsupported {
                println!("{}  not for this wallet: {}\n", plain(id), plain(why));
            }
        }
        "enroll-offer" => {
            let [url, offer] = rest.as_slice() else { bail!("enroll-offer <invitation-url> <offer-url>") };
            let offer = agent.ca_offer(offer).await?;
            print_offer(&offer.public());
            let e = agent.enroll_with_offer(url, &offer.reference.id, &offer.reference.sha256).await?;
            println!("enrollment {}: key {}, fingerprint {}", &e.id[..8], e.key_did(), e.fingerprint());
        }
        "certificate-preview" => {
            let [id] = rest.as_slice() else { bail!("certificate-preview <enrollment>") };
            let e = agent.enrollment(&find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), id)?)?;
            let Some(preview) = &e.preview else { bail!("the CA has not sent a preview") };
            println!("{} will issue this certificate. Everything in it is public:\n", e.ca_host().unwrap_or_default());
            for (name, value) in preview.certificate.fields() {
                println!("  {name:<25} {}", plain(&value));
            }
            println!("  {:<25} {}", "Key", e.key_did());
            println!("\nThe agreement (version {}):\n\n{}\n", plain(&preview.agreement_version), plain(&preview.agreement));
            if e.offer().is_some_and(|o| o.is_test()) {
                println!("This is a test. The certificate proves nothing about anyone.");
            }
            match preview.approved_at {
                Some(at) => println!("You approved this at {}.", owt_vc::time::format_datetime(at as i64)),
                None => println!("If the names are right and you accept the agreement: approve-certificate {} {}", &e.id[..8], &preview.sha256[..8]),
            }
        }
        "approve-certificate" => {
            let [id, code] = rest.as_slice() else { bail!("approve-certificate <enrollment> <code>") };
            let id = find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), id)?;
            let shown = agent.enrollment(&id)?.preview.map(|p| p.sha256).filter(|sha256| code.len() >= 8 && sha256.starts_with(code));
            let Some(shown) = shown else { bail!("that is not the code of the preview: see certificate-preview") };
            agent.approve_certificate(&id, &shown).await?;
            println!("approved");
        }
        "decline-enrollment" => {
            let [id, reason @ ..] = rest.as_slice() else { bail!("decline-enrollment <enrollment> [reason]") };
            let id = find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), id)?;
            let reason = reason.join(" ");
            agent.decline_enrollment(&id, Some(reason.as_str()).filter(|r| !r.is_empty())).await?;
            println!("declined");
        }
        "code" => {
            let [id, code, shown @ ..] = rest.as_slice() else { bail!("code <enrollment> <code> <fingerprint>") };
            let id = find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), id)?;
            let plain = |s: &str| s.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_uppercase();
            let matches = plain(&shown.concat()) == plain(&agent.enrollment(&id)?.fingerprint());
            agent.submit_enrollment_code(&id, code, matches).await?;
            println!("sent");
        }
        "approve-ca" => {
            let [id] = rest.as_slice() else { bail!("approve-ca <enrollment>") };
            let id = find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), id)?;
            agent.approve_enrollment_ca(&id).await?;
            println!("approved");
        }
        "renew" => {
            let [id, url] = rest.as_slice() else { bail!("renew <enrollment> <invitation-url>") };
            let old = agent.enrollment(&find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), id)?)?;
            let e = agent.enroll_certificate(url, &old.email, Some(&old.id)).await?;
            println!("renewal {} with key {}", &e.id[..8], e.key_did());
        }
        "revoke" => {
            let [id, url, reason @ ..] = rest.as_slice() else { bail!("revoke <enrollment> <invitation-url> [reason]") };
            let id = find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), id)?;
            agent.revoke_certificate(&id, url, reason.first().copied().unwrap_or("keyCompromise")).await?;
            println!("revoked");
        }
        "certificates" => {
            for e in agent.enrollments() {
                let state = serde_json::to_value(e.state)?;
                print!("{}  {}  {}  fingerprint {}", &e.id[..8], state.as_str().unwrap_or_default(), plain(&e.name()), e.fingerprint());
                if let Some(host) = e.ca_host() {
                    print!("  CA {host}");
                }
                if let Some(c) = &e.certificate {
                    print!("  serial {}  until {}  via {}", c.serial, c.not_after, c.trusted_via);
                    if let Some(why) = &c.revoked {
                        print!("  revoked ({why})");
                    }
                }
                if let Some(error) = &e.error {
                    print!("  {error}");
                }
                println!();
            }
        }
        "chain" => {
            let [id] = rest.as_slice() else { bail!("chain <enrollment>") };
            let e = agent.enrollment(&find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), id)?)?;
            print!("{}", e.certificate.map(|c| c.chain_pem).unwrap_or_default());
        }
        "signoff" => {
            let [url] = rest.as_slice() else { bail!("signoff <invitation-url>") };
            let s = agent.accept_signoff_invitation(url).await?;
            println!("sign-off {}: connected, waiting for the request", &s.id[..8]);
        }
        "signoffs" => {
            for s in agent.signoffs() {
                let state = serde_json::to_value(s.state)?;
                let body = s.request.clone().unwrap_or_default();
                print!("{}  {}  {}", &s.id[..8], state.as_str().unwrap_or_default(), s.mode.as_deref().unwrap_or("-"));
                if let Some(purpose) = body["purpose"].as_str() {
                    print!("  {purpose:?}");
                }
                match &s.requester {
                    Some(owt_holder::RequesterCheck::Verified { host }) => print!("  asked by {host} (verified)"),
                    _ if s.request.is_some() => print!("  asked by someone who says it is {}, which is not proven", body["requester_did"]),
                    _ => {}
                }
                if let Some(title) = body["asset"]["title"].as_str() {
                    print!("  asset {title}");
                }
                if body["delegation"]["format"] == "zcap" {
                    let d = &body["delegation"];
                    print!("  let {} ({}, {}, not checked by anyone) sign as {} until {}", d["delegate_name"], d["delegate_type"], d["agent"], d["allowed_action"], d["valid_until"]);
                }
                if let Some(scope) = body["delegation"]["scope"].as_object() {
                    print!("  scope {} {}", scope["production"], scope["uses"]);
                }
                let assertions: Vec<&str> = body["assertions"].as_array().into_iter().flatten().filter_map(|a| a["label"].as_str()).collect();
                if !assertions.is_empty() {
                    print!("  assertions {}", assertions.join(","));
                }
                if s.consent.is_some() {
                    print!("  with consent");
                }
                if let Some(blocker) = s.blocker.as_ref().filter(|_| s.state == owt_holder::SignoffState::RequestReceived) {
                    print!("  can't approve: {blocker}");
                }
                if let Some(label) = s.ack.as_ref().and_then(|a| a["manifest_label"].as_str()) {
                    print!("  manifest {label}");
                }
                if let Some(error) = &s.error {
                    print!("  {error}");
                }
                println!();
            }
        }
        "approve" => {
            let [id, enrollment @ ..] = rest.as_slice() else { bail!("approve <signoff> [enrollment]") };
            let id = find_id("sign-off", agent.signoffs().into_iter().map(|s| s.id), id)?;
            let enrollment = match enrollment.first() {
                Some(e) => Some(find_id("enrollment", agent.enrollments().into_iter().map(|e| e.id), e)?),
                None => None,
            };
            agent.approve_signoff(&id, enrollment.as_deref()).await?;
            println!("approved");
        }
        "approve-card" => {
            let [id, card] = rest.as_slice() else { bail!("approve-card <signoff> <credential>") };
            let id = find_id("sign-off", agent.signoffs().into_iter().map(|s| s.id), id)?;
            let card = find_id("credential", agent.signoff_cards(&id)?.into_iter().map(|c| c.id), card)?;
            agent.approve_signoff_with_card(&id, &card).await?;
            println!("approved, showing your name from the card");
        }
        "grant-with" => {
            let [id, rest @ ..] = rest.as_slice() else { bail!("grant-with <signoff> [<certificate or card> [public|pseudonymous]]") };
            let id = find_id("sign-off", agent.signoffs().into_iter().map(|s| s.id), id)?;
            let identities = agent.grant_identities(&id)?;
            if let Some(with) = rest.first() {
                let with = find_id("certificate or card", identities.iter().map(|i| i.id.clone()), with)?;
                let certificate = identities.iter().any(|i| i.id == with && i.kind == "certificate");
                let evidence = if certificate { owt_holder::Evidence::Certificate(with) } else { owt_holder::Evidence::Card(with) };
                let attribution = match rest.get(1).map(|s| s.as_ref()) {
                    Some("public") => Some(owt_holder::Attribution::Public),
                    Some("pseudonymous") => Some(owt_holder::Attribution::Pseudonymous),
                    Some(other) => bail!("{other}: say public or pseudonymous"),
                    None => None,
                };
                agent.approve_grant(&id, &evidence, attribution).await?;
                println!("sent; see `grants` for whether the service has it");
            } else {
                for i in identities {
                    let public: Vec<String> = i.public.iter().map(|(k, v)| format!("{k}: {v}")).collect();
                    println!("{}  {}  public: {}", i.id, i.kind, public.join(", "));
                }
            }
        }
        "decline-signoff" => {
            let [id, reason @ ..] = rest.as_slice() else { bail!("decline-signoff <id> [reason]") };
            let id = find_id("sign-off", agent.signoffs().into_iter().map(|s| s.id), id)?;
            let reason = (!reason.is_empty()).then(|| reason.join(" "));
            agent.decline_signoff(&id, reason.as_deref()).await?;
            println!("declined");
        }
        "grants" => {
            for g in agent.grants() {
                let subject = &g.credential["credentialSubject"];
                if let Some(attribution) = g.attribution {
                    let caveat = &g.credential["caveat"][0];
                    print!("{}  to {} {}  as {}  until {}  {}", g.id, caveat["delegateName"], g.credential["controller"].as_str().unwrap_or_default(), g.credential["allowedAction"], g.credential["expires"].as_str().unwrap_or_default(), attribution.as_str());
                    for (what, value) in [("for the agent:", &g.delegation_url), ("doesn't work until you sign in with the same card at", &g.link_url), ("may not exist:", &g.unconfirmed)] {
                        if let Some(value) = value {
                            print!("  {what} {value}");
                        }
                    }
                } else {
                    print!("{}  to {}  {} {}  until {}", g.id, subject["id"].as_str().unwrap_or_default(), subject["scope"]["production"], subject["scope"]["uses"], g.credential["validUntil"].as_str().unwrap_or_default());
                }
                if let Some(why) = &g.revoked {
                    print!("  revoked {why}");
                }
                println!();
                for n in &g.notices {
                    if g.attribution.is_some() {
                        println!("    signed {} at {}", n["hard_binding"]["hash"], n["signed_at"]);
                        continue;
                    }
                    println!("    signed {} ({}) at {}", n["manifest_label"].as_str().unwrap_or_default(), n["asset_sha256"].as_str().unwrap_or_default(), n["signed_at"]);
                }
            }
        }
        "revoke-grant" => {
            let [id, reason @ ..] = rest.as_slice() else { bail!("revoke-grant <grant> [reason]") };
            let id = find_id("grant", agent.grants().into_iter().map(|g| g.id), id)?;
            let reason = (!reason.is_empty()).then(|| reason.join(" "));
            agent.revoke_grant(&id, reason.as_deref()).await?;
            println!("revoked");
        }
        "check-grant" => {
            let [id] = rest.as_slice() else { bail!("check-grant <grant>") };
            let id = find_id("grant", agent.grants().into_iter().map(|g| g.id), id)?;
            agent.check_grant_notices(&id).await?;
            println!("asked");
        }
        "frameworks" => {
            for f in agent.trust_frameworks() {
                println!("{}  registry {}  asks `{}`{}{}", f.authority_id, f.endpoint, f.action, f.label.map(|l| format!("  ({l})")).unwrap_or_default(), f.governance.map(|g| format!("  governance {g}")).unwrap_or_default());
            }
        }
        "framework" => {
            let [authority, more @ ..] = rest.as_slice() else { bail!("framework <authority-id> [registry-url] [label]") };
            let (endpoint, label) = match more {
                [url, label @ ..] if url.starts_with("http") => (Some(*url), label.join(" ")),
                label => (None, label.join(" ")),
            };
            let f = agent.add_trust_framework(authority, endpoint, Some(&label)).await?;
            println!("trusting {} (registry {})", f.authority_id, f.endpoint);
        }
        "untrust-framework" => {
            let [authority] = rest.as_slice() else { bail!("untrust-framework <authority-id>") };
            agent.remove_trust_framework(authority)?;
            println!("no longer trusted");
        }
        "issuers" => {
            let authorized = agent.check_credential_issuers().await?;
            for c in agent.credentials() {
                println!("{}  {}  from {}{}", &c.id[..8], c.credential_type, Agent::short_did(&c.issuer), issuer_text(&c));
            }
            println!("{authorized} authorized");
        }
        "trqp" => {
            let [kind, entity, authority, action, resource, more @ ..] = rest.as_slice() else {
                bail!("trqp <authorization|recognition> <entity-id> <authority-id> <action> <resource> [time] [registry-url]")
            };
            let kind = match *kind {
                "authorization" | "authorize" => owt_vc::trqp::QueryKind::Authorization,
                "recognition" | "recognize" => owt_vc::trqp::QueryKind::Recognition,
                other => bail!("{other}: authorization or recognition"),
            };
            let time = more.iter().find(|m| !m.starts_with("http")).copied();
            let endpoint = more.iter().find(|m| m.starts_with("http")).copied();
            let query = owt_vc::trqp::Query::new(*entity, *authority, *action, *resource).at(time);
            let answer = agent.trqp_query(kind, &query, endpoint).await?;
            println!("{}", serde_json::to_string_pretty(&answer)?);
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
                let redirect = owt_holder::oid4vci::LoopbackRedirect::bind().await?;
                let page = agent.begin_openid_sign_in(&id, &redirect.redirect_uri()).await?;
                println!("Sign in with the issuer in your browser:\n  {page}");
                let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
                let _ = std::process::Command::new(opener).arg(&page).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
                let back = redirect.wait().await?;
                agent.complete_openid_sign_in(&back).await?
            } else {
                agent.accept_openid_offer(&id, code.first().copied()).await?
            };
            print_openid_outcome(&offer);
        }
        "collect" => {
            match rest.as_slice() {
                [] => println!("received {} credential(s)", agent.collect_openid_offers().await),
                [id] => {
                    let id = find_id("offer", agent.openid_offers().into_iter().map(|o| o.id), id)?;
                    print_openid_outcome(&agent.collect_openid_offer(&id).await?);
                }
                _ => bail!("collect [offer]"),
            }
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
            let agreed = rest.contains(&"--agree");
            let rest: Vec<&str> = rest.iter().copied().filter(|word| *word != "--agree").collect();
            let [id, picks @ ..] = rest.as_slice() else { bail!("{command} <id> [query=credential …] [--agree]") };
            let id = find_id("request", agent.openid_requests().into_iter().map(|r| r.id), id)?;
            let chosen = choices(agent, picks)?;
            let request = agent.openid_request(&id)?;
            let preview = agent.openid_request_preview(&id, &chosen)?;
            let shown = preview.iter().map(|(query, shared)| (query.clone(), shared.credential_id.clone())).collect();
            for (query, shared) in preview {
                println!("{query}: credential {} ({})", &shared.credential_id[..8], shared.credential_type);
                for (path, value) in shared.disclosed {
                    println!("    {} = {value}", serde_json::to_string(&path)?);
                }
                for place in shared.agrees_to {
                    println!("    agrees to: {}", transaction_text(&request.transactions[place]));
                }
            }
            if command == "present" {
                if !request.transactions.is_empty() && !agreed {
                    bail!("this agrees to more than sharing (see above): add --agree if you do");
                }
                let sent = agent.accept_openid_request(&id, &shown).await?;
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
            let preview = agent.proof_request_preview(&id, &chosen)?;
            let shown = preview.iter().map(|(query, shared)| (query.clone(), shared.credential_id.clone())).collect();
            for (query, shared) in preview {
                println!("{query}: credential {} ({})", &shared.credential_id[..8], shared.credential_type);
                if let Some(reason) = &shared.reason {
                    println!("  why: {reason}");
                }
                for (path, value) in shared.disclosed {
                    println!("    {} = {value}", serde_json::to_string(&path)?);
                }
                for (path, value) in shared.always {
                    println!("    {} = {value} (always shown)", serde_json::to_string(&path)?);
                }
                for pointer in shared.missing {
                    println!("    {pointer}: asked for, but not in the credential");
                }
            }
            if command == "present" {
                agent.accept_proof_request(&id, &shown).await?;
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

    // Credentials that issuers give later
    let collector = agent.clone();
    tokio::spawn(async move {
        loop {
            collector.collect_openid_offers().await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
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
fn issuer_trust_text(t: &owt_holder::IssuerTrust) -> String {
    use owt_holder::IssuerTrustState::*;
    let state = match t.state {
        Authorized => format!("issuer authorized by {}", t.authority_id.as_deref().unwrap_or("?")),
        NotAuthorized => "issuer NOT AUTHORIZED".to_string(),
        UntrustedFramework => "untrusted framework".to_string(),
        Unavailable => "issuer unchecked".to_string(),
    };
    format!("  [{state}{}]", t.message.as_deref().filter(|_| t.state != Authorized).map(|m| format!(": {m}")).unwrap_or_default())
}

fn issuer_text(c: &owt_holder::CredentialSummary) -> String {
    c.issuer_trust.as_ref().map(issuer_trust_text).unwrap_or_default()
}

fn status_text(c: &owt_holder::CredentialSummary) -> String {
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

fn print_openid_outcome(offer: &owt_holder::OpenIdOffer) {
    println!("received {} credential(s)", offer.credential_ids.len());
    if let Some(at) = offer.check_at {
        let seconds = at.saturating_sub(owt_didcomm::message::now_seconds());
        println!("the issuer gives the rest later; the wallet asks again in {seconds} s, and so on while it is open");
    }
    if let Some(error) = &offer.error {
        println!("{error}");
    }
}

fn print_openid_offer(offer: &owt_holder::OpenIdOffer) {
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

fn print_openid_request(request: &owt_holder::OpenIdRequest) {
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
    for transaction in &request.transactions {
        println!("          asks you to agree to: {}", transaction_text(transaction));
    }
}

fn transaction_text(transaction: &owt_holder::Transaction) -> String {
    let details: Vec<String> = transaction.details.iter().map(|(label, value)| format!("{label}: {value:?}")).collect();
    format!("{}: {}", transaction.title, details.join(", "))
}
