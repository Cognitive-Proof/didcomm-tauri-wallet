//! What CAWG Certificate Enrollment and Sign-off share (did-com-o-tron's docs/protocols/cawg-didcomm-common-1.0.md, draft
//! revision 3): the proofs that messages carry, what every message needs, and what is kept of the messages that came.
//!
//! A proof is an attachment `{ "json": <statement>, "jws": … }`: the statement names the message (id, type, threads,
//! addresses, times) and has digests of its body and of its other attachments, and the JWS signs the statement's JCS.
//! Ours are by a `did:key`; those of a CA or a requester are by a key of its `did:web`, which
//! [`Agent::check_web_proof`] looks up.

use owt_agent::web::did_web_host;
use owt_didcomm::did::key::did_key_url;
use owt_didcomm::did::{did_of, same_did};
use owt_didcomm::encoding::{b64url_decode, b64url_encode};
use owt_didcomm::message::{now_seconds, Attachment};
use owt_didcomm::{Ed25519KeyPair, Message, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::agent::Agent;
use crate::error::{AgentError, Result};

pub const REVISION: u64 = 3;
pub(crate) const PROOF: &str = "proof";
/// How far a peer's clock may be ahead of ours.
pub(crate) const CLOCK_SKEW: u64 = 60;
pub(crate) const DAY: u64 = 24 * 60 * 60;
/// The longest any exchange lasts, and so how long it can matter that a message came before (with a day to spare).
const LONGEST: u64 = 7 * DAY;

fn problem(message: impl Into<String>) -> AgentError {
    AgentError::Protocol(message.into())
}

pub(crate) fn jcs(value: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| problem(format!("JCS: {e}")))
}

pub(crate) fn digest(value: &Value) -> Result<String> {
    Ok(b64url_encode(Sha256::digest(jcs(value)?)))
}

/// What the proofs of a message sign: all of it but these attachments, which are the proofs it must carry.
/// `protocol` is the PIURI.
pub(crate) fn statement(message: &Message, protocol: &str, proofs: &[&str]) -> Result<Value> {
    let mut attachments = Map::new();
    for a in message.attachments.iter().flatten() {
        let id = a.id.clone().ok_or_else(|| problem("an attachment has no id"))?;
        if !proofs.contains(&id.as_str()) && attachments.insert(id.clone(), json!(digest(&a.data)?)).is_some() {
            return Err(problem(format!("several attachments are called {id}")));
        }
    }
    let mut about = json!({
        "id": message.id, "type": message.type_, "from": message.from, "to": message.to,
        "created_time": message.created_time, "expires_time": message.expires_time,
    });
    for (name, value) in [("thid", &message.thid), ("pthid", &message.pthid)] {
        if let Some(value) = value {
            about[name] = json!(value);
        }
    }
    Ok(json!({
        "type": format!("{protocol}/proof"),
        "revision": REVISION,
        "message": about,
        "body_sha256": digest(&message.body)?,
        "attachments_sha256": attachments,
    }))
}

/// Add a proof per `(attachment id, key)`, all over the same statement. The message must be complete, with its addresses
/// and times: they are signed.
pub(crate) fn attach_proofs(message: &mut Message, protocol: &str, proofs: &[(&str, &Ed25519KeyPair)]) -> Result<()> {
    if message.from.is_none() || message.to.is_none() || message.created_time.is_none() || message.expires_time.is_none() {
        return Err(problem("a message needs its addresses and times before its proofs"));
    }
    let ids: Vec<&str> = proofs.iter().map(|(id, _)| *id).collect();
    let statement = statement(message, protocol, &ids)?;
    let payload = b64url_encode(jcs(&statement)?);
    for (id, key) in proofs {
        let header = b64url_encode(json!({ "alg": "EdDSA", "kid": did_key_url(&key.public()) }).to_string());
        let signature = b64url_encode(key.sign(format!("{header}.{payload}").as_bytes()));
        let mut attachment = Attachment::json(*id, statement.clone());
        attachment.data["jws"] = json!(format!("{header}..{signature}"));
        message.attachments.get_or_insert_with(Vec::new).push(attachment);
    }
    Ok(())
}

/// Why a message can't be taken.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Expired,
    Unexpected(String),
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Expired => f.write_str("the message has expired"),
            Self::Unexpected(why) => f.write_str(why),
        }
    }
}

fn unexpected<T>(why: impl Into<String>) -> std::result::Result<T, Fault> {
    Err(Fault::Unexpected(why.into()))
}

/// Check a message's times. `deadline` is when the exchange it belongs to ends.
pub(crate) fn check_times(message: &Message, now: u64, deadline: Option<u64>) -> std::result::Result<(), Fault> {
    let (Some(created), Some(expires)) = (message.created_time, message.expires_time) else {
        return unexpected("the message doesn't say when it was made and when it expires");
    };
    if created > now + CLOCK_SKEW {
        return unexpected("the message is from the future");
    }
    if now >= expires {
        return Err(Fault::Expired);
    }
    if deadline.is_some_and(|deadline| expires > deadline) {
        return unexpected("the message expires after the exchange it belongs to");
    }
    Ok(())
}

/// Refuse a message that opens an exchange of more than `longest` seconds.
pub(crate) fn check_lifetime(message: &Message, longest: u64) -> std::result::Result<(), Fault> {
    let lasts = message.expires_time.unwrap_or(u64::MAX).saturating_sub(message.created_time.unwrap_or_default());
    if lasts > longest { unexpected(format!("the exchange may last at most {} hours", longest / 3600)) } else { Ok(()) }
}

/// Refuse body fields and attachments that the protocol doesn't have for this message. What is missing is up to its reader.
pub(crate) fn check_shape(message: &Message, fields: &[&str], attachments: impl Fn(&str) -> bool) -> std::result::Result<(), Fault> {
    let Some(body) = message.body.as_object() else { return unexpected("the body is not an object") };
    if let Some(field) = body.keys().find(|k| !fields.contains(&k.as_str())) {
        return unexpected(format!("the message has an unknown field `{field}`"));
    }
    let mut seen: Vec<&str> = vec![];
    for a in message.attachments.iter().flatten() {
        let id = a.id.as_deref().unwrap_or_default();
        if seen.contains(&id) {
            return unexpected(format!("the message has several attachments `{id}`"));
        }
        if !attachments(id) {
            return unexpected(format!("the message has an unknown attachment `{id}`"));
        }
        seen.push(id);
    }
    Ok(())
}

/// A did:web's host as people should see it: `host`, `host:port` or `host/path`. Names in other scripts are in their
/// `xn--` form: a did:web is ASCII.
pub(crate) fn shown_host(did: &str) -> Option<String> {
    let mut shown = did_web_host(did).ok()?;
    for segment in did.strip_prefix("did:web:")?.split(':').skip(1) {
        shown.push('/');
        shown.push_str(segment);
    }
    Some(shown)
}

/// A message that came in one of these exchanges, and what we answered: when it comes again, the same answer goes out
/// and nothing is done twice.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub connection_id: String,
    pub message_id: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<Message>,
    pub kept_until: u64,
}

impl Agent {
    /// Whether a message comes for the first time. When it comes again, our answer to it goes out again; when another
    /// message has its id, that one is ignored.
    pub(crate) async fn is_new(&self, connection_id: &str, message: &Message, deadline: Option<u64>) -> Result<bool> {
        let digest = digest(&serde_json::to_value(message).map_err(|e| problem(e.to_string()))?)?;
        let now = now_seconds();
        let known = {
            let mut store = self.store();
            let receipts = &mut store.data.receipts;
            receipts.retain(|r| r.kept_until > now);
            let known = receipts.iter().find(|r| r.connection_id == connection_id && r.message_id == message.id).cloned();
            if known.is_none() {
                let ends = deadline.or(message.expires_time).unwrap_or(now).clamp(now, now + LONGEST);
                receipts.push(Receipt { connection_id: connection_id.into(), message_id: message.id.clone(), digest: digest.clone(), reply: None, kept_until: ends + DAY });
                store.save()?;
            }
            known
        };
        let Some(known) = known else { return Ok(true) };
        if known.digest != digest {
            tracing::warn!(id = message.id, "ignoring another message with the id of an earlier one");
        } else if let Some(reply) = known.reply {
            if let Err(error) = self.send(connection_id, reply).await {
                tracing::warn!(%error, "could not repeat an answer");
            }
        }
        Ok(false)
    }

    /// Send our answer to the message `answers`, once it is kept for when that message comes again.
    pub(crate) async fn reply(&self, connection_id: &str, answers: &str, reply: Message) -> Result<()> {
        {
            let mut store = self.store();
            if let Some(receipt) = store.data.receipts.iter_mut().find(|r| r.connection_id == connection_id && r.message_id == answers) {
                receipt.reply = Some(reply.clone());
                store.save()?;
            }
        }
        self.send(connection_id, reply).await
    }

    /// Whether a message is from the peer of a connection to us, and to nobody else.
    pub(crate) fn check_addresses(&self, connection_id: &str, message: &Message) -> std::result::Result<(), Fault> {
        let connection = self.connection(connection_id).map_err(|e| Fault::Unexpected(e.to_string()))?;
        let from_them = message.from.as_deref().is_some_and(|from| same_did(from, &connection.their_did));
        // Credo names a did:peer:4 in both of its forms, once it has seen the short one
        let to_us = message.to.as_ref().is_some_and(|to| !to.is_empty() && to.iter().all(|to| same_did(to, &connection.our_did)));
        if from_them && to_us { Ok(()) } else { unexpected("the message is for another connection") }
    }

    /// What every message needs: its addresses and its times.
    pub(crate) fn check_envelope(&self, connection_id: &str, message: &Message, deadline: Option<u64>) -> std::result::Result<(), Fault> {
        self.check_addresses(connection_id, message)?;
        check_times(message, now_seconds(), deadline)
    }

    /// Check the proof `id` of a message that says it is from `did`: it must be about this message, on this connection,
    /// by a key that the document of this did:web lists now under `assertionMethod`. Returns the host to show. Anything
    /// short of that is an error, a host that doesn't answer too: nothing then shows who writes.
    pub(crate) async fn check_web_proof(&self, connection_id: &str, message: &Message, protocol: &str, id: &str, did: &str) -> std::result::Result<String, String> {
        let mut proofs = message.attachments.iter().flatten().filter(|a| a.id.as_deref() == Some(id));
        let proof = proofs.next().ok_or("the message has no proof of who sent it")?;
        if proofs.next().is_some() {
            return Err("the message has several proofs".into());
        }
        self.check_addresses(connection_id, message).map_err(|_| "the proof is for another connection")?;
        let statement = statement(message, protocol, &[id]).map_err(|e| e.to_string())?;
        if proof.data.get("json") != Some(&statement) {
            return Err("the proof is not about this message".into());
        }

        let jws = proof.data.get("jws").and_then(Value::as_str).unwrap_or_default();
        let (header, signature) = jws.split_once("..").ok_or("the proof is not a detached JWS")?;
        let decoded: Value = b64url_decode(header).ok().and_then(|h| serde_json::from_slice(&h).ok()).ok_or("the proof's header is malformed")?;
        let signature = b64url_decode(signature).map_err(|_| "the proof's signature is malformed")?;
        if decoded["alg"] != "EdDSA" || decoded.get("crit").is_some() {
            return Err("the proof is not signed with EdDSA, or asks for more than that".into());
        }
        let kid = decoded["kid"].as_str().unwrap_or_default();
        if did_of(kid) != did {
            return Err(format!("the proof is by {}, not by {did}", did_of(kid)));
        }
        let host = shown_host(did).ok_or_else(|| format!("{did} is not a did:web"))?;
        let document = self.web_document(did).await?;
        let key = document.assertion_key(kid).map(|method| &method.key).ok_or_else(|| format!("{host} doesn't list the key of the proof"))?;
        if !matches!(key, PublicKey::Ed25519(_)) {
            return Err("the proof's key is not Ed25519".into());
        }
        let payload = b64url_encode(jcs(&statement).map_err(|e| e.to_string())?);
        key.verify_ed25519(format!("{header}.{payload}").as_bytes(), &signature).map_err(|_| "the proof's signature is wrong")?;
        Ok(host)
    }

    /// A did:web's document, as its host has it now.
    pub(crate) async fn web_document(&self, did: &str) -> std::result::Result<owt_didcomm::did::DidDoc, String> {
        let host = shown_host(did).ok_or_else(|| format!("{did} is not a did:web"))?;
        match self.web().did_web_answer(did).await {
            Ok(Ok(document)) => Ok(document),
            Ok(Err(error)) => Err(format!("{host} doesn't have the DID document it should: {error}")),
            Err(error) => {
                tracing::warn!(%error, did, "could not read a DID document");
                Err(format!("{host} could not be asked for its keys"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROTOCOL: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0";

    fn message() -> Message {
        let mut message = Message::new(format!("{PROTOCOL}/response"), json!({ "nonce": "n", "code": "123456" })).thid("req-1").expires_time(2_000);
        message.created_time = Some(1_000);
        message.from = Some("did:peer:4wallet".into());
        message.to = Some(vec!["did:peer:2ca".into()]);
        message
    }

    #[test]
    fn proofs_sign_the_message_as_its_receiver_checks_it() {
        let (new, old) = (Ed25519KeyPair::generate(), Ed25519KeyPair::generate());
        let mut message = message().attach(Attachment::json("other", json!({ "b": 1, "a": 2 })));
        attach_proofs(&mut message, PROTOCOL, &[(PROOF, &new), ("prior-proof", &old)]).unwrap();
        let attachments = message.attachments.as_ref().unwrap();
        let signed = statement(&message, PROTOCOL, &[PROOF, "prior-proof"]).unwrap();
        for (proof, key) in [(&attachments[1], &new), (&attachments[2], &old)] {
            assert_eq!(proof.data["json"], signed);
            let (header, signature) = proof.data["jws"].as_str().unwrap().split_once("..").unwrap();
            let input = format!("{header}.{}", b64url_encode(jcs(&signed).unwrap()));
            key.public().verify_ed25519(input.as_bytes(), &b64url_decode(signature).unwrap()).unwrap();
        }
        assert_eq!(signed["message"], json!({ "id": message.id, "type": message.type_, "thid": "req-1", "from": "did:peer:4wallet", "to": ["did:peer:2ca"], "created_time": 1000, "expires_time": 2000 }));
        assert_eq!(signed["revision"], 3);
        assert_eq!(signed["attachments_sha256"], json!({ "other": digest(&json!({ "json": { "a": 2, "b": 1 } })).unwrap() }));
        // A proof that the message shouldn't have is part of what is signed
        assert_ne!(statement(&message, PROTOCOL, &[PROOF]).unwrap(), signed);
        // Without times there is nothing to sign
        message.expires_time = None;
        assert!(attach_proofs(&mut message, PROTOCOL, &[(PROOF, &new)]).is_err());
    }

    #[test]
    fn times() {
        let at = |created, now, deadline| {
            let mut m = message();
            m.created_time = Some(created);
            check_times(&m, now, deadline)
        };
        assert_eq!(at(1_060, 1_000, None), Ok(()));
        assert!(matches!(at(1_061, 1_000, None), Err(Fault::Unexpected(_))));
        assert_eq!(at(1_000, 1_999, Some(2_000)), Ok(()));
        assert_eq!(at(1_000, 2_000, None), Err(Fault::Expired));
        assert!(matches!(at(1_000, 1_500, Some(1_999)), Err(Fault::Unexpected(_))));
        assert!(check_lifetime(&message(), 1_000).is_ok() && check_lifetime(&message(), 999).is_err());
    }

    #[test]
    fn shapes() {
        let m = message().attach(Attachment::json("x", json!({})));
        assert!(check_shape(&m, &["nonce", "code"], |id| id == "x").is_ok());
        assert!(check_shape(&m, &["nonce"], |id| id == "x").is_err());
        assert!(check_shape(&m, &["nonce", "code"], |_| false).is_err());
        assert!(check_shape(&m.attach(Attachment::json("x", json!({}))), &["nonce", "code"], |id| id == "x").is_err());
    }

    #[test]
    fn the_host_is_shown_with_its_port_and_path() {
        for (did, shown) in [
            ("did:web:a.example", Some("a.example")),
            ("did:web:a.example%3A8443", Some("a.example:8443")),
            ("did:web:shared.example:users:mallory", Some("shared.example/users/mallory")),
            ("did:web:xn--exmple-cua.example", Some("xn--exmple-cua.example")),
            ("did:web:exämple.example", None),
            ("did:web:a.example@b.example", None),
            ("did:key:z6Mk", None),
        ] {
            assert_eq!(shown_host(did).as_deref(), shown, "{did}");
        }
    }

    /// The protocol's own test vectors (did-com-o-tron, docs/protocols/revision-3-vectors).
    #[test]
    fn the_statements_of_the_protocols_vectors() {
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
        let mut checked = 0;
        for file in std::fs::read_dir(folder).unwrap() {
            let value: Value = serde_json::from_slice(&std::fs::read(file.unwrap().path()).unwrap()).unwrap();
            for message in value["messages"].as_array().into_iter().flatten() {
                let message: Message = serde_json::from_value(message.clone()).unwrap();
                let known = [PROOF, "prior-proof", "principal-proof", "requester-proof", "ca-proof"];
                let proofs: Vec<&str> = known.into_iter().filter(|id| message.attachment(id).is_some()).collect();
                let protocol = message.type_.rsplit_once('/').unwrap().0;
                for id in &proofs {
                    assert_eq!(message.attachment(id).unwrap().data["json"], statement(&message, protocol, &proofs).unwrap(), "{id} of {}", message.type_);
                    checked += 1;
                }
            }
        }
        assert!(checked > 15, "{checked}");
    }
}
