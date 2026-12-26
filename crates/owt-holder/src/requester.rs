//! Who asks for a sign-off. A requester writes from a pairwise did:peer and says in its `request` which did:web it is,
//! which anyone could say. So it signs the request with a key of that did:web, in a `requester-proof` attachment (CAWG
//! Sign-off, "Requester proof"), and the wallet checks that against the document its host publishes.

use owt_agent::web::did_web_host;
use owt_didcomm::did::{did_of, same_did};
use owt_didcomm::encoding::b64url_decode;
use owt_didcomm::{Message, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::Agent;
use crate::cawg::{jcs, statement_without};
use crate::error::AgentError;
use crate::signoff::PROOF_STATEMENT;

/// The attachment id.
pub const REQUESTER_PROOF: &str = "requester-proof";

/// Whether a requester has shown that it is the did:web it says it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum RequesterCheck {
    /// It holds a key of its did:web, which is at `host`: with its port and path, if it has them.
    Verified { host: String },
    /// Nothing shows who asks.
    Unproven { reason: String },
}

/// `host`, `host:port` or `host/path`. Names in other scripts are in their `xn--` form: a did:web is ASCII.
fn shown_host(did: &str) -> Option<String> {
    let mut shown = did_web_host(did).ok()?;
    for segment in did.strip_prefix("did:web:")?.split(':').skip(1) {
        shown.push('/');
        shown.push_str(segment);
    }
    Some(shown)
}

impl Agent {
    /// Check a `request`'s proof. An error is a proof that doesn't hold: the request must be refused.
    pub(crate) async fn check_requester(&self, connection_id: &str, message: &Message) -> Result<RequesterCheck, String> {
        let unproven = |reason: &str| Ok(RequesterCheck::Unproven { reason: reason.into() });
        let mut proofs = message.attachments.iter().flatten().filter(|a| a.id.as_deref() == Some(REQUESTER_PROOF));
        let Some(proof) = proofs.next() else { return unproven("the request has no proof") };
        if proofs.next().is_some() {
            return Err("the request has several proofs".into());
        }

        // The statement: about this message, on this connection
        let connection = self.connection(connection_id).map_err(|e| e.to_string())?;
        let from_them = message.from.as_deref().is_some_and(|from| same_did(from, &connection.their_did));
        let to_us = matches!(message.to.as_deref(), Some([to]) if same_did(to, &connection.our_did));
        if !from_them || !to_us {
            return Err("the proof is for another connection".into());
        }
        let statement = statement_without(message, PROOF_STATEMENT, &[REQUESTER_PROOF]).map_err(|e| e.to_string())?;
        if proof.data.get("json") != Some(&statement) {
            return Err("the proof is not about this request".into());
        }

        // The key: one of the did:web the request names
        let jws = proof.data.get("jws").and_then(Value::as_str).unwrap_or_default();
        let (header, signature) = jws.split_once("..").ok_or("the proof is not a detached JWS")?;
        let decoded: Value = b64url_decode(header).ok().and_then(|h| serde_json::from_slice(&h).ok()).ok_or("the proof's header is malformed")?;
        let signature = b64url_decode(signature).map_err(|_| "the proof's signature is malformed")?;
        if decoded["alg"] != "EdDSA" {
            return Err("the proof is not signed with EdDSA".into());
        }
        let kid = decoded["kid"].as_str().unwrap_or_default();
        let requester = message.body_str("requester_did").unwrap_or_default();
        if did_of(kid) != requester {
            return Err(format!("the proof is by {}, not by {requester}", did_of(kid)));
        }
        let host = shown_host(requester).ok_or_else(|| format!("{requester} is not a did:web"))?;
        let document = match self.web().did_web_answer(requester).await {
            Ok(Ok(document)) => document,
            // A document with a kind of key that we can't read may still be right
            Ok(Err(AgentError::DidComm(owt_didcomm::Error::Unsupported(what)))) => {
                tracing::warn!(what, requester, "could not read the requester's DID document");
                return unproven(&format!("{host} has keys that this wallet can't read"));
            }
            Ok(Err(error)) => return Err(format!("{host} doesn't have the DID document it should: {error}")),
            Err(error) => {
                tracing::warn!(%error, requester, "could not read the requester's DID document");
                return unproven(&format!("{host} could not be asked for its keys"));
            }
        };
        let key = document.assertion_key(kid).map(|method| &method.key).ok_or_else(|| format!("{host} doesn't list the key of the proof"))?;
        if !matches!(key, PublicKey::Ed25519(_)) {
            return Err("the proof's key is not Ed25519".into());
        }
        let payload = owt_didcomm::encoding::b64url_encode(jcs(&statement).map_err(|e| e.to_string())?);
        key.verify_ed25519(format!("{header}.{payload}").as_bytes(), &signature).map_err(|_| "the proof's signature is wrong")?;
        Ok(RequesterCheck::Verified { host })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
