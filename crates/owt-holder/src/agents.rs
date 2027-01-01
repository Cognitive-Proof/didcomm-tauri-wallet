//! Agents that act for the person on websites, such as Utopia Agent (`https://utopia-world.dev/protocols/agent-approval/1.0`).
//!
//! | Message | From | |
//! | --- | --- | --- |
//! | `introduce` | agent | `{ name, agent }`: may it act for the person? `agent` is the did:key it signs in to sites with |
//! | `introduce-answer` | wallet | `{ allowed }`, in the thread of the question |
//! | `site` | agent | `{ site }`: may it sign in, and send things, there? |
//! | `site-answer` | wallet | `{ site, allowed }`, in the thread of the question; or later, without one, to take it back |
//! | `request` | agent | `{ invitation }`: a site's signed invitation. The site itself then asks the person |
//! | `withdrawn` | wallet | `{ site, action?, item? }`: the person took back what they agreed to there, and the site confirmed it |
//! | `disconnect` | wallet | `{}`: the agent may not act for the person any more |
//!
//! An agent can only bring a site and the wallet together. What the site asks (to agree to terms, to show a credential)
//! comes on a connection of its own, and is answered there by the person: the agent can't read or answer it.

use owt_didcomm::message::now_seconds;
use owt_didcomm::Message;
use owt_vc::time::parse_datetime;
use owt_vc::w3c::{self, CREDENTIALS_V2_CONTEXT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agent::{Agent, AgentEvent};
use crate::error::{AgentError, Result};
use crate::exchange::{check_lifetime, DAY};
use crate::ld::ld_loader;
use crate::store::{CredentialExchange, CredentialExchangeState, ProofExchangeState, WithIssuer};
use crate::web::did_web_host;

pub const PIURI: &str = "https://utopia-world.dev/protocols/agent-approval/1.0";
/// The goal code of an agent's invitation.
pub const GOAL_CODE: &str = "utopia.agent";
const INVITATION_CONTEXT: &str = "https://utopia-world.dev/contexts/SignedInvitation/v1.jsonld";
const MAX_NAME: usize = 60;
const MAX_OPEN_QUESTIONS: usize = 20;

/// An agent on a connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLink {
    pub connection_id: String,
    /// What it calls itself. Nobody checked it.
    pub name: String,
    /// The did:key that sites know it by.
    pub agent: String,
    /// Whether the person let it act for them. Until then it is only asking.
    pub allowed: bool,
    /// The sites it may deal with.
    pub sites: Vec<String>,
    /// The message it asked with.
    pub message_id: String,
    pub created_at: u64,
}

/// An agent asks to deal with a site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteQuestion {
    /// The message it asked with.
    pub id: String,
    pub connection_id: String,
    pub site: String,
    pub expires: u64,
    pub created_at: u64,
}

/// A site's request that an agent passed on. What the site asks is in the exchanges of `site_connection_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub id: String,
    /// The agent's connection, and what it was called then.
    pub connection_id: String,
    pub agent_name: String,
    pub agent: String,
    pub site: String,
    /// The site's DID.
    pub issuer: String,
    pub site_connection_id: Option<String>,
    /// The id of the credential with the site's terms.
    pub terms: Option<String>,
    /// Whether a receipt for them came.
    pub receipt: bool,
    pub expires: u64,
    pub created_at: u64,
}

fn problem(message: impl Into<String>) -> AgentError {
    AgentError::Protocol(message.into())
}

fn body_text<'a>(message: &'a Message, name: &str) -> Result<&'a str> {
    message.body.get(name).and_then(Value::as_str).filter(|s| !s.trim().is_empty()).ok_or_else(|| problem(format!("the agent's message has no {name}")))
}

/// A public host name, as people read it: lower case ASCII, no port.
fn is_site(name: &str) -> bool {
    let label = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    name.len() <= 253 && name.contains('.') && name.split('.').all(label) && !name.split('.').next_back().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
}

/// What a site's signed invitation says, before its signature is checked: its DID and host, the agent it was given to, the
/// invitation in it, and when it ends.
fn read_invitation(signed: &Value, now: u64) -> Result<(String, String, String, String, u64)> {
    let text = |at: &str| signed.pointer(at).and_then(Value::as_str).ok_or_else(|| problem("the site's invitation is not complete"));
    if signed["@context"] != json!([CREDENTIALS_V2_CONTEXT, INVITATION_CONTEXT]) || signed["type"] != json!(["VerifiableCredential", "SignedInvitationCredential"]) {
        return Err(problem("the agent passed on something that is not a site's invitation"));
    }
    let issuer = text("/issuer")?;
    let site = did_web_host(issuer)?;
    if issuer != format!("did:web:{}", site.replace(':', "%3A")) {
        return Err(problem("the invitation is from a part of a site, not from the site itself"));
    }
    let ends = parse_datetime(text("/validUntil")?).and_then(|t| u64::try_from(t).ok()).filter(|ends| *ends > now).ok_or_else(|| problem("the site's invitation has ended"))?;
    Ok((issuer.into(), site, text("/credentialSubject/agent")?.into(), text("/credentialSubject/invitation")?.into(), ends))
}

impl Agent {
    /// The agents that act for the person, or ask to.
    pub fn agents(&self) -> Vec<AgentLink> {
        let store = self.store();
        store.data.agents.iter().filter(|a| store.data.connections.iter().any(|c| c.id == a.connection_id)).cloned().collect()
    }

    /// The sites that agents ask to deal with, and can still be told about.
    pub fn site_questions(&self) -> Vec<SiteQuestion> {
        let now = now_seconds();
        self.store().data.site_questions.iter().filter(|q| q.expires > now).cloned().collect()
    }

    /// The requests of sites that agents passed on lately.
    pub fn approvals(&self) -> Vec<Approval> {
        self.store().data.approvals.clone()
    }

    fn allowed_agent(&self, connection_id: &str) -> Result<AgentLink> {
        let link = self.agents().into_iter().find(|a| a.connection_id == connection_id && a.allowed);
        link.ok_or_else(|| problem("this is not an agent that you let act for you"))
    }

    async fn tell_agent(&self, connection_id: &str, name: &str, body: Value, thid: Option<&str>) -> Result<()> {
        let mut message = Message::new(format!("{PIURI}/{name}"), body).expires_time(now_seconds() + DAY);
        if let Some(thid) = thid {
            message = message.thid(thid);
        }
        self.send(connection_id, message).await
    }

    /// Whether the message was one of these.
    pub(crate) async fn handle_agent_message(&self, connection_id: &str, message: &Message) -> Result<bool> {
        let Some(name) = message.type_.strip_prefix(PIURI).and_then(|rest| rest.strip_prefix('/')) else { return Ok(false) };
        if !matches!(name, "introduce" | "site" | "request") {
            return Ok(false);
        }
        self.check_envelope(connection_id, message, None).and_then(|()| check_lifetime(message, DAY)).map_err(|fault| problem(fault.to_string()))?;
        if !self.is_new(connection_id, message, None).await? {
            return Ok(true);
        }
        match name {
            "introduce" => self.agent_introduced(connection_id, message)?,
            "site" => self.site_asked(connection_id, message).await?,
            _ => {
                let (agent, connection_id, message) = (self.clone(), connection_id.to_string(), message.clone());
                // It asks the site for its keys, and connects to it: other messages shouldn't wait for that
                tokio::spawn(async move {
                    if let Err(error) = agent.approval_asked(&connection_id, &message).await {
                        agent.emit(AgentEvent::Error { error: format!("A request from your agent was refused: {error}") });
                    }
                });
            }
        }
        Ok(true)
    }

    fn agent_introduced(&self, connection_id: &str, message: &Message) -> Result<()> {
        let agent = body_text(message, "agent")?;
        if !agent.starts_with("did:key:z6Mk") || owt_didcomm::did::resolve_local(agent).is_err() {
            return Err(problem("the agent doesn't say which key it signs in with"));
        }
        let name: String = body_text(message, "name")?.trim().chars().filter(|c| !c.is_control()).take(MAX_NAME).collect();
        {
            let mut store = self.store();
            // The same agent, saying so again, keeps what it was allowed. Another one on this connection starts anew
            if store.data.agents.iter().any(|a| a.connection_id == connection_id && a.agent == agent && a.allowed) {
                return Ok(());
            }
            store.data.agents.retain(|a| a.connection_id != connection_id);
            store.data.site_questions.retain(|q| q.connection_id != connection_id);
            store.data.agents.push(AgentLink {
                connection_id: connection_id.into(),
                name,
                agent: agent.into(),
                allowed: false,
                sites: vec![],
                message_id: message.id.clone(),
                created_at: now_seconds(),
            });
            store.save()?;
        }
        self.emit(AgentEvent::AgentsUpdated { asking: true });
        Ok(())
    }

    /// Let an agent act for the person, or not.
    pub async fn answer_agent(&self, connection_id: &str, allowed: bool) -> Result<()> {
        let link = self.agents().into_iter().find(|a| a.connection_id == connection_id && !a.allowed).ok_or_else(|| problem("this agent isn't asking"))?;
        // Told first: if that fails, the person can answer again
        self.tell_agent(connection_id, "introduce-answer", json!({ "allowed": allowed }), Some(&link.message_id)).await?;
        {
            let mut store = self.store();
            if allowed {
                store.data.agents.iter_mut().filter(|a| a.connection_id == connection_id).for_each(|a| a.allowed = true);
            } else {
                store.data.agents.retain(|a| a.connection_id != connection_id);
            }
            store.save()?;
        }
        self.emit(AgentEvent::AgentsUpdated { asking: false });
        Ok(())
    }

    async fn site_asked(&self, connection_id: &str, message: &Message) -> Result<()> {
        let link = self.allowed_agent(connection_id)?;
        let site = body_text(message, "site")?;
        if !is_site(site) {
            return Err(problem("the agent asks about something that is not a site"));
        }
        if link.sites.iter().any(|s| s == site) {
            return self.tell_agent(connection_id, "site-answer", json!({ "site": site, "allowed": true }), Some(&message.id)).await;
        }
        let now = now_seconds();
        {
            let mut store = self.store();
            let questions = &mut store.data.site_questions;
            // Asked again: the last one is answered
            questions.retain(|q| q.expires > now && !(q.connection_id == connection_id && q.site == site));
            if questions.len() >= MAX_OPEN_QUESTIONS {
                return Err(problem("too many questions are open"));
            }
            questions.push(SiteQuestion { id: message.id.clone(), connection_id: connection_id.into(), site: site.into(), expires: message.expires_time.unwrap_or(now), created_at: now });
            store.save()?;
        }
        self.emit(AgentEvent::AgentsUpdated { asking: true });
        Ok(())
    }

    /// Let an agent deal with the site it asked about, or not.
    pub async fn answer_site(&self, question_id: &str, allowed: bool) -> Result<()> {
        let question = self.site_questions().into_iter().find(|q| q.id == question_id).ok_or_else(|| problem("this question is no longer open"))?;
        self.allowed_agent(&question.connection_id)?;
        self.tell_agent(&question.connection_id, "site-answer", json!({ "site": question.site, "allowed": allowed }), Some(&question.id)).await?;
        {
            let mut store = self.store();
            store.data.site_questions.retain(|q| q.id != question.id);
            if let Some(link) = store.data.agents.iter_mut().find(|a| a.connection_id == question.connection_id) {
                if allowed && !link.sites.contains(&question.site) {
                    link.sites.push(question.site);
                }
            }
            store.save()?;
        }
        self.emit(AgentEvent::AgentsUpdated { asking: false });
        Ok(())
    }

    /// Take back that an agent may deal with a site. That counts here at once, also if the agent can't be told now.
    pub async fn remove_agent_site(&self, connection_id: &str, site: &str) -> Result<()> {
        self.allowed_agent(connection_id)?;
        {
            let mut store = self.store();
            store.data.agents.iter_mut().filter(|a| a.connection_id == connection_id).for_each(|a| a.sites.retain(|s| s != site));
            store.save()?;
        }
        self.emit(AgentEvent::AgentsUpdated { asking: false });
        self.tell_agent(connection_id, "site-answer", json!({ "site": site, "allowed": false }), None).await
    }

    /// Tells the agent that brought these terms that the person took them back, so that it can say so in the chat. It
    /// learns what it asked the site for, and nothing else. That they are taken back doesn't depend on this.
    pub(crate) fn tell_withdrawn(&self, site: &str, claims: &serde_json::Map<String, Value>) {
        let Some(agent) = claims.get("agent").and_then(Value::as_str) else { return };
        let Some(link) = self.agents().into_iter().find(|a| a.allowed && a.agent == agent) else { return };
        let mut body = json!({ "site": site });
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        if let Some(action) = text("action") {
            body["action"] = json!(action);
        }
        if let Some(item) = ["item", "title", "film"].into_iter().find_map(text) {
            body["item"] = json!(item);
        }
        let wallet = self.clone();
        tokio::spawn(async move {
            if let Err(error) = wallet.tell_agent(&link.connection_id, "withdrawn", body, None).await {
                tracing::warn!("could not tell the agent that terms were taken back: {error}");
            }
        });
    }

    /// An agent may not act for the person any more. As [`Self::remove_agent_site`], if it can't be told.
    pub async fn disconnect_agent(&self, connection_id: &str) -> Result<()> {
        {
            let mut store = self.store();
            let before = store.data.agents.len();
            store.data.agents.retain(|a| a.connection_id != connection_id);
            if store.data.agents.len() == before {
                return Ok(());
            }
            store.data.site_questions.retain(|q| q.connection_id != connection_id);
            store.save()?;
        }
        self.emit(AgentEvent::AgentsUpdated { asking: false });
        self.tell_agent(connection_id, "disconnect", json!({}), None).await
    }

    /// An agent passes on a site's request. Nothing is sent to the site before it is clear that the invitation is the
    /// site's, that it gave it to this agent, and that the person lets this agent deal with that site.
    async fn approval_asked(&self, connection_id: &str, message: &Message) -> Result<()> {
        let link = self.allowed_agent(connection_id)?;
        let signed = message.body.get("invitation").ok_or_else(|| problem("there is no invitation in it"))?;
        let (issuer, site, agent, invitation, ends) = read_invitation(signed, now_seconds())?;
        if agent != link.agent {
            return Err(problem(format!("{site} gave this invitation to another agent")));
        }
        if !link.sites.contains(&site) {
            return Err(problem(format!("you didn't let this agent deal with {site}")));
        }
        let document = self.web().did_web(&issuer).await?;
        {
            let store = self.store();
            w3c::verify_credential(signed, &WithIssuer(Some(&document), &store), &ld_loader(&store), now_seconds()).map_err(|e| problem(format!("{site} didn't sign this invitation: {e}")))?;
        }
        let id = uuid::Uuid::new_v4().to_string();
        let now = now_seconds();
        {
            let mut store = self.store();
            store.data.approvals.retain(|a| a.created_at + DAY > now);
            store.data.approvals.push(Approval {
                id: id.clone(),
                connection_id: connection_id.into(),
                agent_name: link.name,
                agent,
                site,
                issuer,
                site_connection_id: None,
                terms: None,
                receipt: false,
                expires: ends,
                created_at: now,
            });
            store.save()?;
        }
        let connected = self.accept_invitation(&invitation).await;
        let waiting: Vec<CredentialExchange> = {
            let mut store = self.store();
            let connected = match connected {
                Ok(connection) => connection,
                Err(error) => {
                    store.data.approvals.retain(|a| a.id != id);
                    store.save()?;
                    return Err(error);
                }
            };
            store.data.approvals.iter_mut().filter(|a| a.id == id).for_each(|a| a.site_connection_id = Some(connected.id.clone()));
            store.save()?;
            // The site can be faster than we are
            store.data.credential_exchanges.iter().filter(|e| e.connection_id == connected.id && e.state == CredentialExchangeState::OfferReceived).cloned().collect()
        };
        for exchange in waiting {
            if self.take_for_approval(&exchange)? {
                self.accept_in_background(exchange.id);
            }
        }
        Ok(())
    }

    /// Whether an offered credential is taken without asking: the site's terms, once, and once the person agreed to them,
    /// the receipt, once. Anything else is up to the person, as ever.
    pub(crate) fn take_for_approval(&self, exchange: &CredentialExchange) -> Result<bool> {
        let credential = &exchange.offer["credential"];
        let subject = &credential["credentialSubject"];
        let mut store = self.store();
        let data = &mut store.data;
        let agreed = |terms: &str| {
            data.proof_exchanges.iter().any(|p| {
                let asked = &p.request["query"][0];
                p.connection_id == exchange.connection_id && asked["accept"] == true && asked["id"] == terms && matches!(p.state, ProofExchangeState::PresentationSent | ProofExchangeState::Done)
            })
        };
        let Some(approval) = data.approvals.iter_mut().find(|a| a.site_connection_id.as_deref() == Some(&exchange.connection_id)) else { return Ok(false) };
        if credential["issuer"] != approval.issuer.as_str() || subject["agent"] != approval.agent.as_str() {
            return Ok(false);
        }
        let taken = match &approval.terms {
            None => match credential["id"].as_str().filter(|id| !id.is_empty() && now_seconds() < approval.expires) {
                Some(id) => {
                    approval.terms = Some(id.to_string());
                    true
                }
                None => false,
            },
            Some(terms) if !approval.receipt && subject["terms"] == terms.as_str() && agreed(terms) => {
                approval.receipt = true;
                true
            }
            Some(_) => false,
        };
        if taken {
            store.save()?;
        }
        Ok(taken)
    }

    /// Who is at the other end of a connection that an agent's request opened: its site, which signed the invitation.
    pub(crate) fn approval_site(data: &crate::store::WalletData, connection_id: &str) -> Option<String> {
        data.approvals.iter().find(|a| a.site_connection_id.as_deref() == Some(connection_id)).map(|a| a.site.clone())
    }

    pub(crate) fn accept_in_background(&self, exchange_id: String) {
        let agent = self.clone();
        tokio::spawn(async move {
            if let Err(error) = agent.accept_credential_offer(&exchange_id).await {
                agent.emit(AgentEvent::Error { error: format!("The site's terms could not be fetched: {error}") });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_are_public_names() {
        for good in ["films.utopia-world.dev", "a.example", "xn--exmple-cua.example"] {
            assert!(is_site(good), "{good}");
        }
        for bad in ["localhost", "127.0.0.1", "a.example:8080", "A.example", "a..example", "-a.example", "a.example/", "ä.example", "a.example ", ""] {
            assert!(!is_site(bad), "{bad}");
        }
    }

    #[test]
    fn invitations_that_are_not_what_they_should_be() {
        let good = json!({
            "@context": [CREDENTIALS_V2_CONTEXT, INVITATION_CONTEXT], "type": ["VerifiableCredential", "SignedInvitationCredential"],
            "issuer": "did:web:a.example", "validUntil": "2030-01-01T00:00:00Z", "credentialSubject": { "invitation": "https://a.example/?_oob=x", "agent": "did:key:z6MkA" }
        });
        let now = 1_798_761_600; // 2027-01-01
        assert_eq!(read_invitation(&good, now).unwrap().1, "a.example");
        for (at, value) in [
            ("/type/1", json!("CitizenCardCredential")),
            ("/@context/1", json!("https://a.example/contexts/SignedInvitation/v1.jsonld")),
            ("/issuer", json!("did:web:a.example:users:mallory")),
            ("/issuer", json!("did:key:z6MkA")),
            ("/validUntil", json!("2026-12-31T00:00:00Z")),
            ("/validUntil", json!("soon")),
            ("/credentialSubject/agent", json!(7)),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(at).unwrap() = value;
            assert!(read_invitation(&bad, now).is_err(), "{at}");
        }
    }
}
