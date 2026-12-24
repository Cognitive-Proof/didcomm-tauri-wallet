//! Checking an answer: that each credential in it is genuine, was presented to us in this session, and is what we asked for.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use owt_agent::error::problem;
use owt_agent::{Agent, AgentError, Result};
use owt_didcomm::did::key::did_key;
use owt_didcomm::did::{did_of, resolve_local, DidDoc, DidResolver};
use owt_didcomm::message::now_seconds;
use owt_vc::dcql::{Candidate, DcqlQuery, MDOC_FORMAT, SD_JWT_VC_FORMAT};
use owt_vc::mdoc::{DeviceResponse, Handover, VerifiedMdoc};
use owt_vc::pex::{self, PresentationDefinition, LDP_VC};
use owt_vc::sdjwt::{verify_presentation, x5c_chain, ExpectedBinding, SdJwt};
use owt_vc::time::parse_datetime;
use owt_vc::transaction;
use owt_vc::x509::Certificate;
use owt_vc::{VerifiedLdCredential, VerifiedSdJwt};
use serde_json::{Map, Value};

use crate::result::{trust_in_chain, trust_in_did, IssuerTrust, PresentedCredential};
use crate::session::{Question, SessionRecord, Via};
use crate::Inner;

/// The most credentials in one answer.
const MAX_CREDENTIALS: usize = 20;
/// Claims of an SD-JWT VC that are about the credential: the result has them elsewhere.
const ABOUT_THE_CREDENTIAL: &[&str] = &["iss", "vct", "vct#integrity", "cnf", "status", "iat", "nbf", "exp"];

pub(crate) fn invalid(error: owt_vc::Error) -> AgentError {
    problem(error.to_string())
}

/// The documents of DIDs, fetched beforehand: verifying does no I/O.
#[derive(Default)]
pub(crate) struct Dids(HashMap<String, Result<DidDoc, String>>);

impl Dids {
    pub async fn fetch(agent: &Agent, dids: impl IntoIterator<Item = String>) -> Self {
        let dids: BTreeSet<String> = dids.into_iter().map(|did| did_of(&did).to_string()).filter(|did| did.starts_with("did:web:")).collect();
        let mut found = HashMap::new();
        for did in dids {
            let doc = agent.resolve(&did).await.map_err(|error| error.to_string());
            found.insert(did, doc);
        }
        Self(found)
    }
}

impl DidResolver for Dids {
    fn resolve(&self, did: &str) -> owt_didcomm::Result<DidDoc> {
        match self.0.get(did_of(did)) {
            Some(Ok(doc)) => Ok(doc.clone()),
            Some(Err(reason)) => Err(owt_didcomm::Error::DidResolution { did: did.into(), reason: reason.clone() }),
            None => resolve_local(did),
        }
    }
}

/// A genuine credential, in its own format.
pub(crate) enum Genuine {
    SdJwt(VerifiedSdJwt),
    Mdoc(VerifiedMdoc),
    JsonLd(VerifiedLdCredential),
}

struct Checked {
    credential: Genuine,
    holder: Option<String>,
    trust: IssuerTrust,
    /// What its certificates, if any, were verified with.
    anchors: Vec<Certificate>,
    /// The transaction data its holder agreed to with it: its hash, and for an mdoc its type.
    agreed: Vec<(String, Option<String>)>,
}

impl Checked {
    fn format(&self) -> &'static str {
        match self.credential {
            Genuine::SdJwt(_) => SD_JWT_VC_FORMAT,
            Genuine::Mdoc(_) => MDOC_FORMAT,
            Genuine::JsonLd(_) => LDP_VC,
        }
    }
}

impl Inner {
    /// Check a `vp_token`: the presentations for each Credential Query.
    pub async fn check_vp_token(&self, agent: &Agent, session: &SessionRecord, vp_token: &Value) -> Result<Vec<PresentedCredential>> {
        let Question::Dcql(query) = &session.question else { return Err(problem("a vp_token, but we asked by Presentation Exchange")) };
        let query = DcqlQuery::to_ask(query).map_err(invalid)?;
        let answers = vp_token.as_object().ok_or_else(|| problem("the vp_token is not an object"))?;
        let mut presentations = vec![];
        for (id, list) in answers {
            let asked = query.credentials.iter().find(|q| &q.id == id).ok_or_else(|| problem(format!("an answer to '{}', which was not asked", crate::session::brief(id))))?;
            let list = list.as_array().ok_or_else(|| problem(format!("the vp_token's '{id}' is not an array")))?;
            for one in list {
                presentations.push((asked, one.as_str().ok_or_else(|| problem(format!("a presentation for '{id}' is not a string")))?));
            }
        }
        if presentations.len() > MAX_CREDENTIALS {
            return Err(problem("too many credentials"));
        }

        let mut checked = vec![];
        for (asked, presentation) in presentations {
            let one = match asked.format.as_str() {
                MDOC_FORMAT => self.check_mdoc(session, presentation)?,
                _ => self.check_sd_jwt(agent, session, presentation, asked.require_cryptographic_holder_binding).await?,
            };
            checked.push((asked.id.clone(), one));
        }

        let claims: Vec<Value> = checked
            .iter()
            .map(|(_, one)| match &one.credential {
                Genuine::SdJwt(vc) => Value::Object(vc.claims.clone()),
                Genuine::Mdoc(doc) => Value::Object(doc.claims.clone()),
                Genuine::JsonLd(_) => Value::Null,
            })
            .collect();
        let mut presented: BTreeMap<String, Vec<Candidate<'_>>> = answers.keys().map(|id| (id.clone(), vec![])).collect();
        for ((id, one), claims) in checked.iter().zip(&claims) {
            let r#type = match &one.credential {
                Genuine::SdJwt(vc) => &vc.vct,
                Genuine::Mdoc(doc) => &doc.doc_type,
                Genuine::JsonLd(_) => continue,
            };
            let candidate = Candidate { id, format: one.format(), vct: r#type, claims, holder_bound: one.holder.is_some() };
            presented.entry(id.clone()).or_default().push(candidate);
        }
        query.check(&presented).map_err(invalid)?;
        let agreed_to = agreements(session, &checked)?;
        Ok(self.report(agent, checked, agreed_to).await)
    }

    async fn check_sd_jwt(&self, agent: &Agent, session: &SessionRecord, presentation: &str, bound: bool) -> Result<Checked> {
        let now = now_seconds();
        let sd_jwt = SdJwt::parse(presentation).map_err(invalid)?;
        let types: Vec<String> = sd_jwt.jwt.claim("vct").map(str::to_string).into_iter().collect();
        let issuer = sd_jwt.jwt.claim("iss").unwrap_or_default().to_string();
        let (trust, anchors) = if sd_jwt.jwt.header.contains_key("x5c") {
            trust_in_chain(&self.config.trusted_issuers, &x5c_chain(&sd_jwt.jwt.header).map_err(invalid)?, &types, now)
        } else {
            (trust_in_did(&self.config.trusted_issuers, &issuer, &types), vec![])
        };
        let holder = sd_jwt.jwt.claims.get("cnf").and_then(|cnf| cnf.get("kid")).and_then(Value::as_str).unwrap_or_default().to_string();
        let dids = Dids::fetch(agent, [issuer, holder]).await;
        let expected = ExpectedBinding { audience: &session.audience, nonce: &session.nonce, since: session.created_at, required: bound };
        let (credential, holder) = verify_presentation(presentation, &dids, &anchors, &expected, now).map_err(invalid)?;
        let agreed = transaction::agreed_hashes(presentation).map_err(invalid)?.into_iter().map(|hash| (hash, None)).collect();
        Ok(Checked { credential: Genuine::SdJwt(credential), holder, trust, anchors, agreed })
    }

    fn check_mdoc(&self, session: &SessionRecord, presentation: &str) -> Result<Checked> {
        let Via::OpenId { response_uri, encryption, .. } = &session.via else { return Err(problem("an mdoc, but not over OpenID4VP")) };
        let now = now_seconds();
        let response = DeviceResponse::parse(presentation).map_err(invalid)?;
        let types = [response.doc_type().to_string()];
        let (trust, anchors) = trust_in_chain(&self.config.trusted_issuers, &response.issuer_chain().map_err(invalid)?, &types, now);
        let key = encryption.as_ref().map(|key| key.public().to_jwk());
        let handover = Handover { client_id: &session.audience, nonce: &session.nonce, response_uri, encryption_key: key.as_ref() };
        let (credential, device, agreements) = response.verify(&handover, &anchors, now).map_err(invalid)?;
        let agreed = agreements.into_iter().map(|a| (a.hash, Some(a.r#type))).collect();
        Ok(Checked { credential: Genuine::Mdoc(credential), holder: Some(did_key(&device)), trust, anchors, agreed })
    }

    /// Check a JSON-LD presentation that answers a presentation definition.
    pub async fn check_ld_presentation(&self, agent: &Agent, session: &SessionRecord, presentation: &Value) -> Result<Vec<PresentedCredential>> {
        let Question::PresentationExchange(definition) = &session.question else { return Err(problem("we did not ask by Presentation Exchange")) };
        let definition = PresentationDefinition::to_ask(definition).map_err(invalid)?;
        let credentials: Vec<&Value> = match presentation.get("verifiableCredential") {
            Some(Value::Array(list)) => list.iter().collect(),
            Some(one) => vec![one],
            None => vec![],
        };
        if credentials.len() > MAX_CREDENTIALS {
            return Err(problem("too many credentials"));
        }
        let signer = |document: &Value| match document.pointer("/proof/verificationMethod") {
            Some(Value::Object(method)) => method.get("id").and_then(Value::as_str).map(str::to_string),
            method => method.and_then(Value::as_str).map(str::to_string),
        };
        let dids = Dids::fetch(agent, std::iter::once(presentation).chain(credentials).filter_map(signer)).await;
        let (proof, verified) =
            owt_vc::w3c::verify_presentation(presentation, &session.nonce, Some(&session.audience), &dids, &self.config.contexts, now_seconds())
                .map_err(invalid)?;
        let candidates: Vec<pex::Candidate<'_>> = verified
            .iter()
            .map(|vc| pex::Candidate {
                id: String::new(),
                credential: &vc.credential,
                proof_type: vc.proof_type.clone(),
                // Verifying made sure that the presentation is signed by the subject, if there is one
                holder_bound: !vc.subject_ids.is_empty(),
            })
            .collect();
        let answers = definition.check(presentation, &candidates).map_err(invalid)?;
        let checked = answers
            .into_iter()
            .map(|(id, index)| {
                let vc = verified[index].clone();
                let checked = Checked {
                    holder: (!vc.subject_ids.is_empty()).then(|| proof.controller.clone()),
                    trust: trust_in_did(&self.config.trusted_issuers, &vc.issuer, &vc.types),
                    anchors: vec![],
                    agreed: vec![],
                    credential: Genuine::JsonLd(vc),
                };
                (id, checked)
            })
            .collect();
        Ok(self.report(agent, checked, vec![]).await)
    }

    async fn report(&self, agent: &Agent, checked: Vec<(String, Checked)>, agreed_to: Vec<Vec<Value>>) -> Vec<PresentedCredential> {
        let mut out = vec![];
        let mut agreed_to = agreed_to.into_iter();
        for (query_id, one) in checked {
            let agreed_to = agreed_to.next().unwrap_or_default();
            let status = self.status(agent, &one.credential, &one.anchors).await;
            let format = one.format().to_string();
            let Checked { credential, holder, trust, .. } = one;
            let seconds = |text: Option<String>| text.and_then(|t| parse_datetime(&t)).and_then(|t| u64::try_from(t).ok());
            out.push(match credential {
                Genuine::SdJwt(vc) => {
                    let time = |name: &str| vc.claims.get(name).and_then(Value::as_u64);
                    let (issued_at, valid_until) = (time("iat"), time("exp"));
                    let claims = vc.claims.into_iter().filter(|(name, _)| !ABOUT_THE_CREDENTIAL.contains(&name.as_str())).collect();
                    PresentedCredential { query_id, format, types: vec![vc.vct], issuer: vc.iss, issuer_x5c: vc.issuer_x5c, claims, holder, issued_at, valid_until, status, trust, agreed_to }
                }
                Genuine::Mdoc(doc) => PresentedCredential {
                    query_id,
                    format,
                    types: vec![doc.doc_type],
                    issuer: doc.issuer,
                    issuer_x5c: doc.issuer_x5c,
                    claims: doc.claims,
                    holder,
                    issued_at: Some(doc.valid_from),
                    valid_until: Some(doc.valid_until),
                    status,
                    trust,
                    agreed_to,
                },
                Genuine::JsonLd(vc) => PresentedCredential {
                    query_id,
                    format,
                    claims: match vc.credential.get("credentialSubject") {
                        Some(Value::Object(subject)) => subject.clone(),
                        Some(several) => Map::from_iter([("credentialSubject".to_string(), several.clone())]),
                        None => Map::new(),
                    },
                    types: vc.types,
                    issuer: vc.issuer,
                    issuer_x5c: vec![],
                    holder,
                    issued_at: seconds(vc.issued),
                    valid_until: seconds(vc.expires),
                    status,
                    trust,
                    agreed_to,
                },
            });
        }
        out
    }
}

/// For each credential presented, the transaction data that its holder agreed to with it. That is all we asked, each with a
/// credential we asked it for, and nothing else.
fn agreements(session: &SessionRecord, checked: &[(String, Checked)]) -> Result<Vec<Vec<Value>>> {
    let Via::OpenId { transaction_data, .. } = &session.via else { return Ok(vec![vec![]; checked.len()]) };
    let asked = transaction_data.iter().map(|entry| Ok((transaction::hash(entry), transaction::decode(entry).map_err(invalid)?))).collect::<Result<Vec<_>>>()?;
    let mut open: BTreeSet<&String> = asked.iter().map(|(hash, _)| hash).collect();
    let mut out = vec![];
    for (id, one) in checked {
        let mut agreed_to = vec![];
        for (hash, r#type) in &one.agreed {
            let ours = asked.iter().find(|(ours, data)| ours == hash && data["credential_ids"].as_array().is_some_and(|ids| ids.iter().any(|i| i == id))
                && r#type.as_ref().is_none_or(|t| data["type"] == **t));
            let (hash, data) = ours.ok_or_else(|| problem(format!("the holder agreed with '{id}' to a transaction we didn't ask about")))?;
            open.remove(hash);
            agreed_to.push(data.clone());
        }
        out.push(agreed_to);
    }
    if !open.is_empty() {
        return Err(problem("the holder did not agree to all of the transaction data"));
    }
    Ok(out)
}
