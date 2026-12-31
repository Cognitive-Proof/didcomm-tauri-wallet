//! W3C JSON-LD credentials (Issue Credential 2.0 with `aries/ld-proof-vc-detail@v1.0`, Aries RFC 0593) and DIF
//! Presentation Exchange proofs (Present Proof 2.0 with `dif/presentation-exchange/*@v1.0`, Aries RFC 0510), as
//! holder.
//!
//! A JSON-LD credential names its holder in `credentialSubject.id`, and a presentation must be signed by that
//! subject. [`Agent::propose_ld_credential`] asks an issuer for a credential about a fresh did:key of ours, and
//! takes the offer that follows when it is what we proposed; an offer with no subject is a bearer credential,
//! presented under a throwaway key. An offer naming a subject we cannot sign as is refused.
//!
//! Contexts the bundled set lacks are fetched once (https only) and kept in the wallet, so a credential reads the
//! same later.

use std::collections::BTreeMap;

use owt_didcomm::did::key::{did_key, did_key_url};
use owt_didcomm::did::{did_of, DidDoc};
use owt_didcomm::message::now_seconds;
use owt_didcomm::{Attachment, Ed25519KeyPair, Message};
use owt_vc::jsonld::{context_urls, StaticLoader};
use owt_vc::ldp::{supported_proof_type, with_suite_context, ASSERTION_METHOD, ED25519_SIGNATURE_2018};
use owt_vc::pex::{Candidate, PresentationDefinition};
use owt_vc::w3c::{self, CREDENTIALS_V1_CONTEXT, CREDENTIALS_V2_CONTEXT};
use owt_vc::{PathElement, VerifiedLdCredential};
use serde_json::{json, Value};

use crate::agent::{Agent, AgentEvent};
use crate::credentials::{as_chosen, attachment_json, format_attachment, format_json, only_chosen, problem, SharedCredential};
use crate::error::Result;
use crate::protocols::*;
use crate::store::{
    CredentialExchange, CredentialExchangeState, CredentialFormat, CredentialRecord, HolderKey, ProofExchange,
    ProofExchangeState, ProofFormat, Store, StoredCredential, WithIssuer,
};

/// The largest context document fetched.
const MAX_CONTEXT_BYTES: usize = 1 << 20;
/// Contexts fetched for one document, nested ones included.
const MAX_CONTEXT_FETCHES: usize = 16;

/// A credential detail (proposal, offer or request): `{credential, options: {proofType, proofPurpose, ...}}`.
fn check_detail(detail: &Value) -> Result<()> {
    let credential = detail.get("credential").filter(|c| c.is_object()).ok_or_else(|| problem("the credential detail has no credential"))?;
    let first_context = match credential.get("@context") {
        Some(Value::Array(a)) => a.first().and_then(Value::as_str),
        _ => None,
    };
    if !matches!(first_context, Some(CREDENTIALS_V1_CONTEXT | CREDENTIALS_V2_CONTEXT)) {
        return Err(problem("the credential is not a W3C verifiable credential (its first @context)"));
    }
    if !w3c::issuer_id(credential).is_some_and(|i| i.starts_with("did:")) {
        return Err(problem("the credential's issuer is not a DID"));
    }
    let options = detail.get("options").ok_or_else(|| problem("the credential detail has no options"))?;
    let proof_type = options.get("proofType").and_then(Value::as_str).unwrap_or_default();
    if !supported_proof_type(proof_type) {
        return Err(problem(format!("proof type {proof_type:?}: this wallet takes Ed25519Signature2018 and Ed25519Signature2020")));
    }
    if options.get("proofPurpose").and_then(Value::as_str) != Some(ASSERTION_METHOD) {
        return Err(problem("the credential's proof purpose must be assertionMethod"));
    }
    Ok(())
}

/// The issued credential is what we asked for, signed as agreed (RFC 0593): the same credential (the suite's
/// context may be added), and the proof type, purpose, created, challenge and domain of the request's options.
fn check_against_request(vc: &Value, request: &Value) -> Result<()> {
    let options = &request["options"];
    let proof = match vc.get("proof") {
        Some(p @ Value::Object(_)) => p,
        Some(Value::Array(_)) => return Err(problem("a credential with more than one proof")),
        _ => return Err(problem("the credential has no proof")),
    };
    for (option, field) in [("proofType", "type"), ("proofPurpose", "proofPurpose"), ("challenge", "challenge"), ("domain", "domain")] {
        if options.get(option) != proof.get(field) {
            return Err(problem(format!("the credential's proof {field} is not the {option} requested")));
        }
    }
    if let Some(created) = options.get("created") {
        if proof.get("created") != Some(created) {
            return Err(problem("the credential's proof created is not the one requested"));
        }
    }
    let mut unsigned = vc.clone();
    unsigned.as_object_mut().expect("an object").remove("proof");
    let requested = &request["credential"];
    let proof_type = options["proofType"].as_str().unwrap_or_default();
    if unsigned != *requested && unsigned != with_suite_context(requested, proof_type) {
        return Err(problem("the credential is not the one requested"));
    }
    Ok(())
}

/// The bundled contexts and those this wallet fetched.
pub(crate) fn ld_loader(store: &Store) -> StaticLoader {
    let mut loader = StaticLoader::bundled();
    for (url, document) in &store.data.jsonld_contexts {
        loader.insert(url.clone(), document.clone());
    }
    loader
}

fn ld_records(store: &Store) -> impl Iterator<Item = (&CredentialRecord, &VerifiedLdCredential)> {
    store.data.credentials.iter().filter(|c| c.is_usable()).filter_map(|c| match &c.credential {
        StoredCredential::JsonLd(vc) => Some((c, vc)),
        StoredCredential::SdJwt(_) | StoredCredential::Mdoc(_) | StoredCredential::Sd(_) => None,
    })
}

/// A definition, the credential for each input descriptor to answer, and the holder key to sign with.
type PexSelection = (PresentationDefinition, Vec<(String, String)>, Option<String>);

/// The holder key whose did:key is `did`.
fn holder_key_for<'a>(store: &'a Store, did: &str) -> Option<&'a HolderKey> {
    store.data.holder_keys.iter().find(|k| k.kid.as_deref().is_some_and(|kid| did_of(kid) == did))
}

impl Agent {
    /// Fetches the contexts a document names that the wallet lacks.
    pub(crate) async fn ensure_contexts(&self, document: &Value) -> Result<()> {
        let mut queue = context_urls(document);
        let mut fetched = 0;
        while let Some(url) = queue.pop() {
            let known = {
                let store = self.store();
                StaticLoader::bundled().contains(&url) || store.data.jsonld_contexts.contains_key(&url)
            };
            if known {
                continue;
            }
            fetched += 1;
            if fetched > MAX_CONTEXT_FETCHES {
                return Err(problem("the credential names too many JSON-LD contexts"));
            }
            if !url.starts_with("https://") {
                return Err(problem(format!("JSON-LD context {url} is not served over https")));
            }
            let response = self
                .http()
                .get(self.web().hosts.locate(&url)?)
                .header(reqwest::header::ACCEPT, "application/ld+json, application/json")
                .send()
                .await?
                .error_for_status()?;
            if response.content_length().is_some_and(|l| l as usize > MAX_CONTEXT_BYTES) {
                return Err(problem(format!("JSON-LD context {url} is too large")));
            }
            let body = response.bytes().await?;
            if body.len() > MAX_CONTEXT_BYTES {
                return Err(problem(format!("JSON-LD context {url} is too large")));
            }
            let context: Value = serde_json::from_slice(&body).map_err(|e| problem(format!("JSON-LD context {url}: {e}")))?;
            if context.get("@context").is_none() {
                return Err(problem(format!("{url} is not a JSON-LD context")));
            }
            queue.extend(context_urls(&context));
            let mut store = self.store();
            store.data.jsonld_contexts.insert(url, context);
            store.save()?;
        }
        Ok(())
    }

    /// The document of a JSON-LD credential's issuer, fetched if it is a did:web. The wallet resolves the others by itself.
    pub(crate) async fn issuer_document(&self, issuer: &str) -> Result<Option<DidDoc>> {
        if !issuer.starts_with("did:web:") {
            return Ok(None);
        }
        let document = self.web().did_web(issuer).await.map_err(|e| problem(format!("the DID document of the issuer {issuer} could not be fetched: {e}")))?;
        Ok(Some(document))
    }

    // --- Issue Credential 2.0 -------------------------------------------------------------------------------------

    /// Ask an issuer for a JSON-LD credential: `credential` names the issuer and the claims (in
    /// `credentialSubject`), and is signed with `proof_type` (Ed25519Signature2018 when `None`). The subject is a
    /// new did:key of ours; the offer that follows is accepted when it is what we proposed.
    pub async fn propose_ld_credential(
        &self,
        connection_id: &str,
        credential: Value,
        proof_type: Option<&str>,
        comment: Option<&str>,
    ) -> Result<CredentialExchange> {
        self.connection(connection_id)?;
        let mut credential = credential;
        if !credential.is_object() {
            return Err(problem("the proposed credential is not a JSON object"));
        }
        let subject = credential.as_object_mut().unwrap().entry("credentialSubject").or_insert_with(|| json!({}));
        let subject = subject.as_object_mut().ok_or_else(|| problem("credentialSubject must be one object"))?;
        let key = Ed25519KeyPair::generate();
        subject.insert("id".into(), json!(did_key(&key.public())));
        let detail = json!({
            "credential": credential,
            "options": { "proofType": proof_type.unwrap_or(ED25519_SIGNATURE_2018), "proofPurpose": ASSERTION_METHOD },
        });
        check_detail(&detail)?;
        self.ensure_contexts(&detail["credential"]).await?;
        {
            // Our own proposal must canonicalize, or the issuer could not sign it.
            let store = self.store();
            owt_vc::jsonld::canonize(&detail["credential"], &ld_loader(&store)).map_err(|e| problem(format!("the proposed credential: {e}")))?;
        }

        let body = match comment {
            Some(c) => json!({ "comment": c }),
            None => json!({}),
        };
        let mut message = Message::new(ISSUE_CREDENTIAL_PROPOSE, body);
        message.attachments = Some(vec![format_json(&uuid::Uuid::new_v4().to_string(), FORMAT_LD_DETAIL, detail.clone())]);
        let holder_key =
            HolderKey { id: uuid::Uuid::new_v4().to_string(), kid: Some(did_key_url(&key.public())), jwk: None, key: key.into(), created_at: now_seconds() };
        let exchange = CredentialExchange {
            id: uuid::Uuid::new_v4().to_string(),
            thid: message.id.clone(),
            connection_id: connection_id.to_string(),
            format: CredentialFormat::JsonLd,
            state: CredentialExchangeState::ProposalSent,
            comment: comment.map(str::to_string),
            offer: detail,
            holder_key_id: Some(holder_key.id.clone()),
            credential_id: None,
            error: None,
            created_at: now_seconds(),
        };
        {
            let mut store = self.store();
            store.data.holder_keys.push(holder_key);
            store.data.credential_exchanges.push(exchange.clone());
            store.save()?;
        }
        self.send(connection_id, message).await?;
        self.emit(AgentEvent::CredentialExchangeUpdated { exchange: exchange.clone() });
        Ok(exchange)
    }

    pub(crate) async fn receive_ld_offer(&self, connection_id: &str, message: &Message, attachment: &Attachment) -> Result<()> {
        let thid = message.thread_id().to_string();
        let offer = attachment_json(attachment).and_then(|offer| check_detail(&offer).map(|_| offer));
        let offer = match offer {
            Ok(offer) => offer,
            Err(error) => {
                let report = v1_problem_report(ISSUE_CREDENTIAL_PROBLEM_REPORT, &thid, "issuance-abandoned", &error.to_string());
                self.send(connection_id, report).await?;
                return Err(error);
            }
        };
        if let Some(proposed) = self.credential_exchange_by_thread(connection_id, &thid) {
            if proposed.state != CredentialExchangeState::ProposalSent {
                return Err(problem(format!("an offer for an exchange that is {:?}", proposed.state)));
            }
            let as_proposed = offer == proposed.offer;
            let exchange = self.update_credential_exchange(&proposed.id, |e| {
                e.state = CredentialExchangeState::OfferReceived;
                e.offer = offer;
            })?;
            if as_proposed {
                self.accept_ld_offer(exchange).await?;
            } else {
                // The issuer changed what we proposed: the holder decides.
                self.emit(AgentEvent::CredentialOffered { exchange });
            }
            return Ok(());
        }
        let exchange = CredentialExchange {
            id: uuid::Uuid::new_v4().to_string(),
            thid,
            connection_id: connection_id.to_string(),
            format: CredentialFormat::JsonLd,
            state: CredentialExchangeState::OfferReceived,
            comment: message.body_str("comment").map(str::to_string),
            offer,
            holder_key_id: None,
            credential_id: None,
            error: None,
            created_at: now_seconds(),
        };
        {
            let mut store = self.store();
            store.data.credential_exchanges.push(exchange.clone());
            store.save()?;
        }
        self.emit(AgentEvent::CredentialOffered { exchange });
        Ok(())
    }

    /// Request the offered credential as it is. Its subject must be a DID of ours, or absent.
    pub(crate) async fn accept_ld_offer(&self, exchange: CredentialExchange) -> Result<CredentialExchange> {
        let subjects = w3c::subject_ids(&exchange.offer["credential"]);
        let holder_key_id = {
            let store = self.store();
            let mut key_id = exchange.holder_key_id.clone();
            for subject in &subjects {
                let key = holder_key_for(&store, subject)
                    .ok_or_else(|| problem(format!("the credential names {subject} as its subject: a DID this wallet does not hold")))?;
                match &key_id {
                    Some(id) if *id != key.id => return Err(problem("the credential names subjects of more than one key")),
                    _ => key_id = Some(key.id.clone()),
                }
            }
            if subjects.is_empty() { None } else { key_id }
        };
        let mut message = Message::new(ISSUE_CREDENTIAL_REQUEST, json!({})).thid(exchange.thid.clone());
        message.attachments = Some(vec![format_json(&uuid::Uuid::new_v4().to_string(), FORMAT_LD_DETAIL, exchange.offer.clone())]);
        self.send_credential_request(&exchange, message, holder_key_id).await
    }

    pub(crate) async fn receive_ld_credential(&self, connection_id: &str, message: &Message, exchange: CredentialExchange) -> Result<()> {
        let checked = async {
            let attachment = format_attachment(message, FORMAT_LD_CREDENTIAL).ok_or_else(|| problem("no JSON-LD credential"))?;
            let vc = attachment_json(attachment)?;
            check_against_request(&vc, &exchange.offer)?;
            self.ensure_contexts(&vc).await?;
            let issuer = self.issuer_document(w3c::issuer_id(&vc).unwrap_or_default()).await?;
            let store = self.store();
            w3c::verify_credential(&vc, &WithIssuer(issuer.as_ref(), &store), &ld_loader(&store), now_seconds()).map_err(|e| problem(e.to_string()))
        }
        .await;
        let vc = match checked {
            Ok(vc) => vc,
            Err(error) => {
                let reason = error.to_string();
                self.update_credential_exchange(&exchange.id, |e| {
                    e.state = CredentialExchangeState::Abandoned;
                    e.error = Some(reason.clone());
                })?;
                let report = v1_problem_report(ISSUE_CREDENTIAL_PROBLEM_REPORT, &exchange.thid, "issuance-abandoned", &reason);
                self.send(connection_id, report).await?;
                return Err(error);
            }
        };
        let record = CredentialRecord {
            id: uuid::Uuid::new_v4().to_string(),
            connection_id: Some(connection_id.to_string()),
            exchange_id: Some(exchange.id.clone()),
            holder_key_id: exchange.holder_key_id.clone(),
            credential: StoredCredential::JsonLd(vc),
            received_at: now_seconds(),
            status: None,
            issuer_trust: None,
            copies: Vec::new(),
            uses: 0,
            key_lost: false,
        };
        self.store_credential(connection_id, &exchange, record).await
    }

    // --- Present Proof 2.0: DIF Presentation Exchange --------------------------------------------------------------

    pub(crate) async fn receive_pex_request(&self, connection_id: &str, message: &Message, attachment: &Attachment) -> Result<()> {
        let thid = message.thread_id().to_string();
        let request = attachment_json(attachment).and_then(|request| {
            PresentationDefinition::parse(request.get("presentation_definition").unwrap_or(&Value::Null))
                .map_err(|e| problem(format!("presentation definition: {e}")))?;
            if !request.pointer("/options/challenge").and_then(Value::as_str).is_some_and(|c| !c.is_empty()) {
                return Err(problem("the presentation request has no challenge"));
            }
            Ok(request)
        });
        let request = match request {
            Ok(request) => request,
            Err(error) => {
                let report = v1_problem_report(PRESENT_PROOF_PROBLEM_REPORT, &thid, "abandoned", &error.to_string());
                self.send(connection_id, report).await?;
                return Err(error);
            }
        };
        let exchange = ProofExchange {
            id: uuid::Uuid::new_v4().to_string(),
            thid,
            connection_id: connection_id.to_string(),
            format: ProofFormat::PresentationExchange,
            state: ProofExchangeState::RequestReceived,
            comment: message.body_str("comment").map(str::to_string),
            request,
            shared: None,
            error: None,
            created_at: now_seconds(),
        };
        {
            let mut store = self.store();
            store.data.proof_exchanges.push(exchange.clone());
            store.save()?;
        }
        let can_answer = self.proof_request_preview(&exchange.id, &BTreeMap::new()).is_ok();
        self.emit(AgentEvent::ProofRequested { exchange, can_answer });
        Ok(())
    }

    /// The credential for each input descriptor to answer, and the key to sign the presentation with.
    fn pex_selection(
        &self,
        store: &Store,
        exchange: &ProofExchange,
        chosen: &BTreeMap<String, String>,
    ) -> Result<PexSelection> {
        let definition = PresentationDefinition::parse(&exchange.request["presentation_definition"]).map_err(|e| problem(e.to_string()))?;
        let records: Vec<(&CredentialRecord, &VerifiedLdCredential)> = ld_records(store).collect();
        let candidates: Vec<Candidate<'_>> = records
            .iter()
            .map(|(c, vc)| Candidate {
                id: c.id.clone(),
                credential: &vc.credential,
                proof_type: vc.proof_type.clone(),
                holder_bound: !vc.subject_ids.is_empty() && c.holder_key_id.is_some(),
            })
            .collect();
        let selection = definition
            .select(&candidates, chosen)
            .ok_or_else(|| problem("no credentials in this wallet answer the presentation definition"))?;
        // One presentation, one signer: the subject of every credential that names one.
        let mut signer: Option<String> = None;
        for (_, credential_id) in &selection {
            let (record, vc) = records.iter().find(|(c, _)| &c.id == credential_id).expect("a candidate");
            if vc.subject_ids.is_empty() {
                continue;
            }
            let key_id = record.holder_key_id.clone().ok_or_else(|| problem("a credential about a subject this wallet cannot sign as"))?;
            match &signer {
                Some(s) if *s != key_id => return Err(problem("the credentials chosen are bound to different keys: they cannot be presented together")),
                _ => signer = Some(key_id),
            }
        }
        Ok((definition, selection, signer))
    }

    pub(crate) fn pex_preview(&self, exchange: &ProofExchange, chosen: &BTreeMap<String, String>) -> Result<BTreeMap<String, SharedCredential>> {
        let store = self.store();
        let (_, selection, _) = self.pex_selection(&store, exchange, chosen)?;
        Ok(selection
            .into_iter()
            .map(|(descriptor, credential_id)| {
                let record = store.data.credentials.iter().find(|c| c.id == credential_id).expect("a credential");
                let disclosed = record
                    .credential
                    .claims()
                    .into_iter()
                    .map(|(k, v)| (vec![PathElement::Key("credentialSubject".into()), PathElement::Key(k)], v))
                    .collect();
                (
                    descriptor,
                    SharedCredential {
                        credential_id,
                        credential_type: record.credential.credential_type(),
                        issuer: record.credential.issuer().to_string(),
                        disclosed,
                        ..Default::default()
                    },
                )
            })
            .collect())
    }

    /// Present the credentials that answer the definition in one presentation, signed for the verifier's
    /// challenge (and domain) by their subject, with the submission that maps them to the input descriptors.
    pub(crate) async fn accept_pex_request(&self, exchange: ProofExchange, chosen: &BTreeMap<String, String>) -> Result<ProofExchange> {
        let preview = self.pex_preview(&exchange, chosen)?;
        let shown = as_chosen(&preview, chosen)?;
        let challenge = exchange.request.pointer("/options/challenge").and_then(Value::as_str).unwrap_or_default().to_string();
        let domain = exchange.request.pointer("/options/domain").and_then(Value::as_str).map(str::to_string);
        let presentation = {
            let store = self.store();
            let (definition, selection, signer) = self.pex_selection(&store, &exchange, &shown)?;
            only_chosen(selection.iter().map(|(descriptor, id)| (descriptor, id)).collect::<BTreeMap<_, _>>().into_iter(), &shown)?;
            let mut credentials: Vec<Value> = vec![];
            let mut ids: Vec<&str> = vec![];
            let mut answers = vec![];
            for (descriptor, credential_id) in &selection {
                let index = match ids.iter().position(|id| id == credential_id) {
                    Some(i) => i,
                    None => {
                        let (_, vc) = ld_records(&store).find(|(c, _)| &c.id == credential_id).expect("a credential");
                        credentials.push(vc.credential.clone());
                        ids.push(credential_id);
                        credentials.len() - 1
                    }
                };
                answers.push((descriptor.clone(), index));
            }
            // Bearer credentials alone: a key for this presentation only.
            let throwaway;
            let (key, kid) = match signer.and_then(|id| store.data.holder_keys.iter().find(|k| k.id == id)) {
                Some(holder) => (
                    holder.key.ed25519().ok_or_else(|| problem("a JSON-LD presentation needs an Ed25519 holder key"))?,
                    holder.kid.clone().unwrap_or_default(),
                ),
                None => {
                    throwaway = Ed25519KeyPair::generate();
                    (&throwaway, did_key_url(&throwaway.public()))
                }
            };
            let submission = owt_vc::pex::submission(&definition.id, &answers);
            let vp = w3c::presentation(credentials, did_of(&kid), Some(submission));
            w3c::sign_presentation(&vp, &kid, key, &challenge, domain.as_deref(), now_seconds(), &ld_loader(&store))
                .map_err(|e| problem(format!("signing the presentation: {e}")))?
        };
        let mut message = Message::new(PRESENT_PROOF_PRESENTATION, json!({})).thid(exchange.thid.clone());
        message.attachments = Some(vec![format_json(&uuid::Uuid::new_v4().to_string(), FORMAT_PEX_PRESENTATION, presentation)]);
        self.send_presentation(&exchange, message, &preview).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_credential_must_be_the_one_requested() {
        let request = json!({
            "credential": {"@context": [CREDENTIALS_V1_CONTEXT], "type": ["VerifiableCredential"], "issuer": "did:key:z6Mk",
                           "issuanceDate": "2026-01-01T00:00:00Z", "credentialSubject": {"name": "Ann"}},
            "options": {"proofType": "Ed25519Signature2020", "proofPurpose": "assertionMethod"}
        });
        let mut vc = with_suite_context(&request["credential"], "Ed25519Signature2020");
        vc["proof"] = json!({"type": "Ed25519Signature2020", "proofPurpose": "assertionMethod", "proofValue": "z1"});
        check_against_request(&vc, &request).unwrap();

        let mut changed = vc.clone();
        changed["credentialSubject"]["name"] = json!("Bob");
        assert!(check_against_request(&changed, &request).is_err());
        let mut other_type = vc.clone();
        other_type["proof"]["type"] = json!("Ed25519Signature2018");
        assert!(check_against_request(&other_type, &request).is_err());
        let mut with_challenge = vc;
        with_challenge["proof"]["challenge"] = json!("x");
        assert!(check_against_request(&with_challenge, &request).is_err());
    }

    #[test]
    fn details_must_be_signable_here() {
        let good = json!({
            "credential": {"@context": [CREDENTIALS_V1_CONTEXT], "type": ["VerifiableCredential"], "issuer": "did:key:z6Mk", "credentialSubject": {}},
            "options": {"proofType": "Ed25519Signature2018", "proofPurpose": "assertionMethod"}
        });
        check_detail(&good).unwrap();
        let mut bbs = good.clone();
        bbs["options"]["proofType"] = json!("BbsBlsSignature2020");
        assert!(check_detail(&bbs).is_err());
        let mut web = good;
        web["credential"]["issuer"] = json!("https://example.org");
        assert!(check_detail(&web).is_err());
    }
}
