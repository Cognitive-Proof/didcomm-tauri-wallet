//! The credential issuer: credentials, for a token and a proof of a key.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use owt_didcomm::message::now_seconds;
use serde_json::{json, Value};

use super::encryption::{object, Reply};
use super::{hash, one_header, proof, respond, Answer, OpenIdSession, Refusal};
use crate::credential::Holder;
use crate::session::{brief, HandedOver, SessionRecord, SessionState, Taken, Via};
use crate::Issuer;

impl Issuer {
    /// The session of a request's access token.
    async fn authorized(&self, headers: &HeaderMap, endpoint: &str) -> std::result::Result<(SessionRecord, OpenIdSession), Refusal> {
        let invalid = || Refusal::token("invalid_token", "the token is not known, or has expired");
        let given = one_header(headers, header::AUTHORIZATION.as_str())?.and_then(|value| value.split_once(' ')).ok_or_else(invalid)?;
        let (scheme, token) = (given.0.to_ascii_lowercase(), given.1.trim());
        let found = self.agent.storage().select::<SessionRecord>(&vec![("token", hash(token))]).await.map_err(Refusal::of("server_error"))?;
        let record = found.into_iter().next().map(|s| s.value).filter(|s| !s.is_over()).ok_or_else(invalid)?;
        let Via::OpenId(openid) = record.via.clone() else { return Err(invalid()) };
        if openid.token_until <= now_seconds() {
            return Err(invalid());
        }
        let bound = match &openid.jkt {
            Some(jkt) if scheme == "dpop" => {
                let url = self.openid().map_err(Refusal::of("server_error"))?.at(endpoint);
                proof::dpop(&self.agent, &self.inner.nonces, headers, &url, Some(token)).await?.as_ref() == Some(jkt)
            }
            None => scheme == "bearer",
            Some(_) => false,
        };
        if !bound {
            return Err(Refusal::token("invalid_token", "the token is bound to a key that wasn't shown"));
        }
        Ok((record, openid))
    }

    async fn credential(&self, headers: &HeaderMap, body: &[u8]) -> Answer {
        let (record, openid) = self.authorized(headers, "credential").await?;
        let config = self.openid().map_err(Refusal::of("server_error"))?;
        let (request, reply) = self.inner.request_key.read(headers, body, config.require_encryption)?;
        let refuse = |error, reason: &str| Err(Refusal::new(error, reason));
        if request.contains_key("credential_identifier") {
            return refuse("unknown_credential_identifier", "ask by credential_configuration_id");
        }
        let id = request.get("credential_configuration_id").and_then(Value::as_str);
        let Some(id) = id else { return refuse("invalid_credential_request", "credential_configuration_id is missing") };
        let Some(line) = record.lines.iter().position(|line| line.order.kind == id) else {
            return refuse("unknown_credential_configuration", "this token is not for that credential");
        };
        let proofs = request.get("proofs").and_then(Value::as_object);
        let proofs = match proofs.map(|all| (all.len(), all.get("jwt").and_then(Value::as_array))) {
            Some((1, Some(proofs))) if !proofs.is_empty() => proofs,
            _ => return refuse("invalid_proof", "a proof is needed, as a jwt"),
        };
        let most = config.batch_size.max(1);
        if proofs.len() > most {
            return refuse("invalid_proof", &format!("at most {most} at once"));
        }
        let client_id = openid.signed_in.as_ref().map(|client| client.client_id.as_str());
        let mut holders: Vec<Holder> = vec![];
        for proof in proofs {
            let Some(proof) = proof.as_str() else { return refuse("invalid_proof", "a proof is not a jwt") };
            let holder = proof::holder(&self.inner.nonces, proof, config.issuer(), client_id)?;
            if holders.iter().any(|other| other.public() == holder.public()) {
                return refuse("invalid_proof", "two of the proofs are by the same key");
            }
            holders.push(holder);
        }

        if let Some(before) = self.handed_over(&record, line, &holders) {
            return reply.with(StatusCode::OK, &before);
        }
        let (record, taken) = self.inner.take(&self.agent, &record.id, line, &holders).await.map_err(Refusal::of("credential_request_denied"))?;
        // Of drafts. Credo takes the nonce for the next credential from here, and nowhere else
        let nonce = ("c_nonce", json!(self.inner.nonces.make(proof::Purpose::Credential)));
        match taken {
            Taken::Now => self.hand_over(&record, line, &holders, &reply, Some(nonce)).await,
            Taken::Later(transaction) => self.not_yet(&transaction, &reply, Some(nonce)),
        }
    }

    /// The answer to an earlier request like this one, if it was kept.
    fn handed_over(&self, record: &SessionRecord, line: usize, holders: &[Holder]) -> Option<Value> {
        let line = &record.lines[line];
        let stands = matches!(record.state, SessionState::Issued | SessionState::Accepted | SessionState::Offered | SessionState::Issuing | SessionState::Deferred);
        if !stands || line.handed_over.len() != holders.len() {
            return None;
        }
        let same = |holder: &Holder| line.handed_over.iter().find(|given| given.key == proof::thumbprint(holder.public())).map(|given| json!({ "credential": given.credential }));
        let credentials = holders.iter().map(same).collect::<Option<Vec<_>>>()?;
        Some(json!({ "credentials": credentials, "notification_id": line.issuances.first()? }))
    }

    /// Issue a line that was taken for this request.
    async fn hand_over(&self, record: &SessionRecord, line: usize, holders: &[Holder], reply: &Reply, more: Option<(&str, Value)>) -> Answer {
        let issued = match self.inner.issue_line(&self.agent, record, line, holders).await {
            Ok(issued) => issued,
            Err(error) => {
                // So that the wallet can try again
                let give_back = |record: &mut SessionRecord| {
                    record.lines[line].taken = false;
                    record.settle();
                    Ok(())
                };
                self.inner.change(&self.agent, &record.id, give_back).await.map_err(Refusal::of("server_error"))?;
                return Err(Refusal::of("credential_request_denied")(error));
            }
        };
        if self.openid().is_ok_and(|config| config.repeat) {
            let given = holders.iter().zip(&issued).map(|(holder, issued)| HandedOver { key: proof::thumbprint(holder.public()), credential: issued.credential.clone() });
            let given: Vec<_> = given.collect();
            let keep = |record: &mut SessionRecord| {
                record.lines[line].handed_over = given.clone();
                Ok(())
            };
            // The wallet gets its answer all the same, only not twice
            if let Err(error) = self.inner.change(&self.agent, &record.id, keep).await {
                tracing::error!(%error, "OpenID4VCI");
            }
        }
        let mut body = json!({
            "credentials": issued.iter().map(|issued| json!({ "credential": issued.credential })).collect::<Vec<_>>(),
            // One for them all
            "notification_id": issued[0].issuance.id,
        });
        if let Some((name, value)) = more {
            body[name] = value;
        }
        reply.with(StatusCode::OK, &body)
    }

    fn not_yet(&self, transaction: &str, reply: &Reply, more: Option<(&str, Value)>) -> Answer {
        let interval = self.openid().map_err(Refusal::of("server_error"))?.poll_every.as_secs().max(1);
        let mut body = json!({ "transaction_id": transaction, "interval": interval });
        if let Some((name, value)) = more {
            body[name] = value;
        }
        reply.with(StatusCode::ACCEPTED, &body)
    }

    async fn deferred(&self, headers: &HeaderMap, body: &[u8]) -> Answer {
        let (record, _) = self.authorized(headers, "deferred_credential").await?;
        let config = self.openid().map_err(Refusal::of("server_error"))?;
        let (request, reply) = self.inner.request_key.read(headers, body, config.require_encryption)?;
        let transaction = request.get("transaction_id").and_then(Value::as_str);
        let transaction = transaction.ok_or_else(|| Refusal::new("invalid_credential_request", "transaction_id is missing"))?;
        let line = record.lines.iter().position(|line| line.deferred.as_ref().is_some_and(|deferred| deferred.transaction == transaction));
        let line = line.ok_or_else(|| Refusal::new("invalid_transaction_id", "not a credential that this token waits for, or it was handed over"))?;
        match self.inner.collect(&self.agent, &record.id, line).await.map_err(Refusal::of("credential_request_denied"))? {
            Some((record, holders)) => self.hand_over(&record, line, &holders, &reply, None).await,
            None => self.not_yet(transaction, &reply, None),
        }
    }

    async fn notification(&self, headers: &HeaderMap, body: &[u8]) -> Answer {
        let (record, _) = self.authorized(headers, "notification").await?;
        let request = object(body).map_err(|refusal| Refusal { error: "invalid_notification_request", ..refusal })?;
        let text = |name: &str| request.get(name).and_then(Value::as_str);
        let Some(line) = record.lines.iter().position(|line| line.issued && line.issuances.first().map(String::as_str) == text("notification_id")) else {
            return Err(Refusal::new("invalid_notification_id", "not a credential of this token"));
        };
        let kept = match text("event") {
            Some("credential_accepted") => true,
            Some("credential_failure" | "credential_deleted") => false,
            _ => return Err(Refusal::new("invalid_notification_request", "not an event")),
        };
        let reason = brief(text("event_description").or(text("event")).unwrap_or_default());
        let note = |record: &mut SessionRecord| {
            record.lines[line].kept = Some(kept);
            if record.state == SessionState::Issued {
                if !kept {
                    record.state = SessionState::Declined { reason: reason.clone() };
                } else if record.lines.iter().all(|line| line.kept == Some(true)) {
                    record.state = SessionState::Accepted;
                }
            }
            Ok(())
        };
        self.inner.change(&self.agent, &record.id, note).await.map_err(Refusal::of("server_error"))?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    fn issuer_metadata(&self) -> owt_agent::Result<Value> {
        let config = self.openid()?;
        let mut metadata = json!({
            "credential_issuer": config.issuer(),
            "credential_endpoint": config.at("credential"),
            "deferred_credential_endpoint": config.at("deferred_credential"),
            "nonce_endpoint": config.at("nonce"),
            "notification_endpoint": config.at("notification"),
            "credential_configurations_supported": self.configurations(),
        });
        for (name, value) in self.inner.request_key.metadata(config.require_encryption) {
            metadata[name] = value;
        }
        if config.batch_size > 1 {
            metadata["batch_credential_issuance"] = json!({ "batch_size": config.batch_size });
        }
        if let Some(name) = &config.name {
            metadata["display"] = json!([{ "name": name }]);
        }
        Ok(metadata)
    }
}

pub(super) async fn metadata(State(issuer): State<Issuer>) -> Response {
    match issuer.issuer_metadata() {
        Ok(metadata) => Json(metadata).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(super) async fn nonce(State(issuer): State<Issuer>) -> Response {
    let nonce = issuer.inner.nonces.make(proof::Purpose::Credential);
    respond(issuer, async move { Ok(Json(json!({ "c_nonce": nonce })).into_response()) }).await
}

pub(super) async fn credential(State(issuer): State<Issuer>, headers: HeaderMap, body: Bytes) -> Response {
    let ours = issuer.clone();
    respond(issuer, async move { ours.credential(&headers, &body).await }).await
}

pub(super) async fn deferred(State(issuer): State<Issuer>, headers: HeaderMap, body: Bytes) -> Response {
    let ours = issuer.clone();
    respond(issuer, async move { ours.deferred(&headers, &body).await }).await
}

pub(super) async fn notification(State(issuer): State<Issuer>, headers: HeaderMap, body: Bytes) -> Response {
    let ours = issuer.clone();
    respond(issuer, async move { ours.notification(&headers, &body).await }).await
}
