//! The credential issuer: credentials, for a token and a proof of a key.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

use super::{hash, one_header, proof, respond, Answer, OpenIdSession, Refusal};
use crate::session::{brief, SessionRecord, SessionState, Via};
use crate::Issuer;

fn object(body: &[u8]) -> std::result::Result<Map<String, Value>, Refusal> {
    serde_json::from_slice(body).map_err(|_| Refusal::new("invalid_credential_request", "the request is not a JSON object"))
}

impl Issuer {
    /// The session of a request's access token.
    async fn authorized(&self, headers: &HeaderMap, endpoint: &str) -> std::result::Result<(SessionRecord, OpenIdSession), Refusal> {
        let invalid = || Refusal::token("invalid_token", "the token is not known, or has expired");
        let given = one_header(headers, header::AUTHORIZATION.as_str())?.and_then(|value| value.split_once(' ')).ok_or_else(invalid)?;
        let (scheme, token) = (given.0.to_ascii_lowercase(), given.1.trim());
        let found = self.agent.storage().select::<SessionRecord>(&vec![("token", hash(token))]).await.map_err(Refusal::of("server_error"))?;
        let record = found.into_iter().next().map(|s| s.value).filter(|s| !s.is_over()).ok_or_else(invalid)?;
        let Via::OpenId(openid) = record.via.clone() else { return Err(invalid()) };
        let bound = match &openid.jkt {
            Some(jkt) if scheme == "dpop" => {
                let url = self.openid().map_err(Refusal::of("server_error"))?.at(endpoint);
                proof::dpop(&self.inner.nonces, headers, &url, Some(token))?.as_ref() == Some(jkt)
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
        let request = object(body)?;
        let refuse = |error, reason: &str| Err(Refusal::new(error, reason));
        if request.contains_key("credential_identifier") {
            return refuse("unknown_credential_identifier", "ask by credential_configuration_id");
        }
        if request.contains_key("credential_response_encryption") {
            return refuse("invalid_encryption_parameters", "encrypted responses are not supported");
        }
        let id = request.get("credential_configuration_id").and_then(Value::as_str);
        let Some(id) = id else { return refuse("invalid_credential_request", "credential_configuration_id is missing") };
        let Some(line) = record.lines.iter().position(|line| line.order.kind == id) else {
            return refuse("unknown_credential_configuration", "this token is not for that credential");
        };
        let proofs = request.get("proofs").and_then(Value::as_object);
        let proof = match proofs.map(|all| (all.len(), all.get("jwt").and_then(Value::as_array).map(Vec::as_slice))) {
            Some((1, Some([Value::String(proof)]))) => proof,
            _ => return refuse("invalid_proof", "exactly one proof is needed, as a jwt"),
        };
        let config = self.openid().map_err(Refusal::of("server_error"))?;
        let client_id = openid.signed_in.as_ref().map(|client| client.client_id.as_str());
        let holder = proof::holder(&self.inner.nonces, proof, config.issuer(), client_id)?;

        let record = self.inner.take(&self.agent, &record.id, line).await.map_err(Refusal::of("credential_request_denied"))?;
        let issued = match self.inner.issue_line(&self.agent, &record, line, &holder).await {
            Ok(issued) => issued,
            Err(error) => {
                // So that the wallet can try again
                let give_back = |record: &mut SessionRecord| {
                    record.lines[line].taken = false;
                    if record.lines.iter().all(|line| line.issued || !line.taken) {
                        record.state = SessionState::Offered;
                    }
                    Ok(())
                };
                self.inner.change(&self.agent, &record.id, give_back).await.map_err(Refusal::of("server_error"))?;
                return Err(Refusal::of("credential_request_denied")(error));
            }
        };
        Ok(Json(json!({
            "credentials": [{ "credential": issued.credential }],
            "notification_id": issued.issuance.id,
            // Of drafts. Credo takes the nonce for the next credential from here, and nowhere else
            "c_nonce": self.inner.nonces.make(proof::Purpose::Credential),
        }))
        .into_response())
    }

    async fn notification(&self, headers: &HeaderMap, body: &[u8]) -> Answer {
        let (record, _) = self.authorized(headers, "notification").await?;
        let request = object(body).map_err(|refusal| Refusal { error: "invalid_notification_request", ..refusal })?;
        let text = |name: &str| request.get(name).and_then(Value::as_str);
        let Some(line) = record.lines.iter().position(|line| line.issued && line.issuance.as_deref() == text("notification_id")) else {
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
            "nonce_endpoint": config.at("nonce"),
            "notification_endpoint": config.at("notification"),
            "credential_configurations_supported": self.configurations(),
        });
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

pub(super) async fn notification(State(issuer): State<Issuer>, headers: HeaderMap, body: Bytes) -> Response {
    let ours = issuer.clone();
    respond(issuer, async move { ours.notification(&headers, &body).await }).await
}
