//! The DIDComm v2 protocols the agent speaks.

use owt_didcomm::Message;
use serde_json::{json, Value};

pub const OOB_INVITATION: &str = "https://didcomm.org/out-of-band/2.0/invitation";
pub const TRUST_PING: &str = "https://didcomm.org/trust-ping/2.0/ping";
pub const TRUST_PING_RESPONSE: &str = "https://didcomm.org/trust-ping/2.0/ping-response";
pub const BASIC_MESSAGE: &str = "https://didcomm.org/basicmessage/2.0/message";
pub const DISCOVER_FEATURES_QUERIES: &str = "https://didcomm.org/discover-features/2.0/queries";
pub const DISCOVER_FEATURES_DISCLOSE: &str = "https://didcomm.org/discover-features/2.0/disclose";
pub const REPORT_PROBLEM_PROTOCOL: &str = "https://didcomm.org/report-problem/2.0";
pub const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";
pub const FORWARD: &str = owt_didcomm::envelope::FORWARD_TYPE;

pub const MEDIATE_REQUEST: &str = "https://didcomm.org/coordinate-mediation/2.0/mediate-request";
pub const MEDIATE_GRANT: &str = "https://didcomm.org/coordinate-mediation/2.0/mediate-grant";
pub const MEDIATE_DENY: &str = "https://didcomm.org/coordinate-mediation/2.0/mediate-deny";
pub const KEYLIST_UPDATE: &str = "https://didcomm.org/coordinate-mediation/2.0/keylist-update";
pub const KEYLIST_UPDATE_RESPONSE: &str = "https://didcomm.org/coordinate-mediation/2.0/keylist-update-response";
pub const KEYLIST_QUERY: &str = "https://didcomm.org/coordinate-mediation/2.0/keylist-query";
pub const KEYLIST: &str = "https://didcomm.org/coordinate-mediation/2.0/keylist";

pub const PICKUP_STATUS_REQUEST: &str = "https://didcomm.org/message-pickup/4.0/status-request";
pub const PICKUP_STATUS: &str = "https://didcomm.org/message-pickup/4.0/status";
pub const PICKUP_DELIVERY_REQUEST: &str = "https://didcomm.org/message-pickup/4.0/delivery-request";
pub const PICKUP_DELIVERY: &str = "https://didcomm.org/message-pickup/4.0/delivery";
pub const PICKUP_MESSAGES_RECEIVED: &str = "https://didcomm.org/message-pickup/4.0/messages-received";
pub const PICKUP_LIVE_DELIVERY_CHANGE: &str = "https://didcomm.org/message-pickup/4.0/live-delivery-change";
pub const PICKUP_PROBLEM_REPORT: &str = "https://didcomm.org/message-pickup/4.0/problem-report";

pub const ISSUE_CREDENTIAL_OFFER: &str = "https://didcomm.org/issue-credential/2.0/offer-credential";
pub const ISSUE_CREDENTIAL_PROPOSE: &str = "https://didcomm.org/issue-credential/2.0/propose-credential";
pub const ISSUE_CREDENTIAL_REQUEST: &str = "https://didcomm.org/issue-credential/2.0/request-credential";
pub const ISSUE_CREDENTIAL_ISSUE: &str = "https://didcomm.org/issue-credential/2.0/issue-credential";
pub const ISSUE_CREDENTIAL_ACK: &str = "https://didcomm.org/issue-credential/2.0/ack";
pub const ISSUE_CREDENTIAL_PROBLEM_REPORT: &str = "https://didcomm.org/issue-credential/2.0/problem-report";

pub const PRESENT_PROOF_REQUEST: &str = "https://didcomm.org/present-proof/2.0/request-presentation";
pub const PRESENT_PROOF_PRESENTATION: &str = "https://didcomm.org/present-proof/2.0/presentation";
pub const PRESENT_PROOF_ACK: &str = "https://didcomm.org/present-proof/2.0/ack";
pub const PRESENT_PROOF_PROBLEM_REPORT: &str = "https://didcomm.org/present-proof/2.0/problem-report";

/// Attachment formats (Aries RFC 0884 SD-JWT VC, DCQL over DIDComm).
pub const FORMAT_SD_JWT_OFFER: &str = "didcomm/dc-sd-jwt-offer@v1.0";
pub const FORMAT_SD_JWT_REQUEST: &str = "didcomm/dc-sd-jwt-request@v1.0";
pub const FORMAT_SD_JWT_CREDENTIAL: &str = "didcomm/dc-sd-jwt@v1.0";
pub const FORMAT_DCQL_REQUEST: &str = "didcomm/dcql-request@v1.0";
pub const FORMAT_DCQL_PRESENTATION: &str = "didcomm/dcql-presentation@v1.0";
/// W3C JSON-LD credentials with Linked Data Proofs (Aries RFC 0593): the credential to sign and its proof options
/// (proposal, offer and request), and the signed credential.
pub const FORMAT_LD_DETAIL: &str = "aries/ld-proof-vc-detail@v1.0";
pub const FORMAT_LD_CREDENTIAL: &str = "aries/ld-proof-vc@v1.0";
/// DIF Presentation Exchange (Aries RFC 0510): a definition and options to answer, and a signed presentation.
pub const FORMAT_PEX_REQUEST: &str = "dif/presentation-exchange/definitions@v1.0";
pub const FORMAT_PEX_PRESENTATION: &str = "dif/presentation-exchange/submission@v1.0";
/// Selective-disclosure W3C credentials (Utopia World's formats): an offer, the holder's signed request, the credential
/// with its base proof; and a request for claims, answered with a signed presentation of derived credentials.
pub const FORMAT_UTOPIA_OFFER: &str = "utopia/sd-vc-offer@v1";
pub const FORMAT_UTOPIA_REQUEST: &str = "utopia/sd-vc-request@v1";
pub const FORMAT_UTOPIA_CREDENTIAL: &str = "utopia/sd-vc@v1";
pub const FORMAT_UTOPIA_PRESENTATION_REQUEST: &str = "utopia/sd-vp-request@v1";
pub const FORMAT_UTOPIA_PRESENTATION: &str = "utopia/sd-vp@v1";

/// The goal codes of invitations to receive a credential, and to show one.
pub const GOAL_CODE_ISSUE: &str = "issue-vc";
pub const GOAL_CODE_REQUEST_PROOF: &str = "request-proof";
/// The goal code of a mediator's invitation.
pub const GOAL_CODE_MEDIATE: &str = "aries.vc.mediate";

pub fn mediate_request() -> Message {
    Message::new(MEDIATE_REQUEST, json!({}))
}

pub fn keylist_update(updates: &[(&str, &str)]) -> Message {
    let updates: Vec<Value> = updates.iter().map(|(did, action)| json!({ "recipient_did": did, "action": action })).collect();
    Message::new(KEYLIST_UPDATE, json!({ "updates": updates }))
}

pub fn keylist_query(offset: u64, limit: u64) -> Message {
    Message::new(KEYLIST_QUERY, json!({ "paginate": { "offset": offset, "limit": limit } }))
}

pub fn pickup_status_request() -> Message {
    Message::new(PICKUP_STATUS_REQUEST, json!({}))
}

pub fn pickup_delivery_request(limit: u64) -> Message {
    Message::new(PICKUP_DELIVERY_REQUEST, json!({ "limit": limit, "message_count_limit": limit }))
}

pub fn pickup_messages_received(ids: &[String]) -> Message {
    Message::new(PICKUP_MESSAGES_RECEIVED, json!({ "message_id_list": ids }))
}

pub fn pickup_live_delivery_change(live: bool) -> Message {
    Message::new(PICKUP_LIVE_DELIVERY_CHANGE, json!({ "live_delivery": live }))
}

/// A problem report that ends the thread of `message`.
pub fn problem_report(message: &Message, code: &str, comment: &str) -> Message {
    Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": comment })).pthid(message.thread_id())
}

pub fn trust_ping(response_requested: bool) -> Message {
    Message::new(TRUST_PING, json!({ "response_requested": response_requested }))
}

pub fn trust_ping_response(ping: &Message) -> Message {
    Message::new(TRUST_PING_RESPONSE, json!({})).thid(ping.id.clone())
}

pub fn basic_message(content: &str) -> Message {
    Message::new(BASIC_MESSAGE, json!({ "content": content }))
}

pub fn features_query(pattern: &str) -> Message {
    Message::new(DISCOVER_FEATURES_QUERIES, json!({ "queries": [{ "feature-type": "protocol", "match": pattern }] }))
}

/// `match` in Discover Features: `*` matches any run of characters.
fn glob_match(pattern: &str, value: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == value;
    }
    let mut rest = value;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(pos) => rest = &rest[pos + part.len()..],
                None => return false,
            }
        }
    }
    true
}

/// The answer to a features query, from the `supported` protocols.
pub fn features_disclose(queries: &Message, supported: &[String]) -> Message {
    let mut disclosures = Vec::new();
    for query in queries.body.get("queries").and_then(Value::as_array).into_iter().flatten() {
        if query.get("feature-type").and_then(Value::as_str) != Some("protocol") {
            continue;
        }
        let pattern = query.get("match").and_then(Value::as_str).unwrap_or_default();
        for protocol in supported.iter().filter(|p| glob_match(pattern, p)) {
            if !disclosures.iter().any(|d: &Value| d["id"] == *protocol) {
                disclosures.push(json!({ "feature-type": "protocol", "id": protocol }));
            }
        }
    }
    Message::new(DISCOVER_FEATURES_DISCLOSE, json!({ "disclosures": disclosures })).thid(queries.id.clone())
}

/// A problem report of a v1-style protocol (Issue Credential 2.0, Present Proof 2.0) on thread `thid`.
pub fn v1_problem_report(r#type: &str, thid: &str, code: &str, explanation: &str) -> Message {
    Message::new(r#type, json!({ "description": { "code": code, "en": explanation } })).thid(thid.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob_match("https://didcomm.org/*", "https://didcomm.org/trust-ping/2.0"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("https://didcomm.org/trust-ping/2.*", "https://didcomm.org/trust-ping/2.0"));
        assert!(!glob_match("https://didcomm.org/issue-credential/*", "https://didcomm.org/trust-ping/2.0"));
        assert!(glob_match("https://didcomm.org/trust-ping/2.0", "https://didcomm.org/trust-ping/2.0"));
    }

    #[test]
    fn discloses_matching_protocols() {
        let reply = features_disclose(
            &features_query("https://didcomm.org/trust-ping/*"),
            &["https://didcomm.org/trust-ping/2.0".into(), "https://didcomm.org/basicmessage/2.0".into()],
        );
        assert_eq!(reply.body["disclosures"].as_array().unwrap().len(), 1);
    }
}
