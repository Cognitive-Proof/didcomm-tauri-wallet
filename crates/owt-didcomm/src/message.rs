//! DIDComm v2 plaintext messages.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const PLAINTEXT_MEDIA_TYPE: &str = "application/didcomm-plain+json";

fn empty_body() -> Value {
    Value::Object(Map::new())
}

/// A DIDComm v2 plaintext message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pthid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_prior: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub please_ack: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_route: Option<String>,
    #[serde(default = "empty_body")]
    pub body: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<Attachment>>,
    /// Headers this struct does not name.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Message {
    pub fn new(type_: impl Into<String>, body: Value) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            type_: type_.into(),
            typ: None,
            from: None,
            to: None,
            thid: None,
            pthid: None,
            created_time: Some(now_seconds()),
            expires_time: None,
            from_prior: None,
            lang: None,
            please_ack: None,
            ack: None,
            return_route: None,
            body,
            attachments: None,
            extra: Map::new(),
        }
    }

    pub fn thid(mut self, thid: impl Into<String>) -> Self {
        self.thid = Some(thid.into());
        self
    }

    pub fn pthid(mut self, pthid: impl Into<String>) -> Self {
        self.pthid = Some(pthid.into());
        self
    }

    /// The thread of this message: `thid`, or the message's own id when it starts a thread.
    pub fn thread_id(&self) -> &str {
        self.thid.as_deref().unwrap_or(&self.id)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a message serializes")
    }

    pub fn body_str(&self, key: &str) -> Option<&str> {
        self.body.get(key).and_then(Value::as_str)
    }
}

/// A DIDComm v2 attachment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    pub data: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Attachment {
    pub fn json(id: impl Into<String>, json: Value) -> Self {
        Self {
            id: Some(id.into()),
            description: None,
            filename: None,
            media_type: Some("application/json".into()),
            format: None,
            data: serde_json::json!({ "json": json }),
            extra: Map::new(),
        }
    }
}

pub fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_unknown_headers_and_defaults_body() {
        let m: Message = serde_json::from_value(json!({
            "id": "1", "type": "https://didcomm.org/x/1.0/y", "custom": 5
        }))
        .unwrap();
        assert_eq!(m.body, json!({}));
        assert_eq!(m.extra.get("custom"), Some(&json!(5)));
        let back = serde_json::to_value(&m).unwrap();
        assert_eq!(back["custom"], json!(5));
        assert_eq!(back["body"], json!({}));
    }
}
