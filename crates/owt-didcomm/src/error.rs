use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("malformed: {0}")]
    Malformed(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("DID resolution failed for '{did}': {reason}")]
    DidResolution { did: String, reason: String },
    #[error("no secret for any recipient of the message")]
    NoRecipientSecret,
    #[error("message validation failed: {0}")]
    Validation(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

pub(crate) fn malformed(msg: impl Into<String>) -> Error {
    Error::Malformed(msg.into())
}

pub(crate) fn crypto(msg: impl Into<String>) -> Error {
    Error::Crypto(msg.into())
}
