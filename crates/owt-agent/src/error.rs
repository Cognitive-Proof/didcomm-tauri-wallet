use thiserror::Error;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error(transparent)]
    DidComm(#[from] owt_didcomm::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid invitation: {0}")]
    Invitation(String),
    /// A protocol exchange that cannot go on: a malformed or unacceptable message, or a request we cannot answer.
    #[error("{0}")]
    Protocol(String),
    #[error("cannot send: {0}")]
    Send(String),
    #[error("storage: {0}")]
    Storage(String),
    /// A record changed between reading and writing it: read it again.
    #[error("storage: changed meanwhile")]
    Conflict,
    /// The wallet file can't be opened: wrong passphrase, no key in the keychain, or the keychain refused.
    #[error("cannot unlock the wallet: {0}")]
    Unlock(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Http(#[from] reqwest::Error),
}

pub type Result<T, E = AgentError> = std::result::Result<T, E>;

pub fn problem(message: impl Into<String>) -> AgentError {
    AgentError::Protocol(message.into())
}

/// Tauri commands return errors that serialize: as their message.
impl serde::Serialize for AgentError {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}
