//! What a presentation showed: the same for each credential format, and for each way it came in.

use owt_didcomm::did::same_did;
use owt_vc::status::Status;
use owt_vc::x509::{verify_chain, Certificate};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A credential that a holder showed and that is genuine: its issuer signed it, it is in its validity period, its holder
/// presented it to us in this session, and it is one we asked for.
///
/// Whether to accept it is for the service to say. Whether it still stands ([`Self::status`]) and whether its issuer is
/// one the service trusts ([`Self::trust`]) are reported, not enforced: [`Self::is_acceptable`] is the strict answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PresentedCredential {
    /// What it answers: the id of the Credential Query (DCQL) or input descriptor (Presentation Exchange).
    pub query_id: String,
    /// `dc+sd-jwt`, `mso_mdoc` or `ldp_vc`.
    pub format: String,
    /// The `vct`, the document type, or the W3C types.
    pub types: Vec<String>,
    /// The issuer's DID or URL, or its certificate's subject.
    pub issuer: String,
    /// The issuer's certificate chain, leaf first (base64 DER), if it signed with one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuer_x5c: Vec<String>,
    /// The claims disclosed: of an mdoc, by namespace; of a W3C credential, about its subject. Without those that are
    /// about the credential itself.
    pub claims: Map<String, Value>,
    /// The DID that the holder proved to hold (a did:key when the credential is bound to a bare key). None: a bearer
    /// credential, which anyone may show.
    pub holder: Option<String>,
    /// Unix seconds.
    pub issued_at: Option<u64>,
    pub valid_until: Option<u64>,
    pub status: CredentialStatus,
    pub trust: IssuerTrust,
    /// The transaction data that the holder agreed to with it, as we asked ([`crate::OpenIdOptions::transaction_data`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agreed_to: Vec<Value>,
}

impl PresentedCredential {
    /// Its issuer is trusted, and it is known to stand (or names no status). A status that couldn't be checked, or that only
    /// the issuer knows the meaning of, is not acceptable.
    pub fn is_acceptable(&self) -> bool {
        let stands = match &self.status {
            CredentialStatus::NotRevocable => true,
            CredentialStatus::Checked { status } => *status == Status::Valid,
            CredentialStatus::Unknown { .. } => false,
        };
        stands && matches!(self.trust, IssuerTrust::Trusted { .. })
    }
}

/// What the issuer says about a credential since it issued it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum CredentialStatus {
    /// It names no status list: it stands until it expires.
    NotRevocable,
    /// What its issuer's status list says now.
    Checked { status: Status },
    /// It has a status, but we couldn't read it.
    Unknown { reason: String },
}

/// Whether the issuer is one of [`crate::VerifierConfig::trusted_issuers`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum IssuerTrust {
    /// By this DID, or this certificate (its subject).
    Trusted { by: String },
    NotTrusted,
}

/// An issuer the service trusts, for some types of credential or for any.
#[derive(Clone, Debug)]
pub struct TrustedIssuer {
    who: Who,
    types: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
enum Who {
    Did(String),
    Certificate(Box<Certificate>),
}

impl TrustedIssuer {
    pub fn did(did: impl Into<String>) -> Self {
        Self { who: Who::Did(did.into()), types: None }
    }

    /// The issuer with this certificate, or, if it is a CA's, any that it certified.
    pub fn certificate(certificate: Certificate) -> Self {
        Self { who: Who::Certificate(Box::new(certificate)), types: None }
    }

    /// Only for credentials of these types (`vct`, mdoc document type or W3C type). A W3C credential can have several: they
    /// must all be among these, but for `VerifiableCredential`, which they all have.
    pub fn only_for(mut self, types: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.types = Some(types.into_iter().map(Into::into).collect());
        self
    }

    fn covers(&self, types: &[String]) -> bool {
        let Some(ours) = &self.types else { return true };
        // Not any: an issuer trusted for library cards could add `Passport` to one
        let mut specific = types.iter().filter(|t| *t != "VerifiableCredential").peekable();
        specific.peek().is_some() && specific.all(|t| ours.contains(t))
    }
}

pub(crate) fn trust_in_did(trusted: &[TrustedIssuer], did: &str, types: &[String]) -> IssuerTrust {
    let found = trusted.iter().filter(|t| t.covers(types)).find_map(|t| match &t.who {
        Who::Did(ours) if same_did(ours, did) => Some(ours.clone()),
        _ => None,
    });
    found.map_or(IssuerTrust::NotTrusted, |by| IssuerTrust::Trusted { by })
}

/// Whether a certificate chain leads to one we trust, and the anchors to verify the credential with. For a chain that
/// doesn't, that is its own end: whether the credential is genuine is another question than whether we trust the issuer.
pub(crate) fn trust_in_chain(trusted: &[TrustedIssuer], chain: &[Certificate], types: &[String], now: u64) -> (IssuerTrust, Vec<Certificate>) {
    let anchors: Vec<Certificate> = trusted
        .iter()
        .filter(|t| t.covers(types))
        .filter_map(|t| match &t.who {
            Who::Certificate(certificate) => Some((**certificate).clone()),
            Who::Did(_) => None,
        })
        .collect();
    match verify_chain(chain, &anchors, now) {
        Ok(anchor) => (IssuerTrust::Trusted { by: anchor.subject() }, anchors),
        Err(_) => (IssuerTrust::NotTrusted, chain.last().cloned().into_iter().collect()),
    }
}
