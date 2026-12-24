//! What we issue.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use owt_agent::error::problem;
use owt_agent::Result;
use owt_didcomm::PublicKey;
use owt_vc::ldp;
use owt_vc::mdoc::{ElementTypes, MDL_DOCTYPE, MDL_DOCUMENT_SIGNER};
use owt_vc::status_list::ListKind;
use owt_vc::ClaimPath;
use serde_json::Value;

use crate::keys::{Named, Signer};
use crate::lists::{Form, ListUse};
use crate::IssuerConfig;

/// A kind of credential. Its claims come with each [`Order`](crate::Order).
#[derive(Clone, Debug)]
pub struct CredentialKind {
    /// Our name for it. Over OpenID4VCI also its configuration id and its scope: no spaces.
    pub id: String,
    /// The name wallets show.
    pub name: Option<String>,
    pub format: Format,
    pub signer: Signer,
    pub status: StatusPolicy,
    /// How long a credential is valid, unless its claims say. An mdoc's always is limited.
    pub validity: Option<Duration>,
}

#[derive(Clone, Debug)]
pub enum Format {
    /// SD-JWT VC (`dc+sd-jwt`). Its claims are an object, without what we add: `iss`, `vct`, `iat`, `cnf`, `status`.
    SdJwt { vct: String, disclosable: Disclosable },
    /// ISO mdoc, by a document signer's certificate. Its claims are elements by namespace and name.
    Mdoc {
        doc_type: String,
        types: ElementTypes,
        /// The types of transaction, such as a payment, that its holder may agree to with it. Others can't be, and which they
        /// are can't be changed once it is issued.
        transaction_types: Vec<String>,
    },
    /// A W3C credential in JSON-LD. Its claims are the credential; what it lacks of `@context`, `type`, `issuer`, `id` and
    /// dates is filled in, and what it has is kept or refused, never changed.
    JsonLd {
        /// Its `@context`: the first is that of VC 1.1 or 2.0. Status lists need 2.0, or a context that defines their terms.
        contexts: Vec<Value>,
        /// Its types besides `VerifiableCredential`.
        types: Vec<String>,
        /// `Ed25519Signature2018` (with VC 1.1 only), `Ed25519Signature2020`, or with VC 2.0 `eddsa-rdfc-2022` or
        /// `ecdsa-rdfc-2019`.
        proof_type: String,
    },
    /// A W3C credential (VC 2.0) as a JWT (`vc+jwt`). Its claims are as those of [`Self::JsonLd`]. No wallet protocol
    /// here has it: see [`Issuer::issue`](crate::Issuer::issue).
    Jwt { contexts: Vec<Value>, types: Vec<String> },
}

/// The claims of an SD-JWT VC that its holder may withhold.
#[derive(Clone, Debug, PartialEq)]
pub enum Disclosable {
    /// Every claim at the top, but for those that must always be shown (SD-JWT VC, 2.2.2.2) and `iat`.
    All,
    /// Those at these paths, if a credential has them. Each step is the name of a claim or the index of an array element.
    Paths(Vec<ClaimPath>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusPolicy {
    /// It stands until it expires.
    None,
    Revocable,
    /// It can be revoked, and suspended for a time.
    Suspendable,
}

impl Format {
    /// Of an mDL or the like, with the usual [`ElementTypes`].
    pub fn mdoc(doc_type: impl Into<String>) -> Self {
        Self::Mdoc { doc_type: doc_type.into(), types: ElementTypes::default(), transaction_types: vec![] }
    }
}

impl CredentialKind {
    pub fn new(id: impl Into<String>, format: Format, signer: Signer) -> Self {
        Self { id: id.into(), name: None, format, signer, status: StatusPolicy::None, validity: None }
    }

    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn status(mut self, status: StatusPolicy) -> Self {
        self.status = status;
        self
    }

    pub fn valid_for(mut self, validity: Duration) -> Self {
        self.validity = Some(validity);
        self
    }

    /// The lists that each credential of this kind gets an entry in.
    pub(crate) fn lists(&self, public: &PublicKey) -> Vec<ListUse> {
        let form = match self.format {
            Format::JsonLd { .. } => Form::JsonLd,
            Format::Mdoc { .. } => Form::Cwt,
            _ => Form::Jwt,
        };
        let one = |kind| ListUse { kind, form, signer: self.signer.identity(public) };
        match (self.status, &self.format) {
            (StatusPolicy::None, _) => vec![],
            // ISO/IEC 18013-5 knows no suspension: verifiers that keep to it refuse the list that has room for one
            (StatusPolicy::Revocable, Format::Mdoc { .. }) => vec![one(ListKind::TokenRevocation)],
            (_, Format::SdJwt { .. } | Format::Mdoc { .. }) => vec![one(ListKind::Token)],
            (StatusPolicy::Revocable, _) => vec![one(ListKind::Revocation)],
            (StatusPolicy::Suspendable, _) => vec![one(ListKind::Revocation), one(ListKind::Suspension)],
        }
    }
}

/// The `type` of a W3C credential with these types.
pub(crate) fn all_types(types: &[String]) -> Vec<String> {
    std::iter::once("VerifiableCredential".to_string()).chain(types.iter().cloned()).collect()
}

/// Refuse kinds that could never be issued.
pub(crate) fn check(config: &IssuerConfig, publics: &HashMap<String, PublicKey>) -> Result<()> {
    let mut ids = HashSet::new();
    for kind in &config.kinds {
        let wrong = |what: &str| problem(format!("the credential kind '{}': {what}", kind.id));
        if kind.id.is_empty() || !kind.id.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\\')) {
            return Err(wrong("its id is not one word of ASCII"));
        }
        if !ids.insert(&kind.id) {
            return Err(wrong("there are two of it"));
        }
        if kind.status != StatusPolicy::None && config.lists.is_none() {
            return Err(wrong("it can't be revoked without status lists"));
        }
        let alg = publics[&kind.signer.key].alg();
        match (&kind.format, &kind.signer.named) {
            (Format::SdJwt { .. }, _) => {}
            (Format::Mdoc { doc_type, transaction_types, .. }, Named::Certificate { chain, .. }) => {
                if transaction_types.iter().enumerate().any(|(i, t)| t.is_empty() || transaction_types[..i].contains(t)) {
                    return Err(wrong("a type of transaction is empty, or in it twice"));
                }
                if doc_type == MDL_DOCTYPE && !chain[0].extended_key_usages().iter().any(|usage| usage == MDL_DOCUMENT_SIGNER) {
                    return Err(wrong("its certificate is not that of an mDL document signer"));
                }
            }
            (Format::Mdoc { .. }, Named::Did(_)) => return Err(wrong("an mdoc is signed by a document signer with a certificate")),
            (_, Named::Certificate { .. }) => return Err(wrong("a W3C credential is signed by a DID")),
            (Format::JsonLd { proof_type, .. }, _) => {
                if ldp::signing_alg(proof_type) != alg {
                    return Err(wrong(&format!("a {proof_type} proof can't be made with this key")));
                }
            }
            (Format::Jwt { .. }, _) => {}
        }
    }
    Ok(())
}
