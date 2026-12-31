//! Offers: what a CA publishes about one kind of certificate (CAWG Certificate Enrollment Manifest 1.0), and the checks
//! of a preview and of a certificate against it.
//!
//! This wallet knows three kinds, each with one fixed shape:
//!
//! - an individual's certificate with the name on a government photo ID, which the CA checks on its page;
//! - the same with a professional name in the certificate instead, which the CA checks too;
//! - a sponsor's certificate, with a professional name and an organization, after a check of the CA's own.
//!
//! Anything else is refused, never ignored: the person is told what will be public, so nothing the CA publishes may go
//! unsaid. What is shown ([`Offer::public`]) is our own reading; only the title and the summaries are the CA's words.

use owt_agent::web::{authority, did_web_host};
use owt_didcomm::encoding::b64url_encode;
use owt_didcomm::message::now_seconds;
use owt_vc::time::{format_datetime, parse_datetime};
use owt_vc::x509::Certificate;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::agent::Agent;
use crate::cawg::DOCUMENT_SIGNING;
use crate::error::{AgentError, Result};
use crate::exchange::{digest, shown_host};
use crate::oid4vci::checked_url;

pub const MANIFEST: &str = "https://cawg.io/protocols/cawg-cert-enroll/manifest/1.0";
/// The service of a CA's did:web document that lists its offers.
const CA_SERVICE: &str = "CawgCertificateAuthority";
/// The query format of a government photo ID.
const PHOTO_ID: &str = "photo-id";
const MAX_MANIFEST: usize = 256 * 1024;
const MAX_OFFERS: usize = 50;
const EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
const COMMON_NAME: &str = "commonName";
const GIVEN_NAME: &str = "givenName";
const SURNAME: &str = "surname";
const PSEUDONYM: &str = "pseudonym";
const ORGANIZATION_NAME: &str = "organizationName";
const ORGANIZATION_IDENTIFIER: &str = "organizationIdentifier";
const DAY: i64 = 24 * 60 * 60;
/// How far the CA's clock may be ahead of ours.
const CLOCK_SKEW: i64 = 60;
/// The claims of a photo ID, what they are called here, and whether an offer must ask for them.
const CLAIMS: [(&str, &str, bool); 8] = [
    ("given_name", "given name", true),
    ("family_name", "family name", true),
    ("birth_date", "date of birth", false),
    ("issuing_authority", "who issued it", true),
    ("document_number", "its number", true),
    ("issue_date", "when it was issued", true),
    ("expiry_date", "when it ends", true),
    ("portrait", "the photo", true),
];
const DOCUMENT_TYPES: [(&str, &str); 4] =
    [("passport", "passport"), ("driving-licence", "driving licence"), ("identity-card", "identity card"), ("residence-permit", "residence permit")];

fn refused<T>(why: impl std::fmt::Display) -> Result<T> {
    Err(AgentError::Protocol(why.to_string()))
}

fn ensure(holds: bool, why: impl std::fmt::Display) -> Result<()> {
    if holds { Ok(()) } else { refused(why) }
}

/// One version of an offer, as messages name it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferRef {
    pub id: String,
    pub version: String,
    /// `b64url(SHA-256(JCS(manifest)))`.
    pub sha256: String,
}

/// An offer that this wallet understands.
#[derive(Clone, Debug)]
pub struct Offer {
    pub reference: OfferRef,
    manifest: Manifest,
    /// As it was published. Kept with an enrollment, as what the person was told.
    published: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    manifest: String,
    id: String,
    version: String,
    ca: String,
    #[serde(default)]
    test: bool,
    valid_from: String,
    valid_until: String,
    title: String,
    summary: String,
    practice_statement: String,
    certificate: Terms,
    proofing: String,
    page: Option<String>,
    #[serde(default)]
    presence: Vec<String>,
    query: Option<Query>,
    #[serde(default, deserialize_with = "entries")]
    evidence: Vec<(String, Evidence)>,
    same_person: Option<String>,
    /// How the CA checks a professional name, if the certificate shows one instead of the name on the ID.
    professional_name: Option<ProfessionalNames>,
    fields: Vec<Field>,
    agreement: Agreement,
    records: Records,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    #[serde(rename = "type")]
    kind: String,
    eku: Vec<String>,
    policies: Vec<String>,
    max_days: i64,
    email: Choice,
    did: Choice,
}

/// Whether the applicant may ask for it. This wallet never does.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Choice {
    Never,
    Optional,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    credentials: Vec<Document>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    id: String,
    format: String,
    meta: Meta,
    claims: Vec<Claim>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    document_types: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    path: Vec<String>,
    intent_to_retain: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    kind: String,
    issuers: Vec<EvidenceIssuer>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceIssuer {
    jurisdiction: String,
    basis: String,
    source: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    #[serde(rename = "type")]
    kind: String,
    sources: Vec<Source>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    credential: Option<String>,
    path: Option<Vec<String>>,
    paths: Option<Vec<Vec<String>>>,
    professional_name: Option<bool>,
    /// What the CA verified itself.
    record: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfessionalNames {
    methods: Vec<String>,
    source: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Agreement {
    version: String,
    url: String,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Records {
    summary: String,
    url: String,
}

/// An object's members, a name that comes twice too.
fn entries<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(from: D) -> std::result::Result<Vec<(String, T)>, D::Error> {
    struct Entries<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Entries<T> {
        type Value = Vec<(String, T)>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self::Value, A::Error> {
            let mut all = vec![];
            while let Some(entry) = map.next_entry()? {
                all.push(entry);
            }
            Ok(all)
        }
    }
    from.deserialize_map(Entries(std::marker::PhantomData))
}

/// `YYYY-MM-DDTHH:MM:SSZ` as Unix seconds, in no other form.
fn instant(text: &str) -> Result<i64> {
    match parse_datetime(text) {
        Some(at) if format_datetime(at) == text => Ok(at),
        _ => refused(format!("{text} is not a time in UTC")),
    }
}

impl Offer {
    /// Read a manifest, if it is one that this wallet understands.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure(bytes.len() <= MAX_MANIFEST, "the offer is too large")?;
        // The typed read refuses unknown members, and those that come twice
        let unsupported = |why: String| AgentError::Protocol(format!("this wallet doesn't support the offer: {why}"));
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(|e| unsupported(e.to_string()))?;
        let published: Value = serde_json::from_slice(bytes).map_err(|e| unsupported(e.to_string()))?;
        manifest.check().map_err(|e| unsupported(e.to_string()))?;
        let reference = OfferRef { id: manifest.id.clone(), version: manifest.version.clone(), sha256: digest(&published)? };
        Ok(Self { reference, manifest, published })
    }

    pub(crate) fn published(&self) -> &Value {
        &self.published
    }

    /// The CA's did:web.
    pub fn ca(&self) -> &str {
        &self.manifest.ca
    }

    pub fn title(&self) -> &str {
        &self.manifest.title
    }

    /// Made for tests: its certificates say nothing about anyone.
    pub fn is_test(&self) -> bool {
        self.manifest.test
    }

    /// Whether the certificate shows a professional name instead of a legal one.
    pub fn is_professional(&self) -> bool {
        self.manifest.professional_name.is_some()
    }

    fn is_sponsor(&self) -> bool {
        self.manifest.certificate.kind == "sponsor"
    }

    /// Whether the CA takes new requests for it at `now`.
    pub fn is_open(&self, now: u64) -> bool {
        let (from, until) = (instant(&self.manifest.valid_from), instant(&self.manifest.valid_until));
        matches!((from, until), (Ok(from), Ok(until)) if from <= now as i64 && (now as i64) < until)
    }

    /// The photo ID it asks for, as the challenge has to name it in `page`. None when the CA makes a check of its own.
    pub(crate) fn document(&self) -> Option<&str> {
        self.manifest.document().map(|d| d.id.as_str())
    }

    /// What the person has to know before they enroll: what everyone will see, what only the CA sees, and what it keeps.
    pub fn public(&self) -> Value {
        let m = &self.manifest;
        let host = shown_host(&m.ca).unwrap_or_default();
        let mut public: Vec<String> = match (self.is_sponsor(), self.is_professional()) {
            (true, _) => vec![
                "Your professional name (such as a stage name or pen name), marked as one".into(),
                "The organization behind the certificate, and its registered identifier".into(),
            ],
            (false, true) => vec!["Your professional name (such as a stage name or pen name), marked as one".into()],
            (false, false) => vec!["Your given name and family name, as your ID has them".into()],
        };
        public.push(format!("This wallet's new key, that {host} issued the certificate, the kind of check it made, and the dates"));

        let mut private: Vec<String> = vec![];
        if let Some(document) = m.document() {
            let types: Vec<&str> = DOCUMENT_TYPES.iter().filter(|(t, _)| document.meta.document_types.iter().any(|d| d == t)).map(|(_, name)| *name).collect();
            let claims: Vec<&str> = CLAIMS.iter().filter(|(c, _, _)| document.claims.iter().any(|a| a.path[0] == *c)).map(|(_, name, _)| *name).collect();
            private.push(format!("Your ID ({}): {}", types.join(", "), claims.join(", ")));
            private.push(if m.presence.iter().any(|p| p == "face") {
                "That you are the person on the ID: by comparing your face with its photo, or by a person instead if you ask".into()
            } else {
                "That you are the person on the ID, which a person checks".into()
            });
        } else {
            private.push("What the CA needs for its own check of you and of the organization, which can be an ID or a membership card. The offer doesn't list it: see its rules".into());
        }
        if self.is_professional() {
            private.push("Your legal name, and what shows that the professional name is yours".into());
        }

        let mut notes = vec!["Everything in the certificate is in every file you sign with it. That can't be taken back.".to_string()];
        if self.is_professional() {
            notes.push("A professional name is not a legal name, and it doesn't make you anonymous: the CA knows who you are.".into());
        }
        if self.is_sponsor() {
            notes.push("The organization, and its lists of members, can lead to you too.".into());
        }
        json!({
            "id": m.id, "version": m.version, "sha256": self.reference.sha256, "ca_host": host,
            "test": m.test, "open": self.is_open(now_seconds()), "valid_until": m.valid_until,
            "title": m.title, "summary": m.summary,
            "professional": self.is_professional(), "sponsor": self.is_sponsor(),
            "public": public, "private": private, "kept": { "summary": m.records.summary, "url": m.records.url },
            "notes": notes, "max_days": m.certificate.max_days, "page": m.page,
            "practice_statement": m.practice_statement,
            "agreement": { "version": m.agreement.version, "url": m.agreement.url },
        })
    }
}

impl Manifest {
    fn document(&self) -> Option<&Document> {
        self.query.as_ref().and_then(|q| q.credentials.first())
    }

    /// The rules between its members, and that it is of a kind this wallet knows.
    fn check(&self) -> Result<()> {
        ensure(self.manifest == MANIFEST, "it is in another format")?;
        let Some(host) = did_web_host(&self.ca).ok() else { return refused("its CA has no did:web") };
        let links = [("practice statement", &self.practice_statement), ("agreement", &self.agreement.url), ("records", &self.records.url)];
        for (what, url) in links.into_iter().chain(self.evidence.iter().flat_map(|(_, e)| &e.issuers).map(|i| ("list of issuers", &i.source))) {
            checked_url(url, what)?;
        }
        let names = self.professional_name.iter().map(|n| ("rules for professional names", &n.source));
        for (what, url) in [("address", &self.id)].into_iter().chain(self.page.iter().map(|p| ("page", p))).chain(names) {
            ensure(on_host(url, &host), format!("its {what} is not on the CA's host"))?;
        }
        ensure(instant(&self.valid_from)? < instant(&self.valid_until)?, "it ends before it starts")?;

        let terms = &self.certificate;
        ensure(terms.eku.iter().any(|e| e == DOCUMENT_SIGNING), "its certificate is not for signing documents")?;
        ensure(!terms.eku.iter().any(|e| e == EMAIL_PROTECTION), "its certificate is for email, without an address")?;
        ensure(!terms.policies.is_empty(), "its certificate says nothing about how you were checked")?;
        ensure((1..=365).contains(&terms.max_days), "its certificate lasts too long")?;
        // Neither is ever asked for here
        let (Choice::Never | Choice::Optional, Choice::Never | Choice::Optional) = (terms.email, terms.did);
        if let Some(names) = &self.professional_name {
            let known = |m: &String| m == "confirmation" || m == "account";
            ensure(!names.methods.is_empty() && names.methods.iter().all(known), "how it checks a professional name")?;
        }
        match (self.proofing.as_str(), terms.kind.as_str()) {
            ("credentials", "individual") => self.check_individual(),
            ("ca-check", "sponsor") => self.check_sponsor(),
            (proofing, kind) => refused(format!("{proofing} for a certificate of type {kind}")),
        }
    }

    fn check_fields(&self, expected: &[(&str, Source)]) -> Result<()> {
        let fits = |(field, (kind, source)): (&Field, &(&str, Source))| field.kind == *kind && field.sources == std::slice::from_ref(source);
        ensure(self.fields.len() == expected.len() && self.fields.iter().zip(expected).all(fits), "what the certificate would say of you")
    }

    /// The CA's own check of a person and of the organization behind the certificate. It asks a wallet for nothing, so
    /// nothing may say that it does.
    fn check_sponsor(&self) -> Result<()> {
        let asks = self.page.is_some() || !self.presence.is_empty() || self.query.is_some() || !self.evidence.is_empty() || self.same_person.is_some();
        ensure(!asks, "it asks for credentials, but the CA makes its own check")?;
        ensure(self.professional_name.is_some(), "it doesn't say how it checks a professional name")?;
        self.check_fields(&[COMMON_NAME, PSEUDONYM, ORGANIZATION_NAME, ORGANIZATION_IDENTIFIER].map(|kind| (kind, Source { record: Some(true), ..Source::default() })))
    }

    /// One photo ID, checked on the CA's page.
    fn check_individual(&self) -> Result<()> {
        ensure(self.page.is_some(), "it has no page for the check")?;
        ensure(self.same_person.as_deref() == Some("holder-key"), "how it ties the check to this wallet")?;
        ensure(self.presence.iter().any(|p| p == "agent") && self.presence.iter().all(|p| p == "agent" || p == "face"), "how it checks that it is you")?;
        let [document] = self.query.as_ref().map_or(&[][..], |q| &q.credentials) else { return refused("it doesn't ask for one document") };
        ensure(document.format == PHOTO_ID, format!("it asks for a {}", document.format))?;
        let types = &document.meta.document_types;
        ensure(!types.is_empty() && types.iter().all(|t| DOCUMENT_TYPES.iter().any(|(known, _)| known == t)), "the documents it takes")?;
        let mut asked: Vec<&str> = vec![];
        for claim in &document.claims {
            let [name] = claim.path.as_slice() else { return refused("what it asks of your ID") };
            ensure(CLAIMS.iter().any(|(c, _, _)| c == name) && !asked.contains(&name.as_str()), format!("it asks for {name}"))?;
            ensure(claim.intent_to_retain == (name == "portrait").then_some(false), format!("whether it keeps the {name}"))?;
            asked.push(name);
        }
        for (name, _, needed) in CLAIMS {
            ensure(!needed || asked.contains(&name), format!("it doesn't ask for {name}"))?;
        }
        let [(about, evidence)] = self.evidence.as_slice() else { return refused("what it says of your ID") };
        let government = |i: &EvidenceIssuer| i.basis == "government" && !i.jurisdiction.is_empty();
        ensure(*about == document.id && evidence.kind == "identity", "what it says of your ID")?;
        ensure(!evidence.issuers.is_empty() && evidence.issuers.iter().all(government), "whose documents it takes")?;

        if self.professional_name.is_some() {
            // The legal name is in none of them
            return self.check_fields(&[COMMON_NAME, PSEUDONYM].map(|kind| (kind, Source { professional_name: Some(true), ..Source::default() })));
        }
        let id = |path, paths| Source { credential: Some(document.id.clone()), path, paths, ..Source::default() };
        let (given, family) = (vec!["given_name".to_string()], vec!["family_name".to_string()]);
        self.check_fields(&[
            (COMMON_NAME, id(None, Some(vec![given.clone(), family.clone()]))),
            (GIVEN_NAME, id(Some(given), None)),
            (SURNAME, id(Some(family), None)),
        ])
    }
}

/// Whether a URL (https, or http on this machine) is on `host`, as a did:web names it.
fn on_host(url: &str, host: &str) -> bool {
    checked_url(url, "address").is_ok_and(|u| authority(&u) == host && u.username().is_empty() && u.password().is_none())
}

/// The body of a `preview`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewBody {
    nonce: String,
    offer: OfferRef,
    certificate: Planned,
    agreement: AgreementRef,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgreementRef {
    version: String,
    sha256: String,
}

/// Every value of a certificate that says who the person is, what it is for and how long it lasts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Planned {
    #[serde(rename = "type")]
    pub kind: String,
    pub subject: Vec<Attribute>,
    pub san: Vec<AlternativeName>,
    pub eku: Vec<String>,
    pub policies: Vec<String>,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribute {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlternativeName {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// A certificate that the CA is ready to issue, and the agreement for it, as the person sees them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Preview {
    /// The message it came in, and until when it can be approved.
    pub message_id: String,
    pub expires: u64,
    pub nonce: String,
    /// `b64url(SHA-256(JCS(body)))`: what the approval signs.
    pub sha256: String,
    pub certificate: Planned,
    pub agreement_version: String,
    pub agreement: String,
    /// When the person approved exactly this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<u64>,
}

impl Preview {
    /// Check a preview's body and the agreement that came with it against the offer. The name comes from a check that only
    /// the CA made, so whether that is right is up to the person.
    pub(crate) fn read(offer: &Offer, message_id: &str, expires: u64, body: &Value, agreement: &str, now: u64) -> Result<Self> {
        let preview: PreviewBody = serde_json::from_value(body.clone()).map_err(|e| AgentError::Protocol(format!("the preview: {e}")))?;
        ensure(preview.offer == offer.reference, "the preview is for another offer")?;
        ensure(!preview.nonce.is_empty(), "the preview has no nonce")?;
        let agreed = &offer.manifest.agreement;
        let same = preview.agreement.version == agreed.version && preview.agreement.sha256 == agreed.sha256;
        ensure(same && b64url_encode(Sha256::digest(agreement)) == agreed.sha256, "the agreement is not the offer's")?;

        let planned = preview.certificate;
        let terms = &offer.manifest.certificate;
        ensure(planned.subject == expected_subject(offer, &planned)?, "the certificate would say something else than the offer")?;
        // Without an email or a DID, it repeats the subject
        ensure(matches!(planned.san.as_slice(), [n] if n.kind == "directoryName" && n.value.is_none()), "the certificate would have another alternative name than its subject")?;
        ensure(planned.kind == terms.kind && planned.eku == terms.eku && planned.policies == terms.policies, "the certificate would be of another kind than the offer's")?;
        let (from, until, now) = (instant(&planned.not_before)?, instant(&planned.not_after)?, now as i64);
        let longest = terms.max_days * DAY;
        let dates = from <= now + CLOCK_SKEW && now < until && until - from <= longest && until <= now + longest + CLOCK_SKEW;
        ensure(dates, "the certificate's dates are not the offer's")?;
        Ok(Self {
            message_id: message_id.into(),
            expires,
            nonce: preview.nonce,
            sha256: digest(body)?,
            certificate: planned,
            agreement_version: preview.agreement.version,
            agreement: agreement.into(),
            approved_at: None,
        })
    }

    /// For the app.
    pub fn public(&self) -> Value {
        let fields: Vec<Value> = self.certificate.fields().into_iter().map(|(name, value)| json!({ "name": name, "value": value })).collect();
        json!({
            "sha256": self.sha256, "expires": self.expires, "fields": fields, "approved_at": self.approved_at,
            "agreement": { "version": self.agreement_version, "text": self.agreement },
        })
    }
}

/// A certified name as people see it. A professional name is never shown as if it were a legal one.
pub(crate) fn shown_name(name: &str, professional: bool, organization: Option<&str>) -> String {
    let professional = if professional { " (professional name)" } else { "" };
    format!("{name}{professional}{}", organization.map(|o| format!(", {o}")).unwrap_or_default())
}

/// The subject that `planned` has to have, given its own names: a common name that is made of the others, each written
/// in the one way it can be.
fn expected_subject(offer: &Offer, planned: &Planned) -> Result<Vec<Attribute>> {
    let value = |kind: &str| normal(planned.value(kind).unwrap_or_default());
    let (common, rest) = if offer.is_professional() {
        let name = value(PSEUDONYM)?;
        let mut rest = vec![(PSEUDONYM, name.clone())];
        if offer.is_sponsor() {
            rest.extend([(ORGANIZATION_NAME, value(ORGANIZATION_NAME)?), (ORGANIZATION_IDENTIFIER, value(ORGANIZATION_IDENTIFIER)?)]);
        }
        (name, rest)
    } else {
        let (given, family) = (value(GIVEN_NAME)?, value(SURNAME)?);
        (format!("{given} {family}"), vec![(GIVEN_NAME, given), (SURNAME, family)])
    };
    ensure(common.chars().count() <= 64, "the name is too long for a certificate")?;
    Ok([(COMMON_NAME, common)].into_iter().chain(rest).map(|(kind, value)| Attribute { kind: kind.into(), value }).collect())
}

impl Planned {
    fn value(&self, kind: &str) -> Option<&str> {
        self.subject.iter().find(|a| a.kind == kind).map(|a| a.value.as_str())
    }

    /// Who it is for, in short.
    pub fn name(&self) -> String {
        shown_name(self.value(COMMON_NAME).unwrap_or_default(), self.value(PSEUDONYM).is_some(), self.value(ORGANIZATION_NAME))
    }

    /// What it says, field by field. All of it is public.
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let professional = self.value(PSEUDONYM).is_some();
        let mut fields: Vec<(&'static str, String)> = self
            .subject
            .iter()
            .map(|a| {
                let name = match a.kind.as_str() {
                    COMMON_NAME if professional => "Name (not a legal name)",
                    COMMON_NAME => "Name",
                    GIVEN_NAME => "Given name",
                    SURNAME => "Family name",
                    PSEUDONYM => "Professional name",
                    ORGANIZATION_NAME => "Organization",
                    ORGANIZATION_IDENTIFIER => "Organization identifier",
                    _ => "Other",
                };
                (name, a.value.clone())
            })
            .collect();
        let uses: Vec<&str> = self.eku.iter().map(|e| if e == DOCUMENT_SIGNING { "signing documents" } else { e }).collect();
        fields.extend([
            ("Alternative name", "the same names, no email address".into()),
            ("Type", if self.kind == "sponsor" { "a person, with an organization behind them".into() } else { "a person".to_string() }),
            ("For", uses.join(", ")),
            ("Policies", self.policies.join(", ")),
            ("Valid from", self.not_before.clone()),
            ("Valid until", self.not_after.clone()),
        ]);
        fields
    }

    /// Whether `leaf` is this certificate, with nothing missing, changed or added.
    pub(crate) fn check_leaf(&self, leaf: &Certificate) -> Result<()> {
        const KNOWN: [&str; 9] = ["2.5.29.14", "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.31", "2.5.29.32", "2.5.29.35", "2.5.29.37", "1.3.6.1.5.5.7.1.1"];
        let differs = |what: &str| format!("it is not the certificate you approved: {what}");
        let subject = leaf.subject_attributes().map_err(|e| AgentError::Protocol(e.to_string()))?;
        let approved: Vec<(String, String)> = self.subject.iter().map(|a| (a.kind.clone(), a.value.clone())).collect();
        ensure(subject == approved, differs(&format!("it is for {}", leaf.subject())))?;
        ensure(leaf.alternative_name_is_subject(), differs("it has another alternative name"))?;
        let sorted = |list: &[String]| {
            let mut list = list.to_vec();
            list.sort();
            list
        };
        ensure(sorted(&leaf.extended_key_usages()) == sorted(&self.eku), differs("it is for other uses"))?;
        ensure(sorted(&leaf.policies()) == sorted(&self.policies), differs("it has other policies"))?;
        let dates = (leaf.not_before() as i64, leaf.not_after() as i64);
        ensure(dates == (instant(&self.not_before)?, instant(&self.not_after)?), differs("it has other dates"))?;
        let extensions = sorted(&leaf.extensions());
        if let Some(added) = extensions.iter().find(|e| !KNOWN.contains(&e.as_str())) {
            return refused(differs(&format!("it has an extension {added}")));
        }
        ensure(extensions.windows(2).all(|pair| pair[0] != pair[1]), differs("it has an extension twice"))
    }
}

/// A name in the one way a certificate has it: Unicode NFC, with single spaces. Refuses what can't be seen, or changes how
/// the rest is read.
fn normal(text: &str) -> Result<String> {
    let text = icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(text);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    ensure(!text.is_empty(), "a name in the certificate is missing")?;
    ensure(!text.chars().any(|c| c.is_control() || invisible(c)), "a name in the certificate has characters that can't be seen")?;
    Ok(text)
}

fn invisible(c: char) -> bool {
    matches!(c as u32,
        0xAD | 0x34F | 0x61C | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F | 0x200B..=0x200F | 0x2028..=0x202E
        | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// What a CA offers.
#[derive(Clone, Debug)]
pub struct CaOffers {
    pub ca_host: String,
    pub offers: Vec<Offer>,
    /// Those this wallet can't take: where, and why.
    pub unsupported: Vec<(String, String)>,
}

impl CaOffers {
    /// For the app.
    pub fn public(&self) -> Value {
        let offers: Vec<Value> = self.offers.iter().map(Offer::public).collect();
        let unsupported: Vec<Value> = self.unsupported.iter().map(|(id, why)| json!({ "id": id, "why": why })).collect();
        json!({ "ca_host": self.ca_host, "offers": offers, "unsupported": unsupported })
    }
}

impl Agent {
    /// The offers of the CA on the host of `url`: its invitation, or any address of its site. The CA's DID document lists
    /// them, and all are fetched, so that the CA doesn't learn which one the person looks at.
    ///
    /// The host is only where to look. Who answers the invitation proves in the exchange that it is the offer's CA.
    pub async fn ca_offers(&self, url: &str) -> Result<CaOffers> {
        let host = authority(&checked_url(url.trim(), "CA's address")?);
        let did = format!("did:web:{}", host.replace(':', "%3A"));
        let document = self.web().users_did_web_document(&did).await?;
        let services = document["service"].as_array().into_iter().flatten().filter(|s| s["type"] == CA_SERVICE);
        let listed: Vec<&str> = services.filter_map(|s| s["serviceEndpoint"]["offers"].as_array()).flatten().filter_map(Value::as_str).collect();
        ensure(listed.len() <= MAX_OFFERS, format!("{host} has too many offers"))?;
        let mut found = CaOffers { ca_host: shown_host(&did).unwrap_or(host), offers: vec![], unsupported: vec![] };
        for id in listed {
            match self.fetch_offer(id, &did).await {
                Ok(offer) => found.offers.push(offer),
                Err(error) => found.unsupported.push((id.into(), error.to_string())),
            }
        }
        Ok(found)
    }

    /// The offer at its own address, as it is now.
    pub async fn ca_offer(&self, id: &str) -> Result<Offer> {
        let host = authority(&checked_url(id, "offer's address")?);
        self.fetch_offer(id, &format!("did:web:{}", host.replace(':', "%3A"))).await
    }

    async fn fetch_offer(&self, id: &str, ca: &str) -> Result<Offer> {
        ensure(did_web_host(ca).is_ok_and(|host| on_host(id, &host)), "the offer is not on the CA's host")?;
        let offer = Offer::parse(&self.web().get_users(id, "application/json", MAX_MANIFEST).await?)?;
        ensure(offer.reference.id == id, format!("the offer there is {}", offer.reference.id))?;
        ensure(offer.ca() == ca, format!("the offer is of {}", offer.ca()))?;
        Ok(offer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const TERMS: &str = "Terms";

    fn manifest(name: &str) -> Value {
        let text = match name {
            "person" => include_str!("../tests/fixtures/offers/verified-person.json"),
            "professional" => include_str!("../tests/fixtures/offers/professional-name.json"),
            _ => include_str!("../tests/fixtures/offers/autra-member.json"),
        };
        let mut manifest: Value = serde_json::from_str(text).unwrap();
        manifest["agreement"]["sha256"] = json!(b64url_encode(Sha256::digest(TERMS)));
        manifest
    }

    fn parse(value: &Value) -> Result<Offer> {
        Offer::parse(&serde_json::to_vec(value).unwrap())
    }

    /// A copy with a member set at a JSON pointer (made, if it isn't there), or removed.
    fn with(value: &Value, at: &str, new: Option<Value>) -> Value {
        let mut changed = value.clone();
        let (parent, last) = at.rsplit_once('/').unwrap();
        let parent = changed.pointer_mut(parent).unwrap();
        match (parent, new) {
            (Value::Array(list), Some(new)) if last == "-" => list.push(new),
            (Value::Array(list), Some(new)) => list[last.parse::<usize>().unwrap()] = new,
            (Value::Array(list), None) => drop(list.remove(last.parse().unwrap())),
            (parent, Some(new)) => parent[last] = new,
            (parent, None) => drop(parent.as_object_mut().unwrap().remove(last)),
        }
        assert_ne!(changed, *value, "{at}: the change does nothing");
        changed
    }

    #[test]
    fn what_an_offer_says_is_told() {
        let text = |name: &str, part: &str| parse(&manifest(name)).unwrap().public()[part].to_string();
        assert!(text("person", "public").contains("Your given name and family name"));
        assert!(text("person", "private").contains("passport, driving licence, identity card"));
        assert!(!text("person", "private").contains("date of birth"));
        for name in ["professional", "member"] {
            assert!(text(name, "public").contains("professional name") && !text(name, "public").contains("legal"));
            assert!(text(name, "private").contains("Your legal name"));
            assert!(text(name, "notes").contains("doesn't make you anonymous"));
        }
        assert!(text("member", "public").contains("organization"));
        assert_eq!(parse(&manifest("member")).unwrap().document(), None);
        let person = parse(&manifest("person")).unwrap();
        assert_eq!(person.document(), Some("photo-id"));
        assert!(person.is_test() && person.public()["test"] == true);
        assert!(person.is_open(NOW) && !person.is_open(4_000_000_000));
    }

    #[test]
    fn offers_that_this_wallet_does_not_know_are_refused() {
        let legal = json!([{ "credential": "photo-id", "path": ["family_name"] }]);
        let cases = [
            ("person", "/script", Some(json!("run()"))),
            ("person", "/practice_statement", None),
            ("person", "/practice_statement", Some(json!("javascript:alert(1)"))),
            ("person", "/manifest", Some(json!("https://cawg.io/protocols/cawg-cert-enroll/manifest/2.0"))),
            ("person", "/id", Some(json!("https://other.example/offers/person"))),
            ("person", "/page", Some(json!("https://ca.example.evil.example/person"))),
            ("person", "/page", Some(json!("https://ca.example@evil.example/person"))),
            ("person", "/page", None),
            ("person", "/ca", Some(json!("did:key:z6Mk"))),
            ("person", "/valid_until", Some(json!("2020-01-01T00:00:00Z"))),
            ("person", "/valid_until", Some(json!("2031-01-01"))),
            ("person", "/certificate/type", Some(json!("sponsor"))),
            ("person", "/certificate/eku/-", Some(json!(EMAIL_PROTECTION))),
            ("person", "/certificate/eku", Some(json!([]))),
            ("person", "/certificate/policies", Some(json!([]))),
            ("person", "/certificate/max_days", Some(json!(366))),
            ("person", "/certificate/email", Some(json!("required"))),
            ("person", "/presence", Some(json!(["face"]))),
            ("person", "/presence/-", Some(json!("fingerprint"))),
            ("person", "/same_person", None),
            ("person", "/proofing", Some(json!("ca-check"))),
            ("person", "/query/credential_sets", Some(json!([]))),
            ("person", "/query/credentials/0/format", Some(json!("mso_mdoc"))),
            ("person", "/query/credentials/0/meta/document_types/-", Some(json!("press-card"))),
            ("person", "/query/credentials/0/claims/-", Some(json!({ "path": ["address"] }))),
            ("person", "/query/credentials/0/claims/6/intent_to_retain", Some(json!(true))),
            ("person", "/query/credentials/0/claims/6", None),
            ("person", "/evidence/photo-id/kind", Some(json!("supplementary"))),
            ("person", "/evidence/photo-id/issuers/0/basis", Some(json!("audited"))),
            ("person", "/evidence/other", Some(json!({ "kind": "identity", "issuers": [] }))),
            ("person", "/fields/0/type", Some(json!("title"))),
            ("person", "/fields/2", None),
            ("person", "/fields/2/sources", Some(json!([{ "credential": "photo-id", "path": ["given_name"] }]))),
            // The name on the ID beside a professional one, or a professional one that nobody checks
            ("person", "/professional_name", Some(json!({ "methods": ["account"], "source": "https://ca.example/rules" }))),
            ("professional", "/professional_name", None),
            ("professional", "/professional_name/methods", Some(json!([]))),
            ("professional", "/professional_name/methods", Some(json!(["self-declared"]))),
            ("professional", "/professional_name/source", Some(json!("https://other.example/"))),
            ("professional", "/fields/0/sources", Some(legal.clone())),
            ("professional", "/fields/1/type", Some(json!("surname"))),
            ("professional", "/fields/-", Some(json!({ "type": "surname", "sources": legal }))),
            // A check of the CA's own that asks for something after all
            ("member", "/page", Some(json!("https://ca.example/person"))),
            ("member", "/presence", Some(json!(["agent"]))),
            ("member", "/evidence", Some(json!({ "photo-id": { "kind": "identity", "issuers": [] } }))),
            ("member", "/professional_name", None),
            ("member", "/certificate/type", Some(json!("individual"))),
            ("member", "/fields/3", None),
            ("member", "/fields/2/sources/0/record", Some(json!(false))),
        ];
        for (n, (name, at, new)) in cases.into_iter().enumerate() {
            assert!(parse(&with(&manifest(name), at, new)).is_err(), "{n}: {name} {at}");
        }
        // A member that comes twice
        let text = manifest("person").to_string();
        assert!(Offer::parse(text.replacen('{', r#"{"version":"0","#, 1).as_bytes()).is_err());
        assert!(Offer::parse(text.replacen(r#""evidence":{"#, r#""evidence":{"photo-id":{"kind":"identity","issuers":[]},"#, 1).as_bytes()).is_err());
        assert!(Offer::parse(&vec![b' '; MAX_MANIFEST + 1]).is_err());
    }

    fn preview(offer: &Offer, subject: &[(&str, &str)]) -> Value {
        let terms = &offer.manifest.certificate;
        json!({
            "nonce": "n",
            "offer": offer.reference,
            "certificate": {
                "type": terms.kind,
                "subject": subject.iter().map(|(kind, value)| json!({ "type": kind, "value": value })).collect::<Vec<_>>(),
                "san": [{ "type": "directoryName" }],
                "eku": terms.eku, "policies": terms.policies,
                "not_before": format_datetime(NOW as i64 - 300), "not_after": format_datetime(NOW as i64 + 100 * DAY),
            },
            "agreement": { "version": offer.manifest.agreement.version, "sha256": offer.manifest.agreement.sha256 },
        })
    }

    #[test]
    fn previews_that_differ_from_the_offer_are_refused() {
        let offer = parse(&manifest("person")).unwrap();
        let right = preview(&offer, &[(COMMON_NAME, "Zoë Specimen"), (GIVEN_NAME, "Zoë"), (SURNAME, "Specimen")]);
        let check = |body: &Value| Preview::read(&offer, "m", NOW + 60, body, TERMS, NOW);
        let read = check(&right).unwrap();
        assert_eq!((read.certificate.name().as_str(), read.approved_at), ("Zoë Specimen", None));
        assert_eq!(read.sha256, digest(&right).unwrap());
        assert!(Preview::read(&offer, "m", NOW + 60, &right, "Other terms", NOW).is_err());
        let cases = [
            ("/nonce", Some(json!(""))),
            ("/more", Some(json!(1))),
            ("/offer/sha256", Some(json!("x"))),
            ("/offer/version", Some(json!("0"))),
            ("/agreement/version", Some(json!("0"))),
            ("/agreement/sha256", Some(json!("x"))),
            ("/certificate/type", Some(json!("sponsor"))),
            ("/certificate/subject/0/value", Some(json!("Zoë Other"))),
            ("/certificate/subject/0/value", Some(json!("Zoe\u{308} Specimen"))),
            ("/certificate/subject/0/value", Some(json!("Zoë\u{202e} Specimen"))),
            ("/certificate/subject/1/value", Some(json!("Ann"))),
            ("/certificate/subject/2/value", Some(json!(""))),
            ("/certificate/subject/2", None),
            ("/certificate/subject/-", Some(json!({ "type": "title", "value": "Editor" }))),
            ("/certificate/san", Some(json!([]))),
            ("/certificate/san/-", Some(json!({ "type": "rfc822Name", "value": "a@b.example" }))),
            ("/certificate/san/0/value", Some(json!("CN=Other"))),
            ("/certificate/eku/-", Some(json!(EMAIL_PROTECTION))),
            ("/certificate/policies/1", None),
            ("/certificate/not_before", Some(json!(format_datetime(NOW as i64 + 120)))),
            ("/certificate/not_after", Some(json!(format_datetime(NOW as i64)))),
            ("/certificate/not_after", Some(json!(format_datetime(NOW as i64 + 366 * DAY)))),
            ("/certificate/not_after", Some(json!("2027-02-01T00:00:00+00:00"))),
        ];
        for (at, new) in cases {
            assert!(check(&with(&right, at, new)).is_err(), "{at}");
        }
        // It all fits together, but the names are not written as they should be, or can't be read
        for (given, family) in [("Zoe\u{308}", "Specimen"), ("Zoë ", "Specimen"), ("Zoë\u{200b}", "Specimen"), ("Zoë", &"n".repeat(61))] {
            let body = preview(&offer, &[(COMMON_NAME, &format!("{given} {family}")), (GIVEN_NAME, given), (SURNAME, family)]);
            assert!(check(&body).is_err(), "{given} {family}");
        }
    }

    #[test]
    fn a_professional_name_is_shown_as_one() {
        let offer = parse(&manifest("professional")).unwrap();
        let check = |offer: &Offer, subject: &[(&str, &str)]| Preview::read(offer, "m", NOW + 60, &preview(offer, subject), TERMS, NOW);
        let read = check(&offer, &[(COMMON_NAME, "Stella Sample"), (PSEUDONYM, "Stella Sample")]).unwrap();
        assert_eq!(read.certificate.name(), "Stella Sample (professional name)");
        assert_eq!(read.certificate.fields()[0].0, "Name (not a legal name)");
        assert!(check(&offer, &[(COMMON_NAME, "Zoë Specimen"), (PSEUDONYM, "Stella Sample")]).is_err());
        assert!(check(&offer, &[(COMMON_NAME, "Stella Sample")]).is_err());
        assert!(check(&offer, &[(COMMON_NAME, "Stella Sample"), (PSEUDONYM, "Stella Sample"), (SURNAME, "Specimen")]).is_err());

        let member = parse(&manifest("member")).unwrap();
        let subject = [(COMMON_NAME, "Jane Sterling"), (PSEUDONYM, "Jane Sterling"), (ORGANIZATION_NAME, "AUTRA"), (ORGANIZATION_IDENTIFIER, "NTRXU-TEST-AUTRA")];
        assert_eq!(check(&member, &subject).unwrap().certificate.name(), "Jane Sterling (professional name), AUTRA");
        assert!(check(&member, &subject[..3]).is_err() && check(&member, &subject[..2]).is_err());
    }
}
