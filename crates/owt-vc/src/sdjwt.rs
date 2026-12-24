//! SD-JWT VC (`dc+sd-jwt`, draft-ietf-oauth-sd-jwt-vc over RFC 9901 SD-JWT).
//!
//! An SD-JWT is `<issuer-signed JWT>~<disclosure>~…~[<KB-JWT>]`. The JWT holds digests (`_sd`, and `{"...": digest}`
//! in arrays) of the disclosures; a holder reveals a claim by sending its disclosure. Here: verifying what an issuer
//! sends ([`SdJwt::verify`]), presenting a selection of its claims with a Key Binding JWT ([`VerifiedSdJwt::present`]),
//! and issuing ([`prepare`], and [`issue`] with a key at hand).

use std::collections::HashMap;

use owt_didcomm::did::key::did_key;
use owt_didcomm::did::{did_of, same_did, DidResolver};
use owt_didcomm::encoding::{b64url_decode, b64url_encode};
use owt_didcomm::jws::Jwt;
use owt_didcomm::message::now_seconds;
use owt_didcomm::{Ed25519KeyPair, PublicKey, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{invalid, malformed, Error, Result};
use crate::path::{is_prefix, ClaimPath, PathElement};
use crate::signing::{self, Unsigned};
use crate::x509::{verify_chain, Certificate};

pub const TYP: &str = "dc+sd-jwt";
pub const KB_TYP: &str = "kb+jwt";
/// How far issuer and holder clocks may disagree.
const CLOCK_SKEW: u64 = 60;

/// The certificate chain of a JOSE header's `x5c` (base64 DER, leaf first).
pub fn x5c_chain(header: &Map<String, Value>) -> Result<Vec<Certificate>> {
    let entries = header.get("x5c").and_then(Value::as_array).filter(|a| !a.is_empty()).ok_or_else(|| malformed("x5c is not a list of certificates"))?;
    entries.iter().map(|e| e.as_str().ok_or_else(|| malformed("an x5c entry is not a string")).and_then(Certificate::from_base64)).collect()
}

/// The host of an http(s) URL.
fn url_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    Some(host.split(':').next().unwrap_or(host)).filter(|h| !h.is_empty())
}

pub(crate) fn sha256_b64url(data: &[u8]) -> String {
    b64url_encode(Sha256::digest(data))
}

/// One disclosure: `[salt, name, value]` for an object property, `[salt, value]` for an array element.
#[derive(Clone, Debug, PartialEq)]
pub struct Disclosure {
    pub encoded: String,
    pub name: Option<String>,
    pub value: Value,
}

impl Disclosure {
    pub fn parse(encoded: &str) -> Result<Self> {
        let array: Vec<Value> = serde_json::from_slice(&b64url_decode(encoded).map_err(|_| malformed("disclosure is not base64url"))?)
            .map_err(|_| malformed("disclosure is not a JSON array"))?;
        let (salt, name, value) = match array.as_slice() {
            [salt, Value::String(name), value] => (salt, Some(name.clone()), value.clone()),
            [salt, value] => (salt, None, value.clone()),
            _ => return Err(malformed("a disclosure has 2 or 3 elements")),
        };
        if !salt.is_string() {
            return Err(malformed("disclosure salt is not a string"));
        }
        if matches!(name.as_deref(), Some("_sd" | "...")) {
            return Err(malformed("a disclosure cannot name '_sd' or '...'"));
        }
        Ok(Self { encoded: encoded.to_string(), name, value })
    }

    fn new(name: Option<&str>, value: Value) -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let salt = b64url_encode(salt);
        let array = match name {
            Some(name) => json!([salt, name, value]),
            None => json!([salt, value]),
        };
        Self { encoded: b64url_encode(serde_json::to_vec(&array).unwrap()), name: name.map(str::to_string), value }
    }

    /// The digest that stands for this disclosure in the JWT (SHA-256).
    pub fn digest(&self) -> String {
        sha256_b64url(self.encoded.as_bytes())
    }
}

/// An SD-JWT as received, before verification.
#[derive(Clone, Debug)]
pub struct SdJwt {
    pub jwt_compact: String,
    pub jwt: Jwt,
    pub disclosures: Vec<Disclosure>,
    pub kb_jwt: Option<String>,
}

/// A verified SD-JWT VC, with its claims as disclosed and where each disclosure goes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedSdJwt {
    /// The issuer-signed JWT with every disclosure, without a KB-JWT: `jwt~d1~…~`.
    pub compact: String,
    pub vct: String,
    pub iss: String,
    /// The issuer's key: a DID URL, or `x5c:<certificate SHA-256>` for an issuer named by its X.509 certificate.
    pub issuer_kid: String,
    /// An X.509 issuer's certificate chain (`x5c`, base64 DER, leaf first); empty for a DID issuer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuer_x5c: Vec<String>,
    /// The claims with every disclosure applied (no `_sd`, `_sd_alg`), and without an `iss` that nothing proves.
    pub claims: Map<String, Value>,
    /// For each disclosure, in order, the path of the claim it discloses.
    pub disclosure_paths: Vec<ClaimPath>,
}

/// A Key Binding JWT's audience, nonce and signing key: the holder key named in the credential's `cnf`.
pub struct KeyBinding<'a> {
    pub audience: &'a str,
    pub nonce: &'a str,
    /// The holder key (Ed25519 or P-256), as the credential's `cnf` names it.
    pub key: &'a SigningKey,
    /// The algorithms the verifier takes (`kb-jwt_alg_values`), for the name it knows the key's by. Empty: it doesn't say.
    pub algs: &'a [String],
    /// The transaction data the holder agrees to, each as the verifier sent it (see [`crate::transaction`]).
    pub transactions: &'a [String],
}

impl SdJwt {
    pub fn parse(compact: &str) -> Result<Self> {
        let parts: Vec<&str> = compact.split('~').collect();
        if parts.len() < 2 {
            return Err(malformed("an SD-JWT has at least one '~'"));
        }
        let jwt_compact = parts[0].to_string();
        let jwt = Jwt::parse(&jwt_compact)?;
        let last = parts[parts.len() - 1];
        let kb_jwt = (!last.is_empty()).then(|| last.to_string());
        let disclosures = parts[1..parts.len() - 1]
            .iter()
            .map(|d| if d.is_empty() { Err(malformed("empty disclosure")) } else { Disclosure::parse(d) })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { jwt_compact, jwt, disclosures, kb_jwt })
    }

    /// `jwt~d1~…~`: the SD-JWT without its KB-JWT.
    pub fn without_kb(&self) -> String {
        let mut out = format!("{}~", self.jwt_compact);
        for d in &self.disclosures {
            out.push_str(&d.encoded);
            out.push('~');
        }
        out
    }

    /// Verify an SD-JWT VC from a DID issuer: see [`Self::verify_with`].
    pub fn verify(&self, resolver: &dyn DidResolver) -> Result<VerifiedSdJwt> {
        self.verify_with(resolver, &[], now_seconds())
    }

    /// Verify an SD-JWT VC as issued, at `now`: its `typ`, the issuer's signature, validity times, and that every
    /// disclosure belongs to it. The issuer signs with a key of its DID that may sign credentials (assertionMethod),
    /// or with an X.509 certificate (`x5c`) whose chain leads to one of `issuer_anchors`. The issuer is then the subject
    /// of that certificate: an `iss` URL counts only if the certificate names it too (a URI, or a DNS name of its host,
    /// in its Subject Alternative Name), as anyone with a certificate by that CA can write any `iss`.
    pub fn verify_with(&self, resolver: &dyn DidResolver, issuer_anchors: &[Certificate], now: u64) -> Result<VerifiedSdJwt> {
        let header = &self.jwt.header;
        let typ = header.get("typ").and_then(Value::as_str);
        if typ != Some(TYP) && typ != Some("vc+sd-jwt") {
            return Err(invalid(format!("SD-JWT VC typ {typ:?}, expected '{TYP}'")));
        }
        let (iss, kid, issuer_x5c) = if header.contains_key("x5c") {
            let chain = x5c_chain(header)?;
            verify_chain(&chain, issuer_anchors, now)?;
            let leaf = &chain[0];
            if !leaf.may_sign() {
                return Err(invalid(format!("the certificate of {} may not sign", leaf.subject())));
            }
            let iss = match self.jwt.claim("iss") {
                Some(iss) if iss.starts_with("did:") => return Err(invalid("an issuer named by a DID signed with an X.509 certificate")),
                Some(iss) if leaf.uris().iter().any(|u| u == iss) || url_host(iss).is_some_and(|host| leaf.dns_names().iter().any(|d| d.eq_ignore_ascii_case(host))) => {
                    iss.to_string()
                }
                // By a name that nobody takes for a URL or DID
                _ => leaf.common_name().filter(|name| !name.contains(':')).unwrap_or_else(|| leaf.subject()),
            };
            self.jwt.verify(&leaf.public_key()?)?;
            (iss, format!("x5c:{}", leaf.sha256()), chain.iter().map(Certificate::to_base64).collect())
        } else {
            let iss = self.jwt.claim("iss").ok_or_else(|| invalid("no 'iss'"))?.to_string();
            if !iss.starts_with("did:") {
                return Err(Error::Unsupported(format!("issuer '{iss}': a DID, or an X.509 certificate (x5c)")));
            }
            let kid = self.jwt.kid().ok_or_else(|| invalid("no 'kid' in the header"))?;
            let kid = if kid.starts_with('#') { format!("{iss}{kid}") } else { kid.to_string() };
            if !same_did(did_of(&kid), &iss) {
                return Err(invalid(format!("the key {kid} is not of the issuer {iss}")));
            }
            let doc = resolver.resolve(&iss)?;
            let key = doc.assertion_key(&kid).ok_or_else(|| invalid(format!("{kid} is not a key the issuer signs credentials with")))?;
            self.jwt.verify(&key.key)?;
            (iss, kid, Vec::new())
        };

        let vct = self.jwt.claim("vct").ok_or_else(|| invalid("no 'vct'"))?.to_string();
        if let Some(exp) = self.jwt.claims.get("exp").and_then(Value::as_u64) {
            if exp + CLOCK_SKEW < now {
                return Err(invalid("the credential has expired"));
            }
        }
        if let Some(nbf) = self.jwt.claims.get("nbf").and_then(Value::as_u64) {
            if nbf > now + CLOCK_SKEW {
                return Err(invalid("the credential is not valid yet"));
            }
        }
        let (mut claims, disclosure_paths) = self.process()?;
        if claims.get("iss").is_some_and(|claimed| *claimed != iss) {
            claims.shift_remove("iss");
        }
        Ok(VerifiedSdJwt { compact: self.without_kb(), vct, iss, issuer_kid: kid, issuer_x5c, claims, disclosure_paths })
    }

    /// Apply the disclosures to the JWT's claims.
    fn process(&self) -> Result<(Map<String, Value>, Vec<ClaimPath>)> {
        match self.jwt.claims.get("_sd_alg").and_then(Value::as_str) {
            None | Some("sha-256") => {}
            Some(other) => return Err(Error::Unsupported(format!("_sd_alg '{other}'"))),
        }
        let mut by_digest = HashMap::new();
        for (index, disclosure) in self.disclosures.iter().enumerate() {
            if by_digest.insert(disclosure.digest(), index).is_some() {
                return Err(invalid("the same disclosure twice"));
            }
        }
        let mut state = Expansion { disclosures: &self.disclosures, by_digest, paths: vec![None; self.disclosures.len()] };
        let mut claims = self.jwt.claims.clone();
        claims.remove("_sd_alg");
        let Value::Object(claims) = state.expand(&Value::Object(claims), &mut Vec::new())? else { unreachable!() };
        let paths = state
            .paths
            .into_iter()
            .map(|p| p.ok_or_else(|| invalid("a disclosure that the credential does not refer to")))
            .collect::<Result<Vec<_>>>()?;
        Ok((claims, paths))
    }
}

struct Expansion<'a> {
    disclosures: &'a [Disclosure],
    by_digest: HashMap<String, usize>,
    paths: Vec<Option<ClaimPath>>,
}

impl Expansion<'_> {
    /// Take the disclosure with `digest`, if it is one: each may be used once. Unknown digests are decoys.
    fn take(&mut self, digest: &Value) -> Result<Option<usize>> {
        let digest = digest.as_str().ok_or_else(|| malformed("a digest is not a string"))?;
        match self.by_digest.get(digest) {
            Some(&index) if self.paths[index].is_some() => Err(invalid("a digest appears twice")),
            Some(&index) => Ok(Some(index)),
            None => Ok(None),
        }
    }

    fn expand(&mut self, value: &Value, at: &mut ClaimPath) -> Result<Value> {
        match value {
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, child) in map {
                    if key == "_sd" {
                        continue;
                    }
                    at.push(PathElement::Key(key.clone()));
                    let expanded = self.expand(child, at)?;
                    at.pop();
                    out.insert(key.clone(), expanded);
                }
                for digest in map.get("_sd").map(|sd| sd.as_array().ok_or_else(|| malformed("'_sd' is not an array"))).transpose()?.into_iter().flatten() {
                    let Some(index) = self.take(digest)? else { continue };
                    let disclosure = &self.disclosures[index];
                    let name = disclosure.name.clone().ok_or_else(|| invalid("an array element disclosure in '_sd'"))?;
                    if out.contains_key(&name) {
                        return Err(invalid(format!("claim '{name}' is both plain and disclosed")));
                    }
                    at.push(PathElement::Key(name.clone()));
                    self.paths[index] = Some(at.clone());
                    let expanded = self.expand(&disclosure.value, at)?;
                    at.pop();
                    out.insert(name, expanded);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => {
                let mut out = Vec::new();
                for item in items {
                    let digest = item.as_object().filter(|o| o.len() == 1).and_then(|o| o.get("..."));
                    let (index, element) = match digest {
                        Some(digest) => match self.take(digest)? {
                            Some(index) => {
                                let disclosure = &self.disclosures[index];
                                if disclosure.name.is_some() {
                                    return Err(invalid("a property disclosure in an array"));
                                }
                                (Some(index), disclosure.value.clone())
                            }
                            None => continue, // a decoy
                        },
                        None => (None, item.clone()),
                    };
                    at.push(PathElement::Index(out.len()));
                    if let Some(index) = index {
                        self.paths[index] = Some(at.clone());
                    }
                    let expanded = self.expand(&element, at)?;
                    at.pop();
                    out.push(expanded);
                }
                Ok(Value::Array(out))
            }
            other => Ok(other.clone()),
        }
    }
}

impl VerifiedSdJwt {
    /// An X.509 issuer's certificate chain, leaf first (empty for a DID issuer).
    pub fn issuer_chain(&self) -> Result<Vec<Certificate>> {
        self.issuer_x5c.iter().map(|c| Certificate::from_base64(c)).collect()
    }

    /// The disclosures needed to reveal the claims at `paths` (concrete paths into [`Self::claims`]): those of each
    /// claim, of the claims that hold it, and of the claims within it.
    pub fn disclosures_for(&self, paths: &[ClaimPath]) -> Vec<usize> {
        (0..self.disclosure_paths.len())
            .filter(|&i| {
                let dp = &self.disclosure_paths[i];
                paths.iter().any(|p| is_prefix(dp, p) || is_prefix(p, dp))
            })
            .collect()
    }

    /// A presentation revealing the claims at `paths` and nothing else that is selectively disclosable, with a
    /// Key Binding JWT when `key_binding` is given.
    pub fn present(&self, paths: &[ClaimPath], key_binding: Option<KeyBinding<'_>>) -> Result<String> {
        match key_binding {
            Some(KeyBinding { audience, nonce, key, algs, transactions }) => {
                Ok(self.prepare_presentation(paths, audience, nonce, key.alg_among(algs), transactions)?.sign(key))
            }
            None => self.disclosing(paths),
        }
    }

    /// [`Self::present`] with a Key Binding JWT, for a holder key that isn't here: `alg` is its algorithm, as the verifier
    /// names it.
    pub fn prepare_presentation(&self, paths: &[ClaimPath], audience: &str, nonce: &str, alg: &str, transactions: &[String]) -> Result<Unsigned<String>> {
        let shown = self.disclosing(paths)?;
        let header = Map::from_iter([("typ".to_string(), json!(KB_TYP))]);
        let mut payload = crate::transaction::claims(transactions);
        payload.extend([("iat", json!(now_seconds())), ("aud", json!(audience)), ("nonce", json!(nonce)), ("sd_hash", json!(sha256_b64url(shown.as_bytes())))].map(|(k, v)| (k.to_string(), v)));
        Ok(crate::signing::jwt(&header, &Value::Object(payload), alg)?.map(move |jwt| shown + &jwt))
    }

    /// The credential with only these disclosures, and no Key Binding JWT.
    fn disclosing(&self, paths: &[ClaimPath]) -> Result<String> {
        let sd_jwt = SdJwt::parse(&self.compact)?;
        let keep = self.disclosures_for(paths);
        let mut out = format!("{}~", sd_jwt.jwt_compact);
        for index in keep {
            out.push_str(&sd_jwt.disclosures[index].encoded);
            out.push('~');
        }
        Ok(out)
    }

    /// The `cnf` claim: the holder key the credential is bound to.
    pub fn cnf(&self) -> Option<&Map<String, Value>> {
        self.claims.get("cnf").and_then(Value::as_object)
    }
}

/// Verify the Key Binding JWT of a presentation against the holder key and the expected audience and nonce.
pub fn verify_key_binding(presentation: &str, holder: &PublicKey, audience: &str, nonce: &str) -> Result<()> {
    let sd_jwt = SdJwt::parse(presentation)?;
    let kb = Jwt::parse(sd_jwt.kb_jwt.as_deref().ok_or_else(|| invalid("no Key Binding JWT"))?)?;
    if kb.header.get("typ").and_then(Value::as_str) != Some(KB_TYP) {
        return Err(invalid("KB-JWT typ"));
    }
    kb.verify(holder)?;
    if kb.claim("aud") != Some(audience) || kb.claim("nonce") != Some(nonce) {
        return Err(invalid("KB-JWT audience or nonce"));
    }
    if kb.claim("sd_hash") != Some(sha256_b64url(sd_jwt.without_kb().as_bytes()).as_str()) {
        return Err(invalid("KB-JWT sd_hash"));
    }
    Ok(())
}

/// Claims an issuer must not make selectively disclosable (SD-JWT VC, 2.2.2.2): a holder could hide them.
pub const ALWAYS_DISCLOSED: &[&str] = &["iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "status"];

/// What a Key Binding JWT must be made for.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedBinding<'a> {
    pub audience: &'a str,
    pub nonce: &'a str,
    /// When the nonce was given out: no answer to it is older.
    pub since: u64,
    /// Whether to refuse a presentation without a Key Binding JWT.
    pub required: bool,
}

/// Verify an SD-JWT VC as a holder presents it: the credential (see [`SdJwt::verify_with`]), and the Key Binding JWT by
/// the key its `cnf` names (a JWK, or a DID URL). Returns the holder too, as a DID (a did:key for a JWK), unless there
/// is no Key Binding JWT and none is required.
pub fn verify_presentation(
    presentation: &str,
    resolver: &dyn DidResolver,
    issuer_anchors: &[Certificate],
    expected: &ExpectedBinding<'_>,
    now: u64,
) -> Result<(VerifiedSdJwt, Option<String>)> {
    let sd_jwt = SdJwt::parse(presentation)?;
    let credential = sd_jwt.verify_with(resolver, issuer_anchors, now)?;
    let hidden = |path: &ClaimPath| matches!(path.first(), Some(PathElement::Key(k)) if ALWAYS_DISCLOSED.contains(&k.as_str()));
    if let Some(path) = credential.disclosure_paths.iter().find(|p| hidden(p)) {
        return Err(invalid(format!("the issuer lets the holder hide {path:?}")));
    }
    let Some(kb_jwt) = &sd_jwt.kb_jwt else {
        return if expected.required { Err(invalid("no Key Binding JWT")) } else { Ok((credential, None)) };
    };
    let cnf = credential.cnf().ok_or_else(|| invalid("a Key Binding JWT, but the credential is bound to no key"))?;
    let (holder, key) = match (cnf.get("jwk"), cnf.get("kid").and_then(Value::as_str)) {
        (Some(jwk), _) => {
            let key = PublicKey::from_jwk(jwk)?;
            (did_key(&key), key)
        }
        (None, Some(kid)) if kid.starts_with("did:") => {
            let doc = resolver.resolve(did_of(kid))?;
            let key = doc.authentication_key(kid).ok_or_else(|| invalid(format!("{kid} is not a key its DID authenticates with")))?;
            (did_of(kid).to_string(), key.key.clone())
        }
        _ => return Err(Error::Unsupported("a cnf without a jwk or a DID URL as kid".into())),
    };
    verify_key_binding(presentation, &key, expected.audience, expected.nonce)?;
    let issued = Jwt::parse(kb_jwt)?.claims.get("iat").and_then(Value::as_u64).ok_or_else(|| invalid("KB-JWT without iat"))?;
    if issued + CLOCK_SKEW < expected.since || issued > now + CLOCK_SKEW {
        return Err(invalid("KB-JWT iat is not from this session"));
    }
    Ok((credential, Some(holder)))
}

/// Issue an SD-JWT VC: `claims` (with `iss` and `vct`) signed with `key` (`kid`), the claims at `sd` selectively
/// disclosable (concrete paths; nested ones too), bound to the holder `cnf` when given.
pub fn issue(claims: &Map<String, Value>, sd: &[ClaimPath], kid: &str, key: &Ed25519KeyPair, cnf: Option<Value>) -> Result<String> {
    let header = Map::from_iter([("kid".to_string(), json!(kid))]);
    Ok(prepare(claims, sd, &header, "EdDSA", cnf)?.sign(&key.clone().into()))
}

/// As [`issue`], for a key that may be elsewhere, that signs with `alg`. `header` says whose it is: `kid`, or `x5c`.
pub fn prepare(claims: &Map<String, Value>, sd: &[ClaimPath], header: &Map<String, Value>, alg: &str, cnf: Option<Value>) -> Result<Unsigned<String>> {
    let mut disclosures = Vec::new();
    let Value::Object(mut payload) = conceal(&Value::Object(claims.clone()), &mut Vec::new(), sd, &mut disclosures) else { unreachable!() };
    if let Some(cnf) = cnf {
        payload.insert("cnf".into(), cnf);
    }
    payload.insert("_sd_alg".into(), json!("sha-256"));
    let mut header = header.clone();
    header.insert("typ".into(), json!(TYP));
    Ok(signing::jwt(&header, &Value::Object(payload), alg)?.map(move |jwt| {
        let mut out = format!("{jwt}~");
        for d in disclosures {
            out.push_str(&d.encoded);
            out.push('~');
        }
        out
    }))
}

fn conceal(value: &Value, at: &mut ClaimPath, sd: &[ClaimPath], disclosures: &mut Vec<Disclosure>) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            let mut digests = Vec::new();
            for (key, child) in map {
                at.push(PathElement::Key(key.clone()));
                let concealed = conceal(child, at, sd, disclosures);
                if sd.contains(at) {
                    let d = Disclosure::new(Some(key), concealed);
                    digests.push(d.digest());
                    disclosures.push(d);
                } else {
                    out.insert(key.clone(), concealed);
                }
                at.pop();
            }
            if !digests.is_empty() {
                digests.sort();
                out.insert("_sd".into(), json!(digests));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    at.push(PathElement::Index(index));
                    let concealed = conceal(item, at, sd, disclosures);
                    let out = if sd.contains(at) {
                        let d = Disclosure::new(None, concealed);
                        let digest = json!({ "...": d.digest() });
                        disclosures.push(d);
                        digest
                    } else {
                        concealed
                    };
                    at.pop();
                    out
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use owt_didcomm::did::key::{did_key, did_key_url};
    use owt_didcomm::LocalResolver;

    fn path(v: Value) -> ClaimPath {
        serde_json::from_value(v).unwrap()
    }

    fn issued() -> (String, SigningKey) {
        issued_to(Ed25519KeyPair::generate().into())
    }

    fn issued_to(holder: SigningKey) -> (String, SigningKey) {
        let issuer = Ed25519KeyPair::generate();
        let claims = json!({
            "iss": did_key(&issuer.public()),
            "vct": "https://example.org/identity",
            "iat": now_seconds(),
            "given_name": "Ann",
            "family_name": "Lee",
            "address": { "street": "1 Main St", "locality": "Springfield" },
            "nationalities": ["NZ", "AU"],
        });
        let sd = [path(json!(["given_name"])), path(json!(["family_name"])), path(json!(["address"])), path(json!(["address", "street"])), path(json!(["nationalities", 1]))];
        let cnf = json!({ "kid": did_key_url(&holder.public()) });
        (issue(claims.as_object().unwrap(), &sd, &did_key_url(&issuer.public()), &issuer, Some(cnf)).unwrap(), holder)
    }

    #[test]
    fn verifies_and_discloses_everything() {
        let (compact, _) = issued();
        let vc = SdJwt::parse(&compact).unwrap().verify(&LocalResolver).unwrap();
        assert_eq!(vc.claims["given_name"], "Ann");
        assert_eq!(vc.claims["address"], json!({ "locality": "Springfield", "street": "1 Main St" }));
        assert_eq!(vc.claims["nationalities"], json!(["NZ", "AU"]));
        assert!(!vc.claims.contains_key("_sd") && !vc.claims.contains_key("_sd_alg"));
        assert_eq!(vc.disclosure_paths.len(), 5);
        assert!(vc.disclosure_paths.contains(&path(json!(["address", "street"]))));
        assert!(vc.disclosure_paths.contains(&path(json!(["nationalities", 1]))));
    }

    #[test]
    fn presents_a_selection_with_key_binding() {
        let (compact, holder) = issued();
        let vc = SdJwt::parse(&compact).unwrap().verify(&LocalResolver).unwrap();
        let kb = KeyBinding { audience: "didcomm:did:example:verifier", nonce: "n-1", key: &holder, algs: &[], transactions: &[] };
        let presentation = vc.present(&[path(json!(["given_name"])), path(json!(["address", "street"]))], Some(kb)).unwrap();
        verify_key_binding(&presentation, &holder.public(), "didcomm:did:example:verifier", "n-1").unwrap();
        // Under the name the verifier knows the algorithm by
        for (listed, alg) in [(&["Ed25519", "ES256"][..], "Ed25519"), (&["EdDSA", "Ed25519"], "Ed25519"), (&["EdDSA"], "EdDSA"), (&["ES256"], "EdDSA")] {
            let algs: Vec<String> = listed.iter().map(ToString::to_string).collect();
            let kb = KeyBinding { audience: "didcomm:did:example:verifier", nonce: "n-1", key: &holder, algs: &algs, transactions: &[] };
            let presentation = vc.present(&[], Some(kb)).unwrap();
            assert_eq!(Jwt::parse(presentation.rsplit('~').next().unwrap()).unwrap().header["alg"], alg);
            verify_key_binding(&presentation, &holder.public(), "didcomm:did:example:verifier", "n-1").unwrap();
        }
        assert!(verify_key_binding(&presentation, &holder.public(), "didcomm:did:example:verifier", "other").is_err());

        // What a verifier sees: the chosen claims, the object holding one of them, nothing else selective
        let seen = SdJwt::parse(&presentation).unwrap().verify(&LocalResolver).unwrap();
        assert_eq!(seen.claims["given_name"], "Ann");
        assert_eq!(seen.claims["address"], json!({ "locality": "Springfield", "street": "1 Main St" }));
        assert!(!seen.claims.contains_key("family_name"));
        assert_eq!(seen.claims["nationalities"], json!(["NZ"]));
    }

    #[test]
    fn a_verifier_checks_holder_audience_nonce_and_time() {
        let now = now_seconds();
        let expected = ExpectedBinding { audience: "didcomm:did:example:verifier", nonce: "n-1", since: now, required: true };
        let check = |presentation: &str, expected: ExpectedBinding, now: u64| verify_presentation(presentation, &LocalResolver, &[], &expected, now);
        for holder in [SigningKey::from(Ed25519KeyPair::generate()), owt_didcomm::P256KeyPair::generate().into()] {
            let did = did_key(&holder.public());
            let (compact, holder) = issued_to(holder);
            let vc = SdJwt::parse(&compact).unwrap().verify(&LocalResolver).unwrap();
            let presentation = vc.present(&[path(json!(["given_name"]))], Some(KeyBinding { audience: expected.audience, nonce: "n-1", key: &holder, algs: &[], transactions: &[] })).unwrap();
            let (seen, by) = check(&presentation, expected, now).unwrap();
            assert_eq!(by.as_deref(), Some(did.as_str()));
            assert!(seen.claims.contains_key("given_name") && !seen.claims.contains_key("family_name"));
            assert!(check(&presentation, ExpectedBinding { nonce: "n-2", ..expected }, now).is_err(), "replayed to another session");
            assert!(check(&presentation, ExpectedBinding { audience: "didcomm:did:example:other", ..expected }, now).is_err(), "for another verifier");
            assert!(check(&presentation, ExpectedBinding { since: now + 1000, ..expected }, now + 1000).is_err(), "made before we asked");
            assert!(check(&presentation, expected, now - 1000).is_err(), "made in the future");
            let thief = vc.present(&[], Some(KeyBinding { audience: expected.audience, nonce: "n-1", key: &Ed25519KeyPair::generate().into(), algs: &[], transactions: &[] })).unwrap();
            assert!(check(&thief, expected, now).is_err(), "signed by another key");
            // Another selection than the one signed for
            let (_, kb) = presentation.rsplit_once('~').unwrap();
            assert!(check(&format!("{compact}{kb}"), expected, now).is_err(), "disclosures added");
            let bare = vc.present(&[], None).unwrap();
            assert!(check(&bare, expected, now).is_err(), "no key binding");
            assert_eq!(check(&bare, ExpectedBinding { required: false, ..expected }, now).unwrap().1, None);
        }
    }

    #[test]
    fn claims_a_holder_must_not_hide() {
        let issuer = Ed25519KeyPair::generate();
        let kid = owt_didcomm::did::key::did_key_url(&issuer.public());
        let claims = json!({ "iss": did_key(&issuer.public()), "vct": "v", "exp": 1, "given_name": "Ann" });
        let compact = issue(claims.as_object().unwrap(), &[path(json!(["exp"]))], &kid, &issuer, None).unwrap();
        let expected = ExpectedBinding { audience: "", nonce: "", since: 0, required: false };
        let refused = verify_presentation(&compact, &LocalResolver, &[], &expected, now_seconds()).unwrap_err();
        assert!(refused.to_string().contains("hide"), "{refused}");
    }

    #[test]
    fn key_binding_with_a_p256_holder() {
        let (compact, holder) = issued_to(owt_didcomm::P256KeyPair::generate().into());
        let vc = SdJwt::parse(&compact).unwrap().verify(&LocalResolver).unwrap();
        let kb = KeyBinding { audience: "x509_san_dns:verifier.example", nonce: "n-2", key: &holder, algs: &[], transactions: &[] };
        let presentation = vc.present(&[path(json!(["given_name"]))], Some(kb)).unwrap();
        let kb_jwt = presentation.rsplit('~').next().unwrap();
        assert_eq!(Jwt::parse(kb_jwt).unwrap().header["alg"], "ES256");
        verify_key_binding(&presentation, &holder.public(), "x509_san_dns:verifier.example", "n-2").unwrap();
    }

    #[test]
    fn rejects_tampering() {
        let (compact, _) = issued();
        // A disclosure the issuer did not sign
        let forged = Disclosure::new(Some("age"), json!(21));
        let with_forged = format!("{compact}{}~", forged.encoded);
        assert!(SdJwt::parse(&with_forged).unwrap().verify(&LocalResolver).is_err());
        // A changed payload
        let mut parts: Vec<String> = compact.split('.').map(str::to_string).collect();
        let mut claims: Value = serde_json::from_slice(&b64url_decode(&parts[1]).unwrap()).unwrap();
        claims["vct"] = json!("https://example.org/other");
        parts[1] = b64url_encode(serde_json::to_vec(&claims).unwrap());
        assert!(SdJwt::parse(&parts.join(".")).unwrap().verify(&LocalResolver).is_err());
    }

    /// RFC 9901 Appendix A.1-style disclosure: the digest of a known disclosure string.
    #[test]
    fn digest_matches_rfc_example() {
        // From RFC 9901 section 4.2.1: the disclosure of "family_name": "Möbius"
        let d = Disclosure::parse("WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0").unwrap();
        assert_eq!(d.name.as_deref(), Some("family_name"));
        assert_eq!(d.value, json!("Möbius"));
        assert_eq!(d.digest(), "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0");
    }
}
