//! DIDComm v2 encrypted messages: JWE in the General JSON serialization.
//!
//! - authcrypt: `ECDH-1PU+A256KW` key wrapping with `A256CBC-HS512` content encryption
//! - anoncrypt: `ECDH-ES+A256KW` key wrapping with `A256CBC-HS512`, `A256GCM` or `XC20P`
//!
//! Only X25519 key agreement keys are supported for DIDComm. [`ecdh_es_compact`] makes the compact ECDH-ES JWE to a
//! P-256 key that OpenID4VP responses use.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::encoding::{b64url_decode, b64url_encode};
use crate::error::{crypto, malformed, Error, Result};
use crate::keys::{PublicKey, X25519KeyPair};

pub const ENCRYPTED_MEDIA_TYPE: &str = "application/didcomm-encrypted+json";
pub const ALG_AUTHCRYPT: &str = "ECDH-1PU+A256KW";
pub const ALG_ANONCRYPT: &str = "ECDH-ES+A256KW";

/// Content encryption algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentEncryption {
    A256CbcHs512,
    A256Gcm,
    Xc20p,
}

impl ContentEncryption {
    pub fn name(self) -> &'static str {
        match self {
            ContentEncryption::A256CbcHs512 => "A256CBC-HS512",
            ContentEncryption::A256Gcm => "A256GCM",
            ContentEncryption::Xc20p => "XC20P",
        }
    }

    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "A256CBC-HS512" => Ok(ContentEncryption::A256CbcHs512),
            "A256GCM" => Ok(ContentEncryption::A256Gcm),
            "XC20P" => Ok(ContentEncryption::Xc20p),
            other => Err(Error::Unsupported(format!("content encryption '{other}'"))),
        }
    }

    fn key_len(self) -> usize {
        match self {
            ContentEncryption::A256CbcHs512 => 64,
            ContentEncryption::A256Gcm | ContentEncryption::Xc20p => 32,
        }
    }

    fn encrypt(self, cek: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        match self {
            ContentEncryption::A256CbcHs512 => {
                let (mac_key, enc_key) = cek.split_at(32);
                let mut iv = [0u8; 16];
                OsRng.fill_bytes(&mut iv);
                let ciphertext = cbc::Encryptor::<aes::Aes256>::new(enc_key.into(), &iv.into())
                    .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
                let tag = cbc_hs512_tag(mac_key, aad, &iv, &ciphertext);
                Ok((iv.to_vec(), ciphertext, tag))
            }
            ContentEncryption::A256Gcm => {
                let mut iv = [0u8; 12];
                OsRng.fill_bytes(&mut iv);
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(cek).map_err(|e| crypto(e.to_string()))?;
                let mut out = cipher
                    .encrypt((&iv).into(), Payload { msg: plaintext, aad })
                    .map_err(|_| crypto("A256GCM encryption failed"))?;
                let tag = out.split_off(out.len() - 16);
                Ok((iv.to_vec(), out, tag))
            }
            ContentEncryption::Xc20p => {
                let mut iv = [0u8; 24];
                OsRng.fill_bytes(&mut iv);
                let cipher =
                    chacha20poly1305::XChaCha20Poly1305::new_from_slice(cek).map_err(|e| crypto(e.to_string()))?;
                let mut out = cipher
                    .encrypt((&iv).into(), Payload { msg: plaintext, aad })
                    .map_err(|_| crypto("XC20P encryption failed"))?;
                let tag = out.split_off(out.len() - 16);
                Ok((iv.to_vec(), out, tag))
            }
        }
    }

    fn decrypt(self, cek: &[u8], aad: &[u8], iv: &[u8], ciphertext: &[u8], tag: &[u8]) -> Result<Vec<u8>> {
        if cek.len() != self.key_len() {
            return Err(crypto("content encryption key has the wrong length"));
        }
        match self {
            ContentEncryption::A256CbcHs512 => {
                let (mac_key, enc_key) = cek.split_at(32);
                if iv.len() != 16 {
                    return Err(malformed("A256CBC-HS512 needs a 16 byte iv"));
                }
                let expected = cbc_hs512_tag(mac_key, aad, iv, ciphertext);
                if !bool::from(expected.ct_eq(tag)) {
                    return Err(crypto("authentication tag mismatch"));
                }
                cbc::Decryptor::<aes::Aes256>::new(enc_key.into(), iv.into())
                    .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                    .map_err(|_| crypto("invalid padding"))
            }
            ContentEncryption::A256Gcm => {
                if iv.len() != 12 {
                    return Err(malformed("A256GCM needs a 12 byte iv"));
                }
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(cek).map_err(|e| crypto(e.to_string()))?;
                let msg = [ciphertext, tag].concat();
                cipher
                    .decrypt(iv.into(), Payload { msg: &msg, aad })
                    .map_err(|_| crypto("A256GCM decryption failed"))
            }
            ContentEncryption::Xc20p => {
                if iv.len() != 24 {
                    return Err(malformed("XC20P needs a 24 byte iv"));
                }
                let cipher =
                    chacha20poly1305::XChaCha20Poly1305::new_from_slice(cek).map_err(|e| crypto(e.to_string()))?;
                let msg = [ciphertext, tag].concat();
                cipher
                    .decrypt(iv.into(), Payload { msg: &msg, aad })
                    .map_err(|_| crypto("XC20P decryption failed"))
            }
        }
    }
}

/// RFC 7518 5.2.2.1: the first half of HMAC-SHA-512 over AAD || IV || ciphertext || AL.
fn cbc_hs512_tag(mac_key: &[u8], aad: &[u8], iv: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(mac_key).expect("HMAC takes any key length");
    mac.update(aad);
    mac.update(iv);
    mac.update(ciphertext);
    mac.update(&((aad.len() as u64) * 8).to_be_bytes());
    mac.finalize().into_bytes()[..32].to_vec()
}

/// Concat KDF (NIST SP 800-56A) with SHA-256, as JWA uses it for ECDH-ES and ECDH-1PU.
fn concat_kdf(z: &[u8], alg: &str, apu: &[u8], apv: &[u8], key_bits: u32, cc_tag: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    let mut other_info = Vec::new();
    for field in [alg.as_bytes(), apu, apv] {
        other_info.extend_from_slice(&(field.len() as u32).to_be_bytes());
        other_info.extend_from_slice(field);
    }
    other_info.extend_from_slice(&key_bits.to_be_bytes());
    if let Some(tag) = cc_tag {
        other_info.extend_from_slice(&(tag.len() as u32).to_be_bytes());
        other_info.extend_from_slice(tag);
    }
    let key_len = (key_bits / 8) as usize;
    let mut out = Zeroizing::new(Vec::with_capacity(key_len + 32));
    let mut counter = 1u32;
    while out.len() < key_len {
        let mut hasher = Sha256::new();
        hasher.update(counter.to_be_bytes());
        hasher.update(z);
        hasher.update(&other_info);
        out.extend_from_slice(&hasher.finalize());
        counter += 1;
    }
    out.truncate(key_len);
    out
}

fn aes_kw_wrap(kek: &[u8], cek: &[u8]) -> Result<Vec<u8>> {
    let kek: [u8; 32] = kek.try_into().map_err(|_| crypto("A256KW needs a 32 byte key"))?;
    aes_kw::KekAes256::from(kek).wrap_vec(cek).map_err(|e| crypto(format!("key wrap failed: {e}")))
}

fn aes_kw_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let kek: [u8; 32] = kek.try_into().map_err(|_| crypto("A256KW needs a 32 byte key"))?;
    aes_kw::KekAes256::from(kek)
        .unwrap_vec(wrapped)
        .map(Zeroizing::new)
        .map_err(|_| crypto("key unwrap failed"))
}

/// `apv`: SHA-256 of the sorted recipient kids joined with `.`.
pub fn compute_apv(kids: &[&str]) -> Vec<u8> {
    let mut sorted: Vec<&str> = kids.to_vec();
    sorted.sort_unstable();
    Sha256::digest(sorted.join(".").as_bytes()).to_vec()
}

/// A recipient of an encrypted message.
#[derive(Clone, Debug)]
pub struct Recipient {
    /// DID URL of the recipient's key agreement key.
    pub kid: String,
    pub key: PublicKey,
}

fn check_recipients(recipients: &[Recipient]) -> Result<()> {
    if recipients.is_empty() {
        return Err(malformed("an encrypted message needs at least one recipient"));
    }
    if let Some(r) = recipients.iter().find(|r| !matches!(r.key, PublicKey::X25519(_))) {
        return Err(Error::Unsupported(format!("recipient key {} is not X25519", r.kid)));
    }
    Ok(())
}

fn build_jwe(protected_b64: String, recipients: &[Recipient], wrapped: Vec<Vec<u8>>, iv: Vec<u8>, ct: Vec<u8>, tag: Vec<u8>) -> Value {
    let recipients: Vec<Value> = recipients
        .iter()
        .zip(wrapped)
        .map(|(r, ek)| json!({ "header": { "kid": r.kid }, "encrypted_key": b64url_encode(ek) }))
        .collect();
    json!({
        "protected": protected_b64,
        "recipients": recipients,
        "iv": b64url_encode(iv),
        "ciphertext": b64url_encode(ct),
        "tag": b64url_encode(tag),
    })
}

/// Authcrypt (ECDH-1PU+A256KW, A256CBC-HS512): the recipients learn and can verify the sender's key.
pub fn authcrypt(plaintext: &[u8], sender_kid: &str, sender: &X25519KeyPair, recipients: &[Recipient]) -> Result<Value> {
    check_recipients(recipients)?;
    let enc = ContentEncryption::A256CbcHs512;
    let kids: Vec<&str> = recipients.iter().map(|r| r.kid.as_str()).collect();
    let apu = sender_kid.as_bytes().to_vec();
    let apv = compute_apv(&kids);
    let ephemeral = X25519KeyPair::generate();
    let protected = json!({
        "typ": ENCRYPTED_MEDIA_TYPE,
        "alg": ALG_AUTHCRYPT,
        "enc": enc.name(),
        "skid": sender_kid,
        "apu": b64url_encode(&apu),
        "apv": b64url_encode(&apv),
        "epk": ephemeral.public().to_jwk(),
    });
    let protected_b64 = b64url_encode(serde_json::to_vec(&protected)?);

    let mut cek = Zeroizing::new(vec![0u8; enc.key_len()]);
    OsRng.fill_bytes(&mut cek);
    let (iv, ct, tag) = enc.encrypt(&cek, protected_b64.as_bytes(), plaintext)?;

    let wrapped = recipients
        .iter()
        .map(|r| {
            let ze = ephemeral.diffie_hellman(&r.key)?;
            let zs = sender.diffie_hellman(&r.key)?;
            let z = Zeroizing::new([ze.as_slice(), zs.as_slice()].concat());
            let kek = concat_kdf(&z, ALG_AUTHCRYPT, &apu, &apv, 256, Some(&tag));
            aes_kw_wrap(&kek, &cek)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(build_jwe(protected_b64, recipients, wrapped, iv, ct, tag))
}

/// Anoncrypt (ECDH-ES+A256KW): the recipients learn nothing about the sender.
pub fn anoncrypt(plaintext: &[u8], recipients: &[Recipient], enc: ContentEncryption) -> Result<Value> {
    check_recipients(recipients)?;
    let kids: Vec<&str> = recipients.iter().map(|r| r.kid.as_str()).collect();
    let apv = compute_apv(&kids);
    let ephemeral = X25519KeyPair::generate();
    let protected = json!({
        "typ": ENCRYPTED_MEDIA_TYPE,
        "alg": ALG_ANONCRYPT,
        "enc": enc.name(),
        "apv": b64url_encode(&apv),
        "epk": ephemeral.public().to_jwk(),
    });
    let protected_b64 = b64url_encode(serde_json::to_vec(&protected)?);

    let mut cek = Zeroizing::new(vec![0u8; enc.key_len()]);
    OsRng.fill_bytes(&mut cek);
    let (iv, ct, tag) = enc.encrypt(&cek, protected_b64.as_bytes(), plaintext)?;

    let wrapped = recipients
        .iter()
        .map(|r| {
            let z = ephemeral.diffie_hellman(&r.key)?;
            let kek = concat_kdf(z.as_slice(), ALG_ANONCRYPT, &[], &apv, 256, None);
            aes_kw_wrap(&kek, &cek)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(build_jwe(protected_b64, recipients, wrapped, iv, ct, tag))
}

/// A parsed JWE, before decryption.
#[derive(Clone, Debug)]
pub struct Jwe {
    protected_b64: String,
    pub protected: Map<String, Value>,
    /// (kid, encrypted_key)
    pub recipients: Vec<(String, Vec<u8>)>,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

impl Jwe {
    pub fn looks_like(value: &Value) -> bool {
        value.get("ciphertext").is_some() && value.get("protected").is_some()
    }

    pub fn parse(value: &Value) -> Result<Self> {
        let s = |k: &str| value.get(k).and_then(Value::as_str).ok_or_else(|| malformed(format!("JWE without {k}")));
        let protected_b64 = s("protected")?.to_string();
        let protected: Map<String, Value> = serde_json::from_slice(&b64url_decode(&protected_b64)?)
            .map_err(|e| malformed(format!("JWE protected header: {e}")))?;
        let recipients = value
            .get("recipients")
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("JWE without recipients"))?
            .iter()
            .map(|r| {
                let kid = r
                    .pointer("/header/kid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| malformed("JWE recipient without kid"))?;
                let ek = r
                    .get("encrypted_key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| malformed("JWE recipient without encrypted_key"))?;
                Ok((kid.to_string(), b64url_decode(ek)?))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            protected_b64,
            protected,
            recipients,
            iv: b64url_decode(s("iv")?)?,
            ciphertext: b64url_decode(s("ciphertext")?)?,
            tag: b64url_decode(s("tag")?)?,
        })
    }

    fn header_str(&self, key: &str) -> Option<&str> {
        self.protected.get(key).and_then(Value::as_str)
    }

    pub fn alg(&self) -> Option<&str> {
        self.header_str("alg")
    }

    pub fn is_authcrypt(&self) -> bool {
        self.alg() == Some(ALG_AUTHCRYPT)
    }

    /// The sender's key id of an authcrypt message: `skid`, or else the UTF-8 of `apu`.
    pub fn sender_kid(&self) -> Result<Option<String>> {
        if !self.is_authcrypt() {
            return Ok(None);
        }
        let apu = b64url_decode(self.header_str("apu").ok_or_else(|| malformed("authcrypt without apu"))?)?;
        match self.header_str("skid") {
            Some(skid) if !skid.is_empty() => {
                if !bool::from(apu.ct_eq(skid.as_bytes())) {
                    return Err(Error::Validation("apu does not match skid".into()));
                }
                Ok(Some(skid.to_string()))
            }
            _ => String::from_utf8(apu).map(Some).map_err(|_| malformed("apu is not a UTF-8 key id")),
        }
    }

    pub fn recipient_kids(&self) -> impl Iterator<Item = &str> {
        self.recipients.iter().map(|(kid, _)| kid.as_str())
    }

    /// Decrypt for the recipient `kid`, with its secret key. Authcrypt needs the sender's public key.
    pub fn decrypt(&self, kid: &str, secret: &X25519KeyPair, sender: Option<&PublicKey>) -> Result<Vec<u8>> {
        let (_, encrypted_key) = self
            .recipients
            .iter()
            .find(|(k, _)| k == kid)
            .ok_or_else(|| malformed(format!("no recipient {kid} in the message")))?;
        let enc = ContentEncryption::from_name(self.header_str("enc").unwrap_or_default())?;
        let epk = PublicKey::from_jwk(self.protected.get("epk").ok_or_else(|| malformed("JWE without epk"))?)?;
        let apv = b64url_decode(self.header_str("apv").ok_or_else(|| malformed("JWE without apv"))?)?;
        let kids: Vec<&str> = self.recipient_kids().collect();
        if !bool::from(compute_apv(&kids).ct_eq(&apv)) {
            return Err(Error::Validation("apv does not match the recipient kids".into()));
        }
        let apu = match self.header_str("apu") {
            Some(apu) => b64url_decode(apu)?,
            None => Vec::new(),
        };

        let kek = match self.alg() {
            Some(ALG_AUTHCRYPT) => {
                if enc != ContentEncryption::A256CbcHs512 {
                    return Err(Error::Validation(format!("authcrypt requires A256CBC-HS512, got {}", enc.name())));
                }
                let sender = sender.ok_or_else(|| Error::Validation("authcrypt needs the sender key".into()))?;
                let ze = secret.diffie_hellman(&epk)?;
                let zs = secret.diffie_hellman(sender)?;
                let z = Zeroizing::new([ze.as_slice(), zs.as_slice()].concat());
                concat_kdf(&z, ALG_AUTHCRYPT, &apu, &apv, 256, Some(&self.tag))
            }
            Some(ALG_ANONCRYPT) => {
                let z = secret.diffie_hellman(&epk)?;
                concat_kdf(z.as_slice(), ALG_ANONCRYPT, &apu, &apv, 256, None)
            }
            other => return Err(Error::Unsupported(format!("key wrapping algorithm {other:?}"))),
        };
        let cek = aes_kw_unwrap(&kek, encrypted_key)?;
        enc.decrypt(&cek, self.protected_b64.as_bytes(), &self.iv, &self.ciphertext, &self.tag)
    }
}

/// A compact JWE with direct key agreement (`ECDH-ES`, RFC 7518 §4.6) to one recipient's P-256 key (a JWK), with
/// `A128GCM` or `A256GCM`: what OpenID4VP uses to encrypt a response to the verifier (`direct_post.jwt`). `extra`
/// header parameters (such as `kid`) go in the protected header.
pub fn ecdh_es_compact(plaintext: &[u8], recipient: &Value, enc: &str, extra: &Map<String, Value>) -> Result<String> {
    use p256::elliptic_curve::sec1::{EncodedPoint, FromEncodedPoint, ToEncodedPoint};
    let key_bits = match enc {
        "A128GCM" => 128,
        "A256GCM" => 256,
        other => return Err(Error::Unsupported(format!("content encryption {other}"))),
    };
    if recipient.get("kty").and_then(Value::as_str) != Some("EC") || recipient.get("crv").and_then(Value::as_str) != Some("P-256") {
        return Err(Error::Unsupported("a recipient key other than EC P-256".into()));
    }
    let coordinate = |name: &str| -> Result<Vec<u8>> {
        let bytes = b64url_decode(recipient.get(name).and_then(Value::as_str).ok_or_else(|| malformed(format!("JWK without {name}")))?)?;
        if bytes.len() != 32 {
            return Err(malformed(format!("JWK {name} is not 32 bytes")));
        }
        Ok(bytes)
    };
    let (x, y) = (coordinate("x")?, coordinate("y")?);
    let point = EncodedPoint::<p256::NistP256>::from_affine_coordinates(x.as_slice().into(), y.as_slice().into(), false);
    let public = Option::<p256::PublicKey>::from(p256::PublicKey::from_encoded_point(&point)).ok_or_else(|| crypto("the recipient key is not on P-256"))?;

    let ephemeral = p256::ecdh::EphemeralSecret::random(&mut OsRng);
    let epk = ephemeral.public_key().to_encoded_point(false);
    let shared = ephemeral.diffie_hellman(&public);
    let mut header = extra.clone();
    header.insert("alg".into(), json!("ECDH-ES"));
    header.insert("enc".into(), json!(enc));
    header.insert(
        "epk".into(),
        json!({ "kty": "EC", "crv": "P-256", "x": b64url_encode(epk.x().unwrap()), "y": b64url_encode(epk.y().unwrap()) }),
    );
    let decode_opt = |name: &str| -> Result<Vec<u8>> { header.get(name).and_then(Value::as_str).map(b64url_decode).transpose().map(Option::unwrap_or_default) };
    let (apu, apv) = (decode_opt("apu")?, decode_opt("apv")?);
    // Direct key agreement: the Concat KDF's AlgorithmID is the content encryption algorithm
    let cek = concat_kdf(shared.raw_secret_bytes().as_slice(), enc, &apu, &apv, key_bits, None);
    let protected = b64url_encode(serde_json::to_vec(&Value::Object(header))?);
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let payload = Payload { msg: plaintext, aad: protected.as_bytes() };
    let sealed = if key_bits == 128 {
        aes_gcm::Aes128Gcm::new_from_slice(&cek).unwrap().encrypt((&iv).into(), payload)
    } else {
        aes_gcm::Aes256Gcm::new_from_slice(&cek).unwrap().encrypt((&iv).into(), payload)
    }
    .map_err(|_| crypto("AES-GCM encryption failed"))?;
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    Ok(format!("{protected}..{}.{}.{}", b64url_encode(iv), b64url_encode(ciphertext), b64url_encode(tag)))
}

/// Decrypt what [`ecdh_es_compact`] makes, with the recipient's P-256 secret key (see [`crate::P256KeyPair::decrypt`]).
pub fn ecdh_es_compact_decrypt(jwe: &str, secret: &p256::SecretKey) -> Result<Vec<u8>> {
    use p256::elliptic_curve::sec1::{EncodedPoint, FromEncodedPoint};
    let parts: Vec<&str> = jwe.split('.').collect();
    let [protected, key, iv, ciphertext, tag] = parts.as_slice() else { return Err(malformed("not a compact JWE")) };
    if !key.is_empty() {
        return Err(malformed("ECDH-ES has no encrypted key"));
    }
    let header: Value = serde_json::from_slice(&b64url_decode(protected)?)?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or_default();
    if alg != "ECDH-ES" {
        return Err(Error::Unsupported(format!("key agreement {alg}")));
    }
    let enc = header.get("enc").and_then(Value::as_str).unwrap_or_default();
    let key_bits = match enc {
        "A128GCM" => 128,
        "A256GCM" => 256,
        other => return Err(Error::Unsupported(format!("content encryption {other}"))),
    };
    let epk = header.get("epk").ok_or_else(|| malformed("no epk"))?;
    let coordinate = |name: &str| b64url_decode(epk.get(name).and_then(Value::as_str).unwrap_or_default());
    let (x, y) = (coordinate("x")?, coordinate("y")?);
    if x.len() != 32 || y.len() != 32 {
        return Err(malformed("epk coordinates are not 32 bytes"));
    }
    let point = EncodedPoint::<p256::NistP256>::from_affine_coordinates(x.as_slice().into(), y.as_slice().into(), false);
    let public = Option::<p256::PublicKey>::from(p256::PublicKey::from_encoded_point(&point)).ok_or_else(|| crypto("epk is not on P-256"))?;
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    let decode_opt = |name: &str| -> Result<Vec<u8>> { header.get(name).and_then(Value::as_str).map(b64url_decode).transpose().map(Option::unwrap_or_default) };
    let cek = concat_kdf(shared.raw_secret_bytes().as_slice(), enc, &decode_opt("apu")?, &decode_opt("apv")?, key_bits, None);
    let iv = b64url_decode(iv)?;
    if iv.len() != 12 {
        return Err(malformed("the IV is not 12 bytes"));
    }
    let msg = [b64url_decode(ciphertext)?, b64url_decode(tag)?].concat();
    let payload = Payload { msg: &msg, aad: protected.as_bytes() };
    if key_bits == 128 {
        aes_gcm::Aes128Gcm::new_from_slice(&cek).unwrap().decrypt(iv.as_slice().into(), payload)
    } else {
        aes_gcm::Aes256Gcm::new_from_slice(&cek).unwrap().decrypt(iv.as_slice().into(), payload)
    }
    .map_err(|_| crypto("the JWE does not decrypt"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipient(kid: &str) -> (Recipient, X25519KeyPair) {
        let key = X25519KeyPair::generate();
        (Recipient { kid: kid.into(), key: key.public() }, key)
    }

    #[test]
    fn authcrypt_roundtrip_two_recipients() {
        let sender = X25519KeyPair::generate();
        let (r1, k1) = recipient("did:example:bob#key-1");
        let (r2, k2) = recipient("did:example:bob#key-2");
        let jwe = authcrypt(b"hello", "did:example:alice#key-2", &sender, &[r1, r2]).unwrap();
        let parsed = Jwe::parse(&jwe).unwrap();
        assert_eq!(parsed.sender_kid().unwrap().as_deref(), Some("did:example:alice#key-2"));
        assert_eq!(parsed.decrypt("did:example:bob#key-1", &k1, Some(&sender.public())).unwrap(), b"hello");
        assert_eq!(parsed.decrypt("did:example:bob#key-2", &k2, Some(&sender.public())).unwrap(), b"hello");
        // The wrong sender key fails
        let other = X25519KeyPair::generate();
        assert!(parsed.decrypt("did:example:bob#key-1", &k1, Some(&other.public())).is_err());
    }

    #[test]
    fn anoncrypt_roundtrip_all_encs() {
        for enc in [ContentEncryption::A256CbcHs512, ContentEncryption::A256Gcm, ContentEncryption::Xc20p] {
            let (r, k) = recipient("did:key:z6LS#z6LS");
            let jwe = anoncrypt(b"secret", &[r], enc).unwrap();
            let parsed = Jwe::parse(&jwe).unwrap();
            assert_eq!(parsed.sender_kid().unwrap(), None);
            assert_eq!(parsed.decrypt("did:key:z6LS#z6LS", &k, None).unwrap(), b"secret");
        }
    }

    /// RFC 7518 Appendix B.3: AES_256_CBC_HMAC_SHA_512 test vector.
    #[test]
    fn a256cbc_hs512_rfc7518_vector() {
        let hex = |s: &str| -> Vec<u8> {
            let s: String = s.split_whitespace().collect();
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        let k = hex("00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
                     20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f 30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f");
        let p = hex("41 20 63 69 70 68 65 72 20 73 79 73 74 65 6d 20 6d 75 73 74 20 6e 6f 74 20 62 65 20 72 65 71 75
                     69 72 65 64 20 74 6f 20 62 65 20 73 65 63 72 65 74 2c 20 61 6e 64 20 69 74 20 6d 75 73 74 20 62
                     65 20 61 62 6c 65 20 74 6f 20 66 61 6c 6c 20 69 6e 74 6f 20 74 68 65 20 68 61 6e 64 73 20 6f 66
                     20 74 68 65 20 65 6e 65 6d 79 20 77 69 74 68 6f 75 74 20 69 6e 63 6f 6e 76 65 6e 69 65 6e 63 65");
        let iv = hex("1a f3 8c 2d c2 b9 6f fd d8 66 94 09 23 41 bc 04");
        let a = hex("54 68 65 20 73 65 63 6f 6e 64 20 70 72 69 6e 63 69 70 6c 65 20 6f 66 20 41 75 67 75 73 74 65 20
                     4b 65 72 63 6b 68 6f 66 66 73");
        let expected_tag = hex("4d d3 b4 c0 88 a7 f4 5c 21 68 39 64 5b 20 12 bf 2e 62 69 a8 c5 6a 81 6d bc 1b 26 77 61 95 5b c5");
        let ct = cbc::Encryptor::<aes::Aes256>::new(k[32..].into(), iv.as_slice().into()).encrypt_padded_vec_mut::<Pkcs7>(&p);
        let tag = cbc_hs512_tag(&k[..32], &a, &iv, &ct);
        assert_eq!(tag, expected_tag);
        let out = ContentEncryption::A256CbcHs512.decrypt(&k, &a, &iv, &ct, &tag).unwrap();
        assert_eq!(out, p);
    }

    /// RFC 7518 Appendix C: ECDH-ES Concat KDF example (A128GCM, apu "Alice", apv "Bob").
    #[test]
    fn concat_kdf_rfc7518_vector() {
        let z = [
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128, 106,
            72, 246, 218, 167, 121, 140, 254, 144, 196,
        ];
        let key = concat_kdf(&z, "A128GCM", b"Alice", b"Bob", 128, None);
        assert_eq!(b64url_encode(key.as_slice()), "VqqN6vgjbSBcIijNcacQGg");
    }

    #[test]
    fn ecdh_es_compact_roundtrip() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p256::SecretKey::random(&mut OsRng);
        let point = secret.public_key().to_encoded_point(false);
        let jwk = json!({ "kty": "EC", "crv": "P-256", "x": b64url_encode(point.x().unwrap()), "y": b64url_encode(point.y().unwrap()) });
        let mut extra = Map::new();
        extra.insert("kid".into(), json!("k1"));
        for enc in ["A128GCM", "A256GCM"] {
            let jwe = ecdh_es_compact(b"hello", &jwk, enc, &extra).unwrap();
            assert_eq!(ecdh_es_compact_decrypt(&jwe, &secret).unwrap(), b"hello");
            let mut tampered = jwe.clone();
            tampered.pop();
            tampered.push(if jwe.ends_with('A') { 'B' } else { 'A' });
            assert!(ecdh_es_compact_decrypt(&tampered, &secret).is_err());
        }
        assert!(ecdh_es_compact(b"x", &json!({ "kty": "OKP", "crv": "X25519", "x": "" }), "A128GCM", &extra).is_err());
    }
}
