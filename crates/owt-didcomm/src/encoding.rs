//! Base64url, base58btc multibase, varint and multicodec helpers.

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::{malformed, Result};

/// Multicodec codes used by DIDComm peer DIDs.
pub const MULTICODEC_ED25519_PUB: u64 = 0xed;
pub const MULTICODEC_X25519_PUB: u64 = 0xec;
pub const MULTICODEC_P256_PUB: u64 = 0x1200;
pub const MULTICODEC_JSON: u64 = 0x0200;
const MULTIHASH_SHA2_256: u64 = 0x12;

pub fn b64url_encode(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode base64url, with or without padding.
pub fn b64url_decode(data: &str) -> Result<Vec<u8>> {
    let trimmed = data.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(data))
        .map_err(|e| malformed(format!("invalid base64url: {e}")))
}

pub fn base58_encode(data: impl AsRef<[u8]>) -> String {
    bs58::encode(data).into_string()
}

pub fn base58_decode(data: &str) -> Result<Vec<u8>> {
    bs58::decode(data)
        .into_vec()
        .map_err(|e| malformed(format!("invalid base58: {e}")))
}

/// Multibase base58btc (`z` prefix).
pub fn multibase_encode(data: impl AsRef<[u8]>) -> String {
    format!("z{}", base58_encode(data))
}

pub fn multibase_decode(data: &str) -> Result<Vec<u8>> {
    match data.strip_prefix('z') {
        Some(rest) => base58_decode(rest),
        None => Err(malformed(format!("unsupported multibase prefix in '{data}'"))),
    }
}

pub fn varint_encode(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// Decode a varint, returning the value and the number of bytes it took.
pub fn varint_decode(data: &[u8]) -> Result<(u64, usize)> {
    let mut value = 0u64;
    for (i, byte) in data.iter().enumerate().take(9) {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(malformed("invalid varint"))
}

pub fn multicodec_encode(code: u64, data: &[u8]) -> Vec<u8> {
    let mut out = varint_encode(code);
    out.extend_from_slice(data);
    out
}

pub fn multicodec_decode(data: &[u8]) -> Result<(u64, &[u8])> {
    let (code, len) = varint_decode(data)?;
    Ok((code, &data[len..]))
}

/// Multibase(base58btc) of the sha2-256 multihash of `data`.
pub fn multihash_sha256_multibase(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut mh = varint_encode(MULTIHASH_SHA2_256);
    mh.push(32);
    mh.extend_from_slice(&digest);
    multibase_encode(mh)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        assert_eq!(varint_encode(0x0200), vec![0x80, 0x04]);
        assert_eq!(varint_encode(0xed), vec![0xed, 0x01]);
        for v in [0u64, 1, 127, 128, 0xec, 0xed, 0x200, 300_000] {
            assert_eq!(varint_decode(&varint_encode(v)).unwrap(), (v, varint_encode(v).len()));
        }
    }

    #[test]
    fn b64_accepts_padding() {
        assert_eq!(b64url_decode("YQ==").unwrap(), b"a");
        assert_eq!(b64url_decode("YQ").unwrap(), b"a");
    }
}
