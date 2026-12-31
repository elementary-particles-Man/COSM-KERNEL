//! Clean-room `no_std` verifier for `cosm-app/1` signed packages inside COSM-KERNEL.
//!
//! Validates:
//! - manifest JSON schema is strictly `"cosm-app/1"` (no duplicate keys)
//! - manifest `public_key` matches the ESP `verify.key` (32-byte Ed25519 key in hex)
//! - `signature.ed25519` (64-byte Ed25519 sig in hex) verifies over exact manifest bytes
//! - manifest `size` equals `pe.len()`
//! - SHA-256(`pe`) equals manifest `payload_sha256`

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

const EXPECTED_SCHEMA: &[u8] = b"cosm-app/1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkgError {
    ManifestInvalid,
    ManifestSchema,
    KeyInvalid,
    KeyMismatch,
    SigInvalid,
    BadSignature,
    SizeMismatch,
    HashMismatch,
}

#[derive(Default)]
struct ManifestFields<'a> {
    schema: Option<&'a [u8]>,
    payload_sha256: Option<&'a [u8]>,
    size: Option<u64>,
    public_key: Option<&'a [u8]>,
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_exact<const N: usize>(src: &[u8]) -> Option<[u8; N]> {
    let s = trim_ascii(src);
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(s[i * 2])?;
        let lo = hex_nibble(s[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn skip_ws(data: &[u8], i: &mut usize) {
    while *i < data.len() && matches!(data[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

/// Reads a JSON string token starting at `data[*i] == b'"'`.
/// Returns the raw inner bytes without unescaping; rejects backslashes when
/// `allow_escape` is false.
fn parse_json_string<'a>(
    data: &'a [u8],
    i: &mut usize,
    allow_escape: bool,
) -> Result<&'a [u8], PkgError> {
    if *i >= data.len() || data[*i] != b'"' {
        return Err(PkgError::ManifestInvalid);
    }
    *i += 1;
    let start = *i;
    let mut escaped = false;
    while *i < data.len() {
        let b = data[*i];
        *i += 1;
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            if !allow_escape {
                return Err(PkgError::ManifestInvalid);
            }
            escaped = true;
            continue;
        }
        if b == b'"' {
            return Ok(&data[start..*i - 1]);
        }
        if b < 0x20 {
            return Err(PkgError::ManifestInvalid);
        }
    }
    Err(PkgError::ManifestInvalid)
}

fn parse_u64_token(data: &[u8], i: &mut usize) -> Result<u64, PkgError> {
    let start = *i;
    while *i < data.len() && data[*i].is_ascii_digit() {
        *i += 1;
    }
    if *i == start {
        return Err(PkgError::ManifestInvalid);
    }
    let mut val: u64 = 0;
    for &b in &data[start..*i] {
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(PkgError::ManifestInvalid)?;
    }
    Ok(val)
}

fn skip_json_value(data: &[u8], i: &mut usize) -> Result<(), PkgError> {
    skip_ws(data, i);
    if *i >= data.len() {
        return Err(PkgError::ManifestInvalid);
    }
    match data[*i] {
        b'"' => {
            let _ = parse_json_string(data, i, true)?;
            Ok(())
        }
        b'[' | b'{' => {
            let mut depth = 1usize;
            *i += 1;
            while *i < data.len() && depth > 0 {
                match data[*i] {
                    b'"' => {
                        let _ = parse_json_string(data, i, true)?;
                    }
                    b'[' | b'{' => {
                        depth += 1;
                        *i += 1;
                    }
                    b']' | b'}' => {
                        depth -= 1;
                        *i += 1;
                    }
                    _ => *i += 1,
                }
            }
            if depth == 0 {
                Ok(())
            } else {
                Err(PkgError::ManifestInvalid)
            }
        }
        b'0'..=b'9' | b'-' => {
            *i += 1;
            while *i < data.len()
                && (data[*i].is_ascii_digit() || matches!(data[*i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                *i += 1;
            }
            Ok(())
        }
        _ => {
            for kw in [&b"true"[..], &b"false"[..], &b"null"[..]] {
                if data[*i..].starts_with(kw) {
                    *i += kw.len();
                    return Ok(());
                }
            }
            Err(PkgError::ManifestInvalid)
        }
    }
}

fn parse_manifest<'a>(manifest: &'a [u8]) -> Result<ManifestFields<'a>, PkgError> {
    let mut i = 0usize;
    skip_ws(manifest, &mut i);
    if i >= manifest.len() || manifest[i] != b'{' {
        return Err(PkgError::ManifestInvalid);
    }
    i += 1;
    let mut out = ManifestFields::default();
    let mut first = true;
    loop {
        skip_ws(manifest, &mut i);
        if i >= manifest.len() {
            return Err(PkgError::ManifestInvalid);
        }
        if manifest[i] == b'}' {
            i += 1;
            break;
        }
        if !first {
            if manifest[i] != b',' {
                return Err(PkgError::ManifestInvalid);
            }
            i += 1;
            skip_ws(manifest, &mut i);
        }
        first = false;
        let key = parse_json_string(manifest, &mut i, false)?;
        skip_ws(manifest, &mut i);
        if i >= manifest.len() || manifest[i] != b':' {
            return Err(PkgError::ManifestInvalid);
        }
        i += 1;
        skip_ws(manifest, &mut i);
        match key {
            b"schema" => {
                if out.schema.is_some() {
                    return Err(PkgError::ManifestInvalid);
                }
                out.schema = Some(parse_json_string(manifest, &mut i, false)?);
            }
            b"payload_sha256" => {
                if out.payload_sha256.is_some() {
                    return Err(PkgError::ManifestInvalid);
                }
                out.payload_sha256 = Some(parse_json_string(manifest, &mut i, false)?);
            }
            b"size" => {
                if out.size.is_some() {
                    return Err(PkgError::ManifestInvalid);
                }
                out.size = Some(parse_u64_token(manifest, &mut i)?);
            }
            b"public_key" => {
                if out.public_key.is_some() {
                    return Err(PkgError::ManifestInvalid);
                }
                out.public_key = Some(parse_json_string(manifest, &mut i, false)?);
            }
            _ => {
                skip_json_value(manifest, &mut i)?;
            }
        }
    }
    skip_ws(manifest, &mut i);
    if i != manifest.len() {
        return Err(PkgError::ManifestInvalid);
    }
    Ok(out)
}

pub fn verify_signed_package(
    pe: &[u8],
    manifest: &[u8],
    sig_bytes: &[u8],
    verify_key_bytes: &[u8],
) -> Result<(), PkgError> {
    let fields = parse_manifest(manifest)?;
    if fields.schema != Some(EXPECTED_SCHEMA) {
        return Err(PkgError::ManifestSchema);
    }
    let expected_key = decode_hex_exact::<32>(verify_key_bytes).ok_or(PkgError::KeyInvalid)?;
    let manifest_key_raw = fields.public_key.ok_or(PkgError::ManifestInvalid)?;
    let manifest_key = decode_hex_exact::<32>(manifest_key_raw).ok_or(PkgError::KeyInvalid)?;
    if manifest_key != expected_key {
        return Err(PkgError::KeyMismatch);
    }

    let sig_raw = decode_hex_exact::<64>(sig_bytes).ok_or(PkgError::SigInvalid)?;
    let vk = VerifyingKey::from_bytes(&expected_key).map_err(|_| PkgError::KeyInvalid)?;
    let sig = Signature::from_bytes(&sig_raw);
    vk.verify(manifest, &sig)
        .map_err(|_| PkgError::BadSignature)?;

    let declared_size = fields.size.ok_or(PkgError::ManifestInvalid)?;
    if declared_size != pe.len() as u64 {
        return Err(PkgError::SizeMismatch);
    }

    let expected_hash_raw = fields.payload_sha256.ok_or(PkgError::ManifestInvalid)?;
    let expected_hash = decode_hex_exact::<32>(expected_hash_raw).ok_or(PkgError::ManifestInvalid)?;
    let actual_hash = Sha256::digest(pe);
    if actual_hash.as_slice() != expected_hash.as_slice() {
        return Err(PkgError::HashMismatch);
    }
    Ok(())
}
