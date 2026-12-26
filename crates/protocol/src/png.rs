//! Pure-Rust strict RFC 4648 Base64 codec and PNG `IHDR` validation (RFC §2.3).

use crate::{
    MAX_ICON_BASE64_CHARS, MAX_ICON_BYTES, MAX_ICON_DIMENSION, MIN_ICON_BASE64_CHARS,
    validation::ValidationError,
};

const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
const IHDR_TYPE: [u8; 4] = *b"IHDR";
const IHDR_DATA_LEN: u32 = 13;
/// 8-byte PNG signature + 4-byte chunk length + 4-byte `IHDR` + 13-byte data + 4-byte CRC.
const MIN_PNG_IHDR_BYTES: usize = 8 + 4 + 4 + 13 + 4;

const B64_ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Metadata extracted from a validated PNG icon header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PngMetadata {
    pub width: u32,
    pub height: u32,
    pub byte_len: usize,
}

fn decode_b64_digit(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encode raw bytes as strict RFC 4648 standard Base64 with `=` padding and no whitespace.
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64_ENCODE_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_ENCODE_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64_ENCODE_TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64_ENCODE_TABLE[(n & 0x3F) as usize] as char);
    }
    match chunks.remainder() {
        [] => {}
        [b0] => {
            let n = (*b0 as u32) << 16;
            out.push(B64_ENCODE_TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64_ENCODE_TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = ((*b0 as u32) << 16) | ((*b1 as u32) << 8);
            out.push(B64_ENCODE_TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64_ENCODE_TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(B64_ENCODE_TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => unreachable!(),
    }
    out
}

/// Decode strict RFC 4648 Section 4 standard Base64 (no whitespace, canonical padding).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, ValidationError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(ValidationError::new(
            "icon_png",
            "base64 length must be a multiple of 4",
        ));
    }
    let num_chunks = bytes.len() / 4;
    let mut out = Vec::with_capacity(num_chunks * 3);

    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == num_chunks;
        let (c0, c1, c2, c3) = (chunk[0], chunk[1], chunk[2], chunk[3]);

        let v0 = decode_b64_digit(c0)
            .ok_or_else(|| ValidationError::new("icon_png", "invalid base64 character"))?;
        let v1 = decode_b64_digit(c1)
            .ok_or_else(|| ValidationError::new("icon_png", "invalid base64 character"))?;

        if c2 == b'=' {
            if !is_last || c3 != b'=' {
                return Err(ValidationError::new("icon_png", "invalid base64 padding"));
            }
            // Canonical RFC 4648 §3.5: trailing 4 unused bits must be zero.
            if (v1 & 0x0F) != 0 {
                return Err(ValidationError::new(
                    "icon_png",
                    "non-canonical base64 padding bits",
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if c3 == b'=' {
            if !is_last {
                return Err(ValidationError::new("icon_png", "invalid base64 padding"));
            }
            let v2 = decode_b64_digit(c2)
                .ok_or_else(|| ValidationError::new("icon_png", "invalid base64 character"))?;
            // Canonical RFC 4648 §3.5: trailing 2 unused bits must be zero.
            if (v2 & 0x03) != 0 {
                return Err(ValidationError::new(
                    "icon_png",
                    "non-canonical base64 padding bits",
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = decode_b64_digit(c2)
                .ok_or_else(|| ValidationError::new("icon_png", "invalid base64 character"))?;
            let v3 = decode_b64_digit(c3)
                .ok_or_else(|| ValidationError::new("icon_png", "invalid base64 character"))?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }

    Ok(out)
}

/// Validate raw PNG bytes per RFC §2.3 (length <= 64 KiB, PNG signature, `IHDR` length 13,
/// width and height in `1..=256`).
pub fn validate_png_bytes(bytes: &[u8]) -> Result<PngMetadata, ValidationError> {
    if bytes.len() > MAX_ICON_BYTES {
        return Err(ValidationError::new(
            "icon_png",
            format!("decoded PNG exceeds {MAX_ICON_BYTES} bytes"),
        ));
    }
    if bytes.len() < MIN_PNG_IHDR_BYTES {
        return Err(ValidationError::new(
            "icon_png",
            "PNG payload is too short to contain a complete IHDR chunk",
        ));
    }
    if bytes[..8] != PNG_SIGNATURE {
        return Err(ValidationError::new("icon_png", "invalid PNG signature"));
    }
    let chunk_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if chunk_len != IHDR_DATA_LEN {
        return Err(ValidationError::new(
            "icon_png",
            format!("first PNG chunk length must be {IHDR_DATA_LEN}, got {chunk_len}"),
        ));
    }
    if bytes[12..16] != IHDR_TYPE {
        return Err(ValidationError::new(
            "icon_png",
            "first PNG chunk type must be IHDR",
        ));
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if !(1..=MAX_ICON_DIMENSION).contains(&width) || !(1..=MAX_ICON_DIMENSION).contains(&height) {
        return Err(ValidationError::new(
            "icon_png",
            format!(
                "PNG dimensions {width}x{height} out of range 1..={MAX_ICON_DIMENSION}"
            ),
        ));
    }
    Ok(PngMetadata {
        width,
        height,
        byte_len: bytes.len(),
    })
}

/// Validate a Base64-encoded PNG `icon_png` field per RFC §2.3.
pub fn validate_icon_png(encoded: &str) -> Result<PngMetadata, ValidationError> {
    let len = encoded.len();
    if !(MIN_ICON_BASE64_CHARS..=MAX_ICON_BASE64_CHARS).contains(&len) {
        return Err(ValidationError::new(
            "icon_png",
            format!(
                "icon_png base64 length {len} outside {MIN_ICON_BASE64_CHARS}..={MAX_ICON_BASE64_CHARS}"
            ),
        ));
    }
    let decoded = decode_base64(encoded)?;
    validate_png_bytes(&decoded)
}

/// Validate raw PNG bytes and encode them as a DDP-compliant `icon_png` Base64 string.
pub fn encode_png_base64(png_bytes: &[u8]) -> Result<String, ValidationError> {
    validate_png_bytes(png_bytes)?;
    let encoded = encode_base64(png_bytes);
    debug_assert!(encoded.len() <= MAX_ICON_BASE64_CHARS);
    Ok(encoded)
}
