//! Minimal RFC 2083 PNG generator, strict RFC 4648 Base64 codec, and §2.3 `icon_png` validator.

pub const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
pub const MAX_ICON_BYTES: usize = 65_536;
pub const MAX_ICON_BASE64_CHARS: usize = 87_384;
pub const MAX_ICON_DIMENSION: u32 = 256;

const B64_ENCODE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode raw bytes using standard Base64 (RFC 4648 §4, with `=` padding, no whitespace).
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ENCODE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_ENCODE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ENCODE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ENCODE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Strictly decode standard Base64 (RFC 4648 §4, no whitespace, canonical padding).
pub fn base64_decode_strict(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(format!("invalid base64 length {}", bytes.len()));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let num_quads = bytes.len() / 4;
    for (qi, quad) in bytes.chunks_exact(4).enumerate() {
        let is_last = qi + 1 == num_quads;
        let v0 = b64_val(quad[0])?;
        let v1 = b64_val(quad[1])?;
        if quad[2] == b'=' {
            if !is_last || quad[3] != b'=' {
                return Err("misplaced base64 padding".into());
            }
            if (v1 & 0x0F) != 0 {
                return Err("non-canonical trailing base64 bits".into());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if quad[3] == b'=' {
            if !is_last {
                return Err("misplaced base64 padding".into());
            }
            let v2 = b64_val(quad[2])?;
            if (v2 & 0x03) != 0 {
                return Err("non-canonical trailing base64 bits".into());
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_val(quad[2])?;
            let v3 = b64_val(quad[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, String> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid base64 byte 0x{b:02X}")),
    }
}

fn crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + b as u32) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    (s2 << 16) | s1
}

fn push_chunk(buf: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(chunk_type);
    buf.extend_from_slice(data);
    buf.extend_from_slice(&crc32(chunk_type, data).to_be_bytes());
}

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    out.push(0x78);
    out.push(0x01);
    let mut pos = 0;
    loop {
        let remaining = raw.len() - pos;
        let chunk_len = remaining.min(65_535);
        let is_final = pos + chunk_len == raw.len();
        out.push(if is_final { 0x01 } else { 0x00 });
        let len_u16 = chunk_len as u16;
        out.extend_from_slice(&len_u16.to_le_bytes());
        out.extend_from_slice(&(!len_u16).to_le_bytes());
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if is_final {
            break;
        }
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

/// Build a completely valid RFC 2083 1-bit grayscale PNG of size `width x height`.
/// Useful for both valid (`1..=256`) and invalid dimension (`0`, `257`) test vectors.
pub fn make_png(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 1; // bit depth 1
    ihdr[9] = 0; // grayscale
    ihdr[10] = 0; // deflate
    ihdr[11] = 0; // standard filter
    ihdr[12] = 0; // no interlace
    push_chunk(&mut out, b"IHDR", &ihdr);

    // For invalid 0-dimension vectors, still emit a valid IDAT/IEND container.
    let w = width.max(1) as usize;
    let h = height.max(1) as usize;
    let row_bytes = 1 + w.div_ceil(8);
    let raw = vec![0u8; row_bytes * h];
    let z = zlib_stored(&raw);
    push_chunk(&mut out, b"IDAT", &z);
    push_chunk(&mut out, b"IEND", &[]);
    out
}

/// Build a valid 1x1 PNG padded with a standard ancillary `tEXt` chunk to exact `target_len` bytes.
/// `target_len` must be at least 90 bytes.
pub fn make_exact_size_png(target_len: usize) -> Vec<u8> {
    let base = make_png(1, 1);
    assert!(
        target_len >= base.len() + 14,
        "target_len must fit base PNG plus tEXt chunk overhead"
    );
    let iend_len = 12;
    let prefix = &base[..base.len() - iend_len];
    let payload_len = target_len - base.len() - 12;
    let mut text_data = Vec::with_capacity(payload_len);
    text_data.push(b'k');
    text_data.push(0);
    text_data.resize(payload_len, b'a');

    let mut out = Vec::with_capacity(target_len);
    out.extend_from_slice(prefix);
    push_chunk(&mut out, b"tEXt", &text_data);
    push_chunk(&mut out, b"IEND", &[]);
    assert_eq!(out.len(), target_len);
    out
}

/// Build a PNG-signature buffer whose first chunk is NOT `IHDR` (violates §2.3).
pub fn make_png_non_ihdr_first_chunk() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PNG_SIGNATURE);
    push_chunk(&mut out, b"tEXt", b"hello\0world");
    push_chunk(&mut out, b"IEND", &[]);
    out
}

/// Build a PNG-signature buffer whose `IHDR` chunk length is 12 instead of 13 (violates §2.3).
pub fn make_png_bad_ihdr_len() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PNG_SIGNATURE);
    push_chunk(&mut out, b"IHDR", &[0u8; 12]);
    push_chunk(&mut out, b"IEND", &[]);
    out
}

/// Validate a Base64-encoded `icon_png` string strictly per RFC §2.3.
pub fn validate_icon_png_base64(b64: &str) -> Result<(u32, u32, usize), String> {
    if b64.len() < 4 || b64.len() > MAX_ICON_BASE64_CHARS {
        return Err(format!(
            "icon_png base64 length {} outside 4..={}",
            b64.len(),
            MAX_ICON_BASE64_CHARS
        ));
    }
    let decoded = base64_decode_strict(b64)?;
    validate_png_bytes(&decoded)?;
    let width = u32::from_be_bytes([decoded[16], decoded[17], decoded[18], decoded[19]]);
    let height = u32::from_be_bytes([decoded[20], decoded[21], decoded[22], decoded[23]]);
    Ok((width, height, decoded.len()))
}

/// Validate decoded PNG octets per RFC §2.3 normative header requirements.
pub fn validate_png_bytes(decoded: &[u8]) -> Result<(u32, u32), String> {
    if decoded.len() > MAX_ICON_BYTES {
        return Err(format!(
            "decoded PNG length {} exceeds MAX_ICON_BYTES ({})",
            decoded.len(),
            MAX_ICON_BYTES
        ));
    }
    if decoded.len() < 29 {
        return Err(format!(
            "decoded PNG too short ({} bytes, need at least signature + IHDR)",
            decoded.len()
        ));
    }
    if decoded[0..8] != PNG_SIGNATURE {
        return Err("missing 8-octet PNG signature".into());
    }
    let chunk_len = u32::from_be_bytes([decoded[8], decoded[9], decoded[10], decoded[11]]);
    if chunk_len != 13 {
        return Err(format!("first PNG chunk length {chunk_len} != 13"));
    }
    if &decoded[12..16] != b"IHDR" {
        return Err("first PNG chunk type is not IHDR".into());
    }
    let width = u32::from_be_bytes([decoded[16], decoded[17], decoded[18], decoded[19]]);
    let height = u32::from_be_bytes([decoded[20], decoded[21], decoded[22], decoded[23]]);
    if !(1..=MAX_ICON_DIMENSION).contains(&width) || !(1..=MAX_ICON_DIMENSION).contains(&height) {
        return Err(format!(
            "PNG dimensions {width}x{height} outside 1..={MAX_ICON_DIMENSION}"
        ));
    }
    Ok((width, height))
}
