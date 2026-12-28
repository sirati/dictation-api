//! Strict RFC-Draft §2–§8 wire, I-JSON (RFC 7493), ABNF, UTF-8 octet, and payload validators.

use std::collections::HashSet;

use serde_json::Value;

use crate::png::validate_icon_png_base64;

pub const MAX_FRAME_BYTES: usize = 1_048_576;
pub const MAX_CONTEXT_TEXT_BYTES: usize = 4_096;
pub const MAX_CONTEXT_ITEMS: usize = 32;
pub const MAX_CONTEXT_TOTAL_BYTES: usize = 65_536;
pub const MAX_CONTEXT_VOCABULARY: usize = 128;
pub const MAX_FEATURES: usize = 64;
pub const MAX_SECURITY_LEVELS: usize = 64;
pub const MAX_VISUALIZATION_BANDS: usize = 16;
pub const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;
pub const MAX_JSON_DEPTH: usize = 32;

/// Validate a raw NDJSON wire line (including trailing `0x0A`) per RFC §3.5 and §2.1 I-JSON.
/// Enforces byte length and frame-octet checks BEFORE UTF-8 decoding and JSON parsing.
pub fn parse_wire_frame(raw_with_lf: &[u8]) -> Result<Value, String> {
    if raw_with_lf.is_empty() || *raw_with_lf.last().unwrap() != b'\n' {
        return Err("frame must end with LF (0x0A)".into());
    }
    if raw_with_lf.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "frame length {} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})",
            raw_with_lf.len()
        ));
    }
    let body = &raw_with_lf[..raw_with_lf.len() - 1];
    if body.is_empty() {
        return Err("empty frame body before LF".into());
    }
    for (idx, &b) in body.iter().enumerate() {
        if b == b'\r' {
            return Err(format!("forbidden raw CR (0x0D) at byte {idx}"));
        }
        if b == b'\n' {
            return Err(format!("embedded LF (0x0A) at byte {idx}"));
        }
        if b != b'\t' && b < 0x20 {
            return Err(format!("forbidden control octet 0x{b:02X} at byte {idx}"));
        }
    }
    let text = std::str::from_utf8(body).map_err(|e| format!("invalid UTF-8: {e}"))?;
    validate_ijson_object(text)?;
    let val: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    if !val.is_object() {
        return Err("top-level wire frame must be a JSON object".into());
    }
    Ok(val)
}

/// Validate strict RFC 7493 I-JSON: unique member names in every object (after unescaping),
/// no unpaired UTF-16 surrogates, and bounded nesting depth.
pub fn validate_ijson_object(input: &str) -> Result<(), String> {
    let mut parser = StrictJsonScanner::new(input);
    parser.skip_ws();
    if parser.peek() != Some(b'{') {
        return Err("expected JSON object".into());
    }
    parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters after JSON value".into());
    }
    Ok(())
}

struct StrictJsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonScanner<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => {
                self.parse_string()?;
                Ok(())
            }
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!("unexpected byte 0x{b:02X} at offset {}", self.pos)),
            None => Err("unexpected EOF in JSON".into()),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeds MAX_JSON_DEPTH ({MAX_JSON_DEPTH})"));
        }
        self.next(); // '{'
        self.skip_ws();
        let mut keys = HashSet::new();
        if self.peek() == Some(b'}') {
            self.next();
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            if !keys.insert(key.clone()) {
                return Err(format!("duplicate I-JSON object key {key:?}"));
            }
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.parse_value(depth)?;
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(()),
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeds MAX_JSON_DEPTH ({MAX_JSON_DEPTH})"));
        }
        self.next(); // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.next();
            return Ok(());
        }
        loop {
            self.parse_value(depth)?;
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(()),
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next() != Some(b'"') {
            return Err("expected opening quote".into());
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or("unterminated escape")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: MUST be followed by \uDC00..=\uDFFF
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err("unpaired high UTF-16 surrogate".into());
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low UTF-16 surrogate".into());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or("invalid Unicode scalar value from surrogate pair")?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unpaired low UTF-16 surrogate".into());
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or("invalid Unicode scalar value")?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid JSON escape \\0x{other:02X}")),
                    }
                }
                0x00..=0x1F => return Err(format!("unescaped control byte 0x{b:02X} in string")),
                _ => {
                    // Advance over full UTF-8 character slice from already-validated UTF-8 input.
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid UTF-8 inside string")?;
                    let ch = rest.chars().next().ok_or("unexpected EOF")?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.next().ok_or("truncated \\uXXXX escape")?;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(format!("invalid hex digit 0x{b:02X}")),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        for &expected in lit {
            if self.next() != Some(expected) {
                return Err(format!(
                    "expected literal {}",
                    String::from_utf8_lossy(lit)
                ));
            }
        }
        Ok(())
    }

    fn parse_number(&mut self) -> Result<(), String> {
        if self.peek() == Some(b'-') {
            self.next();
        }
        match self.next() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.next();
                }
            }
            _ => return Err("invalid JSON number".into()),
        }
        if self.peek() == Some(b'.') {
            self.next();
            if !matches!(self.next(), Some(b'0'..=b'9')) {
                return Err("missing fractional digits in JSON number".into());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.next();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.next();
            }
            if !matches!(self.next(), Some(b'0'..=b'9')) {
                return Err("missing exponent digits in JSON number".into());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
            }
        }
        Ok(())
    }
}

// --- Primitive validators (§2.3 & §2.4 exact UTF-8 octet limits) ---

pub fn is_uint32(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| n <= u32::MAX as u64)
}

pub fn is_positive_safe_int(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| (1..=MAX_SAFE_INT).contains(&n))
}

pub fn is_non_negative_safe_int(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| n <= MAX_SAFE_INT)
}

pub fn is_normalized_unit(v: &Value) -> bool {
    v.as_f64()
        .is_some_and(|f| f.is_finite() && (0.0..=1.0).contains(&f))
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1F || b == 0x7F)
}

pub fn is_non_empty_identifier(s: &str) -> bool {
    (1..=256).contains(&s.len()) && !has_ascii_control(s)
}

pub fn is_session_id(s: &str) -> bool {
    (1..=128).contains(&s.len()) && !has_ascii_control(s)
}

pub fn is_diagnostic_message(s: &str) -> bool {
    (1..=256).contains(&s.len()) && !has_ascii_control(s)
}

/// ABNF `open-code = lc-alpha *( lc-alpha / DIGIT / "_" )`, 1..=64 octets.
pub fn is_open_code(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    if !b[0].is_ascii_lowercase() {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// ABNF `ext-id = ext-label 1*( "." ext-label ) "@" ext-major`, <= 128 ASCII octets.
pub fn is_extension_id(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 || !s.is_ascii() {
        return false;
    }
    let Some((name_part, major_part)) = s.split_once('@') else {
        return false;
    };
    if major_part.contains('@') {
        return false;
    }
    // ext-major = %x31-39 *8DIGIT (1..=9 digits, leading digit 1..=9)
    let mb = major_part.as_bytes();
    if mb.is_empty() || mb.len() > 9 || !(b'1'..=b'9').contains(&mb[0]) {
        return false;
    }
    if !mb[1..].iter().all(u8::is_ascii_digit) {
        return false;
    }
    // ext-label 1*( "." ext-label )
    let labels: Vec<&str> = name_part.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        let lb = label.as_bytes();
        !lb.is_empty()
            && lb[0].is_ascii_alphabetic()
            && lb[1..]
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

pub fn is_feature_id(s: &str) -> bool {
    is_open_code(s) || is_extension_id(s)
}

pub fn validate_feature_list(v: &Value) -> Result<Vec<String>, String> {
    let arr = v.as_array().ok_or("features must be an array")?;
    if arr.len() > MAX_FEATURES {
        return Err(format!("features count {} exceeds {MAX_FEATURES}", arr.len()));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or("feature entry must be a string")?;
        if !is_feature_id(s) {
            return Err(format!("invalid feature id {s:?}"));
        }
        if !seen.insert(s.to_string()) {
            return Err(format!("duplicate feature id {s:?}"));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

/// Validate `SecurityLevelList` (§5.5): 1..=64 unique `OpenCode` values ordered least to most secure.
pub fn validate_security_level_list(v: &Value) -> Result<Vec<String>, String> {
    let arr = v.as_array().ok_or("security_levels must be an array")?;
    if arr.is_empty() || arr.len() > MAX_SECURITY_LEVELS {
        return Err(format!(
            "security_levels count {} outside 1..={MAX_SECURITY_LEVELS}",
            arr.len()
        ));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or("security_levels entry must be a string")?;
        if !is_open_code(s) {
            return Err(format!("invalid security level {s:?}"));
        }
        if !seen.insert(s.to_string()) {
            return Err(format!("duplicate security level {s:?}"));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

/// Validate `HelloReply` (§4.1, §5.5, §6.1, §7.1), returning `(minor, features, security_levels)`.
pub fn validate_hello_reply(v: &Value) -> Result<(u32, Vec<String>, Option<Vec<String>>), String> {
    let obj = v.as_object().ok_or("HelloReply must be an object")?;
    if obj.get("major").and_then(Value::as_u64) != Some(0) {
        return Err(format!("HelloReply.major must be 0: {v}"));
    }
    let minor_val = obj.get("minor").ok_or("HelloReply.minor missing")?;
    if !is_uint32(minor_val) {
        return Err(format!("invalid HelloReply.minor {minor_val}"));
    }
    let minor = minor_val.as_u64().unwrap() as u32;
    let features = validate_feature_list(
        obj.get("features")
            .ok_or("HelloReply.features missing")?,
    )?;
    let security_levels = match obj.get("security_levels") {
        None => None,
        Some(sl) => Some(validate_security_level_list(sl)?),
    };
    Ok((minor, features, security_levels))
}

/// `ContextText`: <= 4096 UTF-8 octets, no ASCII control characters except HT (0x09), LF (0x0A), CR (0x0D).
pub fn is_context_text(s: &str) -> bool {
    if s.len() > MAX_CONTEXT_TEXT_BYTES {
        return false;
    }
    !s.bytes().any(|b| {
        (b <= 0x1F && b != b'\t' && b != b'\n' && b != b'\r') || b == 0x7F
    })
}

pub fn validate_application_info(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("ApplicationInfo must be an object")?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or("ApplicationInfo.id missing or not string")?;
    if !is_non_empty_identifier(id) {
        return Err(format!("invalid ApplicationInfo.id {id:?}"));
    }
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .ok_or("ApplicationInfo.name missing or not string")?;
    if !is_non_empty_identifier(name) {
        return Err(format!("invalid ApplicationInfo.name {name:?}"));
    }
    if let Some(icon) = obj.get("icon_png") {
        if !icon.is_null() {
            let s = icon
                .as_str()
                .ok_or("ApplicationInfo.icon_png must be string or null")?;
            validate_icon_png_base64(s)?;
        }
    }
    Ok(())
}

pub fn validate_visualization_frame(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("VisualizationFrame must be an object")?;
    let level = obj.get("level").ok_or("VisualizationFrame.level missing")?;
    if !is_normalized_unit(level) {
        return Err(format!("invalid VisualizationFrame.level {level}"));
    }
    if let Some(bands) = obj.get("bands") {
        if !bands.is_null() {
            let arr = bands
                .as_array()
                .ok_or("VisualizationFrame.bands must be array or null")?;
            if arr.is_empty() || arr.len() > MAX_VISUALIZATION_BANDS {
                return Err(format!(
                    "VisualizationFrame.bands length {} outside 1..={MAX_VISUALIZATION_BANDS}",
                    arr.len()
                ));
            }
            for (i, b) in arr.iter().enumerate() {
                if !is_normalized_unit(b) {
                    return Err(format!("VisualizationFrame.bands[{i}] out of range: {b}"));
                }
            }
        }
    }
    Ok(())
}

pub fn validate_live_transcript(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("LiveTranscript must be an object")?;
    let rev = obj.get("revision").ok_or("LiveTranscript.revision missing")?;
    if !is_positive_safe_int(rev) {
        return Err(format!("invalid LiveTranscript.revision {rev}"));
    }
    if !obj.get("stable").is_some_and(Value::is_string) {
        return Err("LiveTranscript.stable must be a string".into());
    }
    if !obj.get("tentative").is_some_and(Value::is_string) {
        return Err("LiveTranscript.tentative must be a string".into());
    }
    if let Some(acked) = obj.get("acked_edit_revision") {
        if !acked.is_null() && !is_non_negative_safe_int(acked) {
            return Err(format!("invalid LiveTranscript.acked_edit_revision {acked}"));
        }
    }
    Ok(())
}

pub fn validate_live_transcript_edit(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("LiveTranscriptEdit must be an object")?;
    let edit_rev = obj
        .get("edit_revision")
        .ok_or("LiveTranscriptEdit.edit_revision missing")?;
    if !is_positive_safe_int(edit_rev) {
        return Err(format!("invalid LiveTranscriptEdit.edit_revision {edit_rev}"));
    }
    let base_rev = obj
        .get("base_revision")
        .ok_or("LiveTranscriptEdit.base_revision missing")?;
    if !is_non_negative_safe_int(base_rev) {
        return Err(format!("invalid LiveTranscriptEdit.base_revision {base_rev}"));
    }
    if !obj.get("text").is_some_and(Value::is_string) {
        return Err("LiveTranscriptEdit.text must be a string".into());
    }
    Ok(())
}

pub fn validate_transcript(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("Transcript must be an object")?;
    let text = obj
        .get("text")
        .and_then(Value::as_str)
        .ok_or("Transcript.text missing or not string")?;
    let submit = match obj.get("submit") {
        None => false,
        Some(b) => b.as_bool().ok_or("Transcript.submit must be boolean")?,
    };
    if text.is_empty() && !submit {
        return Err("Transcript.text cannot be empty unless submit is true".into());
    }
    if let Some(acked) = obj.get("acked_edit_revision") {
        if !acked.is_null() && !is_non_negative_safe_int(acked) {
            return Err(format!("invalid Transcript.acked_edit_revision {acked}"));
        }
    }
    Ok(())
}

pub fn validate_context_item(v: &Value) -> Result<usize, String> {
    let obj = v.as_object().ok_or("ContextItem must be an object")?;
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("ContextItem.kind missing or not string")?;
    if !is_open_code(kind) {
        return Err(format!("invalid ContextItem.kind {kind:?}"));
    }
    for field in ["role", "label"] {
        if let Some(val) = obj.get(field) {
            if !val.is_null() {
                let s = val
                    .as_str()
                    .ok_or_else(|| format!("ContextItem.{field} must be string or null"))?;
                if !is_non_empty_identifier(s) {
                    return Err(format!("invalid ContextItem.{field} {s:?}"));
                }
            }
        }
    }
    if let Some(lang) = obj.get("language") {
        if !lang.is_null() {
            let s = lang
                .as_str()
                .ok_or("ContextItem.language must be string or null")?;
            if !is_open_code(s) {
                return Err(format!("invalid ContextItem.language {s:?}"));
            }
        }
    }
    let text = obj
        .get("text")
        .and_then(Value::as_str)
        .ok_or("ContextItem.text missing or not string")?;
    if !is_context_text(text) {
        return Err("invalid ContextText in ContextItem.text".into());
    }
    Ok(text.len())
}

pub fn validate_dictation_context(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("DictationContext must be an object")?;
    for field in ["field_kind", "language"] {
        if let Some(val) = obj.get(field) {
            if !val.is_null() {
                let s = val
                    .as_str()
                    .ok_or_else(|| format!("{field} must be string or null"))?;
                if !is_open_code(s) {
                    return Err(format!("invalid {field} {s:?}"));
                }
            }
        }
    }
    for field in ["location", "title"] {
        if let Some(val) = obj.get(field) {
            if !val.is_null() {
                let s = val
                    .as_str()
                    .ok_or_else(|| format!("{field} must be string or null"))?;
                if !is_non_empty_identifier(s) {
                    return Err(format!("invalid {field} {s:?}"));
                }
            }
        }
    }
    let mut total_bytes: usize = 0;
    for field in ["summary", "before_cursor", "selected", "after_cursor"] {
        if let Some(val) = obj.get(field) {
            if !val.is_null() {
                let s = val
                    .as_str()
                    .ok_or_else(|| format!("{field} must be string or null"))?;
                if !is_context_text(s) {
                    return Err(format!("invalid ContextText in {field}"));
                }
                total_bytes = total_bytes.saturating_add(s.len());
            }
        }
    }
    if let Some(items) = obj.get("items") {
        if !items.is_null() {
            let arr = items.as_array().ok_or("items must be array or null")?;
            if arr.len() > MAX_CONTEXT_ITEMS {
                return Err(format!(
                    "items length {} exceeds MAX_CONTEXT_ITEMS ({MAX_CONTEXT_ITEMS})",
                    arr.len()
                ));
            }
            for (i, item) in arr.iter().enumerate() {
                let item_bytes = validate_context_item(item)
                    .map_err(|e| format!("items[{i}]: {e}"))?;
                total_bytes = total_bytes.saturating_add(item_bytes);
            }
        }
    }
    if total_bytes > MAX_CONTEXT_TOTAL_BYTES {
        return Err(format!(
            "combined context text bytes {total_bytes} exceeds MAX_CONTEXT_TOTAL_BYTES ({MAX_CONTEXT_TOTAL_BYTES})"
        ));
    }
    if let Some(vocab) = obj.get("vocabulary") {
        if !vocab.is_null() {
            let arr = vocab
                .as_array()
                .ok_or("vocabulary must be array or null")?;
            if arr.len() > MAX_CONTEXT_VOCABULARY {
                return Err(format!(
                    "vocabulary length {} exceeds {MAX_CONTEXT_VOCABULARY}",
                    arr.len()
                ));
            }
            let mut seen = HashSet::new();
            for item in arr {
                let s = item.as_str().ok_or("vocabulary entry must be string")?;
                if !is_non_empty_identifier(s) {
                    return Err(format!("invalid vocabulary entry {s:?}"));
                }
                if !seen.insert(s) {
                    return Err(format!("duplicate vocabulary entry {s:?}"));
                }
            }
        }
    }
    Ok(())
}

fn validate_status_base(obj: &serde_json::Map<String, Value>) -> Result<(), String> {
    let phase = obj
        .get("phase")
        .and_then(Value::as_str)
        .ok_or("status.phase missing or not string")?;
    if !matches!(phase, "capturing" | "processing") {
        return Err(format!("invalid status.phase {phase:?}"));
    }
    let state = obj
        .get("state")
        .and_then(Value::as_str)
        .ok_or("status.state missing or not string")?;
    if !is_open_code(state) {
        return Err(format!("invalid status.state {state:?}"));
    }
    if let Some(code) = obj.get("code") {
        if !code.is_null() {
            let s = code.as_str().ok_or("status.code must be string or null")?;
            if !is_open_code(s) {
                return Err(format!("invalid status.code {s:?}"));
            }
        }
    }
    if let Some(retry) = obj.get("retry_after_ms") {
        if !retry.is_null() && !is_uint32(retry) {
            return Err(format!("invalid status.retry_after_ms {retry}"));
        }
    }
    if let Some(msg) = obj.get("message") {
        if !msg.is_null() {
            let s = msg
                .as_str()
                .ok_or("status.message must be string or null")?;
            if !is_diagnostic_message(s) {
                return Err(format!("invalid status.message {s:?}"));
            }
        }
    }
    Ok(())
}

pub fn validate_provider_status(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("ProviderStatus must be an object")?;
    if obj.contains_key("stalled") {
        return Err("ProviderStatus MUST NOT contain stalled".into());
    }
    validate_status_base(obj)
}

pub fn validate_session_status(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("SessionStatus must be an object")?;
    if !obj.get("stalled").is_some_and(Value::is_boolean) {
        return Err("SessionStatus.stalled must be a boolean".into());
    }
    validate_status_base(obj)
}

pub fn validate_endpoint_doc(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("endpoint.json must be an object")?;
    if obj.get("major").and_then(Value::as_u64) != Some(0) {
        return Err("endpoint.json major must be 0".into());
    }
    let minor = obj.get("minor").ok_or("endpoint.json minor missing")?;
    if !is_uint32(minor) {
        return Err("endpoint.json minor must be UInt32".into());
    }
    let transport = obj
        .get("transport")
        .and_then(Value::as_str)
        .ok_or("endpoint.json transport missing")?;
    if !matches!(transport, "unix" | "named_pipe") {
        return Err(format!("invalid endpoint.json transport {transport:?}"));
    }
    let mut non_null_paths = 0usize;
    for key in ["consumer", "provider"] {
        if let Some(val) = obj.get(key) {
            if !val.is_null() {
                let path = val
                    .as_str()
                    .ok_or_else(|| format!("endpoint.json.{key} must be string or null"))?;
                if path.is_empty() || path.len() > 4096 || has_ascii_control(path) {
                    return Err(format!("invalid endpoint.json.{key} path {path:?}"));
                }
                match transport {
                    "unix" => {
                        if !path.starts_with('/') || path.len() < 2 {
                            return Err(format!(
                                "unix endpoint.json.{key} must start with '/' and have path: {path:?}"
                            ));
                        }
                    }
                    "named_pipe" => {
                        if !path.starts_with(r"\\.\pipe\") || path.len() <= r"\\.\pipe\".len() {
                            return Err(format!(
                                "named_pipe endpoint.json.{key} must start with \\\\.\\pipe\\: {path:?}"
                            ));
                        }
                    }
                    _ => unreachable!(),
                }
                non_null_paths += 1;
            }
        }
    }
    if non_null_paths == 0 {
        return Err("endpoint.json must have at least one non-null consumer or provider path".into());
    }
    Ok(())
}

/// Validate that a Broker-to-peer frame uses one of the three valid flat mutually-exclusive shapes
/// (`{id, ok}`, `{id, error}`, or `{event, ...}`) and validates `ApiError` when error.
pub fn validate_broker_frame_envelope(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("frame must be an object")?;
    let has_id = obj.contains_key("id");
    let has_op = obj.contains_key("op");
    let has_ok = obj.contains_key("ok");
    let has_err = obj.contains_key("error");
    let has_event = obj.contains_key("event");
    if has_op {
        return Err("Broker frame must not contain 'op'".into());
    }
    if has_ok {
        if !has_id || has_err || has_event {
            return Err("ok response envelope violated mutual exclusion".into());
        }
        if !is_uint32(&obj["id"]) {
            return Err("response id must be UInt32".into());
        }
        if !obj["ok"].is_object() {
            return Err("response ok must be an object".into());
        }
        return Ok(());
    }
    if has_err {
        if !has_id || has_ok || has_event {
            return Err("error response envelope violated mutual exclusion".into());
        }
        if !is_uint32(&obj["id"]) {
            return Err("error response id must be UInt32".into());
        }
        let err = obj["error"]
            .as_object()
            .ok_or("response error must be an object")?;
        let code = err
            .get("code")
            .and_then(Value::as_str)
            .ok_or("ApiError.code missing")?;
        if !is_open_code(code) {
            return Err(format!("invalid ApiError.code {code:?}"));
        }
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .ok_or("ApiError.message missing")?;
        if !is_diagnostic_message(msg) {
            return Err(format!("invalid ApiError.message {msg:?}"));
        }
        return Ok(());
    }
    if has_event {
        if has_id || has_ok || has_err {
            return Err("event envelope violated mutual exclusion".into());
        }
        if !obj["event"].is_string() {
            return Err("event name must be a string".into());
        }
        return Ok(());
    }
    Err("Broker frame matches none of ok, error, or event".into())
}

/// Validate `SessionSnapshot` returned by Consumer `start`, `accept`, or `claim`.
pub fn validate_session_snapshot(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("SessionSnapshot must be an object")?;
    let sid = obj
        .get("session")
        .and_then(Value::as_str)
        .ok_or("SessionSnapshot.session missing")?;
    if !is_session_id(sid) {
        return Err(format!("invalid SessionSnapshot.session {sid:?}"));
    }
    let provider = obj
        .get("provider")
        .and_then(Value::as_str)
        .ok_or("SessionSnapshot.provider missing")?;
    if !is_non_empty_identifier(provider) {
        return Err(format!("invalid SessionSnapshot.provider {provider:?}"));
    }
    if let Some(sl) = obj.get("security_level") {
        let s = sl
            .as_str()
            .ok_or("SessionSnapshot.security_level must be a string")?;
        if !is_open_code(s) {
            return Err(format!("invalid SessionSnapshot.security_level {s:?}"));
        }
    }
    let features = obj
        .get("features")
        .ok_or("SessionSnapshot.features missing")?;
    validate_feature_list(features)?;
    let status = obj.get("status").ok_or("SessionSnapshot.status missing")?;
    validate_session_status(status)?;
    if let Some(lt) = obj.get("latest_transcript") {
        if !lt.is_null() {
            validate_live_transcript(lt)?;
        }
    }
    if let Some(ler) = obj.get("last_edit_revision") {
        if !is_non_negative_safe_int(ler) {
            return Err(format!("invalid SessionSnapshot.last_edit_revision {ler}"));
        }
    }
    Ok(())
}

/// Validate `TargetBinding` fields shared by Provider `start_session`, `process_session`, and `target_updated`.
pub fn validate_target_binding(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("TargetBinding must be an object")?;
    let sid = obj
        .get("session")
        .and_then(Value::as_str)
        .ok_or("TargetBinding.session missing")?;
    if !is_session_id(sid) {
        return Err(format!("invalid TargetBinding.session {sid:?}"));
    }
    let captured = obj
        .get("captured")
        .and_then(Value::as_bool)
        .ok_or("TargetBinding.captured missing or not bool")?;
    let features = validate_feature_list(
        obj.get("features")
            .ok_or("TargetBinding.features missing")?,
    )?;
    if let Some(target) = obj.get("target") {
        if !target.is_null() {
            if !captured {
                return Err("TargetBinding.target must be null/omitted when captured=false".into());
            }
            validate_application_info(target)?;
            if target.as_object().is_some_and(|m| m.contains_key("pid")) {
                return Err("TargetBinding.target MUST NOT contain OS pid".into());
            }
        }
    }
    if let Some(ctx) = obj.get("context") {
        if !ctx.is_null() {
            if !captured {
                return Err("TargetBinding.context must be null/omitted when captured=false".into());
            }
            if !features.iter().any(|f| f == "context") {
                return Err(
                    "TargetBinding.context must be null/omitted when 'context' not in features"
                        .into(),
                );
            }
            validate_dictation_context(ctx)?;
        }
    }
    if !captured && !features.is_empty() {
        return Err("TargetBinding.features must be empty when captured=false".into());
    }
    Ok(())
}

/// Validate Consumer `offer` event per RFC §6.2 & §6.5.
pub fn validate_offer_event(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("offer event must be an object")?;
    if obj.get("event").and_then(Value::as_str) != Some("offer") {
        return Err(format!("expected event='offer', got {:?}", obj.get("event")));
    }
    let sid = obj
        .get("session")
        .and_then(Value::as_str)
        .ok_or("offer.session missing")?;
    if !is_session_id(sid) {
        return Err(format!("invalid offer.session {sid:?}"));
    }
    let provider = obj
        .get("provider")
        .and_then(Value::as_str)
        .ok_or("offer.provider missing")?;
    if !is_non_empty_identifier(provider) {
        return Err(format!("invalid offer.provider {provider:?}"));
    }
    if let Some(sl) = obj.get("security_level") {
        let s = sl
            .as_str()
            .ok_or("offer.security_level must be a string")?;
        if !is_open_code(s) {
            return Err(format!("invalid offer.security_level {s:?}"));
        }
    }
    validate_feature_list(obj.get("features").ok_or("offer.features missing")?)?;
    Ok(())
}

/// Validate Provider `start_session` event per RFC §7.2 & `ddp-provider.schema.json`.
pub fn validate_start_session(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("start_session must be an object")?;
    if obj.get("event").and_then(Value::as_str) != Some("start_session") {
        return Err(format!(
            "expected event='start_session', got {:?}",
            obj.get("event")
        ));
    }
    validate_target_binding(v)?;
    if let Some(reason) = obj.get("reason") {
        if !reason.is_null() {
            let s = reason
                .as_str()
                .ok_or("start_session.reason must be string or null")?;
            if !is_open_code(s) {
                return Err(format!("invalid start_session.reason {s:?}"));
            }
        }
    }
    Ok(())
}

/// Validate Provider `process_session` event per RFC §7.5 and `ddp-provider.schema.json`.
pub fn validate_process_session(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("process_session must be an object")?;
    if obj.get("event").and_then(Value::as_str) != Some("process_session") {
        return Err(format!(
            "expected event='process_session', got {:?}",
            obj.get("event")
        ));
    }
    validate_target_binding(v)?;
    let tr = obj
        .get("transcript")
        .ok_or("process_session.transcript missing")?;
    validate_transcript(tr)?;
    let last_rev = obj
        .get("last_revision")
        .ok_or("process_session.last_revision missing")?;
    if !is_non_negative_safe_int(last_rev) {
        return Err(format!("invalid process_session.last_revision {last_rev}"));
    }
    let features = validate_feature_list(
        obj.get("features")
            .ok_or("process_session.features missing")?,
    )?;
    if let Some(edit) = obj.get("latest_edit") {
        if !edit.is_null() {
            if !features.iter().any(|f| f == "live_transcript_edit") {
                return Err(
                    "process_session.latest_edit must be null/omitted when 'live_transcript_edit' not in features"
                        .into(),
                );
            }
            validate_live_transcript_edit(edit)?;
        }
    }
    Ok(())
}

/// Validate Provider `finished` event per RFC §7.4 & §7.6.
pub fn validate_finished_event(v: &Value) -> Result<(), String> {
    let obj = v.as_object().ok_or("finished event must be an object")?;
    if obj.get("event").and_then(Value::as_str) != Some("finished") {
        return Err(format!(
            "expected event='finished', got {:?}",
            obj.get("event")
        ));
    }
    let sid = obj
        .get("session")
        .and_then(Value::as_str)
        .ok_or("finished.session missing")?;
    if !is_session_id(sid) {
        return Err(format!("invalid finished.session {sid:?}"));
    }
    if !obj.get("applied").is_some_and(Value::is_boolean) {
        return Err("finished.applied must be a boolean".into());
    }
    if let Some(tr) = obj.get("transcript") {
        if !tr.is_null() {
            validate_transcript(tr)?;
        }
    }
    if let Some(msg) = obj.get("message") {
        if !msg.is_null() {
            let s = msg
                .as_str()
                .ok_or("finished.message must be string or null")?;
            if !is_diagnostic_message(s) {
                return Err(format!("invalid finished.message {s:?}"));
            }
        }
    }
    Ok(())
}

/// Helper: check that an optional JSON field is either absent or `null`.
pub fn is_absent_or_null(v: &Value, key: &str) -> bool {
    match v.get(key) {
        None => true,
        Some(val) => val.is_null(),
    }
}
