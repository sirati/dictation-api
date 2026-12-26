//! Pure-Rust strict RFC 7493 I-JSON parser and validator.
//!
//! Enforces:
//! - Valid UTF-8
//! - Strict RFC 8259 JSON syntax (no trailing commas, no BOM, no non-RFC whitespace)
//! - Unique object member names at every nesting depth (after Unicode unescaping)
//! - No unpaired UTF-16 surrogate escapes (`\uD800`..`\uDFFF`)
//! - Maximum container nesting depth `<= MAX_JSON_DEPTH` (32)
//! - Top-level JSON object for wire frames (`validate_ijson`)

use crate::{MAX_JSON_DEPTH, wire::FrameError};
use serde_json::{Map, Number, Value};

/// Parse any strict RFC 7493 I-JSON value with nesting depth `<= MAX_JSON_DEPTH`.
pub fn parse_ijson(bytes: &[u8]) -> Result<Value, FrameError> {
    let text = std::str::from_utf8(bytes).map_err(|_| FrameError::InvalidUtf8)?;
    let mut parser = Parser::new(text);
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(FrameError::InvalidJson("trailing data after JSON value".into()));
    }
    Ok(value)
}

/// Parse and validate a strict RFC 7493 I-JSON top-level JSON object (RFC §3.5).
pub fn validate_ijson(bytes: &[u8]) -> Result<Value, FrameError> {
    let value = parse_ijson(bytes)?;
    if !value.is_object() {
        return Err(FrameError::TopLevelNotObject);
    }
    Ok(value)
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    /// Skip RFC 8259 whitespace (`%x20 / %x09 / %x0A / %x0D`).
    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, FrameError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| FrameError::InvalidJson("unexpected end of JSON input".into()))?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(Value::String),
            b't' => self.parse_literal(b"true", Value::Bool(true)),
            b'f' => self.parse_literal(b"false", Value::Bool(false)),
            b'n' => self.parse_literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(Value::Number),
            _ => Err(FrameError::InvalidJson(format!(
                "unexpected byte 0x{b:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: Value) -> Result<Value, FrameError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(FrameError::InvalidJson(format!(
                "invalid literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, FrameError> {
        if depth > MAX_JSON_DEPTH {
            return Err(FrameError::DepthExceeded);
        }
        // Consume '{'
        self.pos += 1;
        self.skip_ws();

        let mut map = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(FrameError::InvalidJson(format!(
                    "expected object key string at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(FrameError::DuplicateKey(key));
            }
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(FrameError::InvalidJson(format!(
                    "expected ':' after object key at offset {}",
                    self.pos
                )));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);

            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Value::Object(map)),
                _ => {
                    return Err(FrameError::InvalidJson(format!(
                        "expected ',' or '}}' in object at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, FrameError> {
        if depth > MAX_JSON_DEPTH {
            return Err(FrameError::DepthExceeded);
        }
        // Consume '['
        self.pos += 1;
        self.skip_ws();

        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }

        loop {
            let val = self.parse_value(depth)?;
            items.push(val);

            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(Value::Array(items)),
                _ => {
                    return Err(FrameError::InvalidJson(format!(
                        "expected ',' or ']' in array at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, FrameError> {
        // Consume opening '"'
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    let esc = self.next_byte().ok_or_else(|| {
                        FrameError::InvalidJson("unterminated escape sequence".into())
                    })?;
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
                            let code_unit = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code_unit) {
                                // High surrogate: MUST be followed immediately by \uXXXX low surrogate.
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(FrameError::InvalidSurrogate);
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(FrameError::InvalidSurrogate);
                                }
                                let scalar = 0x10000
                                    + (((code_unit as u32 - 0xD800) << 10)
                                        | (low as u32 - 0xDC00));
                                char::from_u32(scalar).ok_or(FrameError::InvalidSurrogate)?
                            } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                                // Lone low surrogate is forbidden by RFC 7493.
                                return Err(FrameError::InvalidSurrogate);
                            } else {
                                char::from_u32(code_unit as u32)
                                    .ok_or(FrameError::InvalidSurrogate)?
                            };
                            out.push(ch);
                        }
                        _ => {
                            return Err(FrameError::InvalidJson(format!(
                                "invalid escape sequence '\\{}'",
                                esc as char
                            )));
                        }
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(FrameError::InvalidJson(format!(
                        "unescaped control character 0x{b:02x} in string"
                    )));
                }
                _ => {
                    // Valid UTF-8 multi-byte sequences have high bit set (>= 0x80),
                    // so scanning byte-by-byte stops only on ASCII quotes/escapes/controls,
                    // preserving UTF-8 char boundaries for slicing `self.src`.
                    self.pos += 1;
                }
            }
        }

        Err(FrameError::InvalidJson("unterminated string".into()))
    }

    fn parse_hex4(&mut self) -> Result<u16, FrameError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(FrameError::InvalidJson(
                "truncated \\uXXXX unicode escape".into(),
            ));
        }
        let mut value: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(FrameError::InvalidJson(
                        "invalid hex digit in \\uXXXX escape".into(),
                    ));
                }
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Number, FrameError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                // Leading zero cannot be followed directly by another digit.
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(FrameError::InvalidJson(
                        "leading zero in JSON number".into(),
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(FrameError::InvalidJson(format!(
                    "invalid number at offset {start}"
                )));
            }
        }

        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(FrameError::InvalidJson(
                    "expected digit after decimal point".into(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(FrameError::InvalidJson(
                    "expected digit in number exponent".into(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let slice = &self.src[start..self.pos];
        serde_json::from_str::<Number>(slice)
            .map_err(|_| FrameError::InvalidJson(format!("out-of-range JSON number '{slice}'")))
    }
}
