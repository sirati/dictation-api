//! NDJSON wire framing, strict I-JSON parsing, and flat envelope codecs (RFC §3.5).

use crate::{
    MAX_FRAME_BYTES, PROTOCOL_MAJOR,
    constants::error_codes,
    consumer::ConsumerRequest,
    provider::ProviderRequest,
    types::ApiError,
    validation::{
        truncate_diagnostic_message, validate_consumer_request, validate_diagnostic_message,
        validate_open_code, validate_provider_request,
    },
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::io::{BufRead, Read, Write};

pub use crate::ijson::{parse_ijson, validate_ijson};

/// Framing, I-JSON, or wire envelope error (RFC §3.5 — closes the connection).
#[derive(Debug)]
pub enum FrameError {
    Io(std::io::Error),
    FrameTooLarge,
    UnexpectedEof,
    EmptyFrame,
    CarriageReturn,
    InvalidControlByte(u8),
    InvalidUtf8,
    InvalidJson(String),
    DuplicateKey(String),
    InvalidSurrogate,
    DepthExceeded,
    TopLevelNotObject,
    InvalidEnvelope(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::FrameTooLarge => {
                write!(f, "frame exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})")
            }
            Self::UnexpectedEof => f.write_str("unexpected EOF before frame terminator"),
            Self::EmptyFrame => f.write_str("empty NDJSON frame"),
            Self::CarriageReturn => f.write_str("raw CR (0x0D) is forbidden in wire frames"),
            Self::InvalidControlByte(b) => {
                write!(f, "forbidden raw control byte 0x{b:02x} in wire frame")
            }
            Self::InvalidUtf8 => f.write_str("frame is not valid UTF-8"),
            Self::InvalidJson(msg) => write!(f, "invalid JSON: {msg}"),
            Self::DuplicateKey(key) => write!(f, "duplicate JSON object key '{key}'"),
            Self::InvalidSurrogate => {
                f.write_str("unpaired UTF-16 surrogate escape forbidden by RFC 7493")
            }
            Self::DepthExceeded => {
                write!(
                    f,
                    "JSON nesting depth exceeds MAX_JSON_DEPTH ({})",
                    crate::MAX_JSON_DEPTH
                )
            }
            Self::TopLevelNotObject => f.write_str("top-level JSON value must be an object"),
            Self::InvalidEnvelope(msg) => write!(f, "invalid wire envelope: {msg}"),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for FrameError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Error produced when converting a structurally valid `RawCommand` into a 0.1 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandParseError {
    UnsupportedOperation(String),
    InvalidArgument(String),
}

impl CommandParseError {
    pub fn into_api_error(self) -> ApiError {
        match self {
            Self::UnsupportedOperation(op) => {
                let mut msg = format!("unsupported operation '{op}'");
                truncate_diagnostic_message(&mut msg);
                ApiError::new(error_codes::UNSUPPORTED_OPERATION, msg)
            }
            Self::InvalidArgument(mut msg) => {
                truncate_diagnostic_message(&mut msg);
                ApiError::new(error_codes::INVALID_ARGUMENT, msg)
            }
        }
    }
}

impl std::fmt::Display for CommandParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedOperation(op) => write!(f, "unsupported operation '{op}'"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
        }
    }
}

impl std::error::Error for CommandParseError {}

/// Outcome of pre-schema `hello.major` inspection (RFC §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloMajorCheck {
    /// `major == 0`; proceed with 0.1 `hello` schema validation.
    ValidZero,
    /// `major` is a `UInt32` other than `0`; reply `unsupported_version` and close.
    UnsupportedMajor(u32),
    /// `major` is missing or not a `UInt32`; reply `invalid_argument` and stay open.
    Invalid,
}

/// Pre-decoded peer command envelope (`{ "id": UInt32, "op": String, ... }`).
#[derive(Debug, Clone, PartialEq)]
pub struct RawCommand {
    pub id: u32,
    pub op: String,
    pub payload: Map<String, Value>,
}

impl RawCommand {
    /// Inspect `hello.major` BEFORE applying the 0.1 schema (RFC §4.1).
    pub fn check_hello_major(&self) -> HelloMajorCheck {
        match self.payload.get("major").and_then(value_as_u32) {
            Some(PROTOCOL_MAJOR) => HelloMajorCheck::ValidZero,
            Some(other) => HelloMajorCheck::UnsupportedMajor(other),
            None => HelloMajorCheck::Invalid,
        }
    }

    /// Decode and strictly validate this command as a DDP 0.1 `ConsumerRequest`.
    pub fn parse_consumer_request(&self) -> Result<ConsumerRequest, CommandParseError> {
        if !matches!(
            self.op.as_str(),
            "hello"
                | "set_security"
                | "start"
                | "accept"
                | "decline"
                | "query_active"
                | "claim"
                | "context"
                | "live_transcript_edit"
                | "end"
                | "ack"
                | "cancel"
        ) {
            return Err(CommandParseError::UnsupportedOperation(self.op.clone()));
        }
        let req: ConsumerRequest = serde_json::from_value(Value::Object(self.payload.clone()))
            .map_err(|e| CommandParseError::InvalidArgument(e.to_string()))?;
        validate_consumer_request(&req)
            .map_err(|e| CommandParseError::InvalidArgument(e.to_string()))?;
        Ok(req)
    }

    /// Decode and strictly validate this command as a DDP 0.1 `ProviderRequest`.
    pub fn parse_provider_request(&self) -> Result<ProviderRequest, CommandParseError> {
        if !matches!(
            self.op.as_str(),
            "hello"
                | "begin"
                | "start_result"
                | "visualization"
                | "live_transcript"
                | "status"
                | "heartbeat"
                | "resolve_end"
                | "complete"
                | "cancel"
        ) {
            return Err(CommandParseError::UnsupportedOperation(self.op.clone()));
        }
        if self.op == "hello" && matches!(self.payload.get("role"), Some(Value::Null)) {
            return Err(CommandParseError::InvalidArgument(
                "role: must be 'capture' or 'processor', not null".into(),
            ));
        }
        if self.op == "complete" && matches!(self.payload.get("post_process"), Some(Value::Null)) {
            return Err(CommandParseError::InvalidArgument(
                "post_process: must be a boolean, not null".into(),
            ));
        }
        let req: ProviderRequest = serde_json::from_value(Value::Object(self.payload.clone()))
            .map_err(|e| CommandParseError::InvalidArgument(e.to_string()))?;
        validate_provider_request(&req)
            .map_err(|e| CommandParseError::InvalidArgument(e.to_string()))?;
        Ok(req)
    }
}

/// Decoded Broker-to-peer message envelope (RFC §3.5).
#[derive(Debug, Clone, PartialEq)]
pub enum BrokerMessage {
    Ok {
        id: u32,
        ok: Value,
    },
    Error {
        id: u32,
        error: ApiError,
    },
    Event {
        event: String,
        payload: Value,
    },
}

fn value_as_u32(val: &Value) -> Option<u32> {
    val.as_u64().and_then(|n| u32::try_from(n).ok())
}

/// Read one NDJSON frame from `reader` per RFC §3.5.
///
/// Splits on raw `%x0A` (LF) and enforces `<= MAX_FRAME_BYTES` (including LF) **before**
/// UTF-8 decoding or JSON parsing. Rejects empty frames, raw `%x0D` (CR), forbidden
/// raw control bytes (`< 0x20` other than `%x09`), invalid UTF-8, and EOF mid-frame.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary, or `Ok(Some(bytes))` containing
/// the validated UTF-8 frame payload without the trailing LF.
pub fn read_frame<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut buf = Vec::new();
    let count = reader
        .by_ref()
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)?;

    if count == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge);
    }
    if !buf.ends_with(b"\n") {
        return Err(FrameError::UnexpectedEof);
    }
    buf.pop(); // strip trailing LF
    if buf.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    for &b in &buf {
        if b == b'\r' {
            return Err(FrameError::CarriageReturn);
        }
        if b < 0x20 && b != b'\t' {
            return Err(FrameError::InvalidControlByte(b));
        }
    }
    if std::str::from_utf8(&buf).is_err() {
        return Err(FrameError::InvalidUtf8);
    }
    Ok(Some(buf))
}

/// Parse a peer-sent frame into a `RawCommand` envelope (RFC §3.5).
pub fn parse_raw_command(frame_bytes: &[u8]) -> Result<RawCommand, FrameError> {
    let Value::Object(map) = validate_ijson(frame_bytes)? else {
        return Err(FrameError::TopLevelNotObject);
    };
    if map.contains_key("ok") || map.contains_key("error") || map.contains_key("event") {
        return Err(FrameError::InvalidEnvelope(
            "command must not include ok, error, or event keys".into(),
        ));
    }
    let id = map
        .get("id")
        .and_then(value_as_u32)
        .ok_or_else(|| FrameError::InvalidEnvelope("command missing valid uint32 id".into()))?;
    let op = map
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| FrameError::InvalidEnvelope("command missing string op".into()))?
        .to_string();
    Ok(RawCommand {
        id,
        op,
        payload: map,
    })
}

/// Parse a Broker-sent frame into a `BrokerMessage` envelope (RFC §3.5).
pub fn parse_broker_message(frame_bytes: &[u8]) -> Result<BrokerMessage, FrameError> {
    let Value::Object(map) = validate_ijson(frame_bytes)? else {
        return Err(FrameError::TopLevelNotObject);
    };

    if map.contains_key("event") {
        if map.contains_key("id")
            || map.contains_key("op")
            || map.contains_key("ok")
            || map.contains_key("error")
        {
            return Err(FrameError::InvalidEnvelope(
                "event frame must not include id, op, ok, or error keys".into(),
            ));
        }
        let event = map
            .get("event")
            .and_then(Value::as_str)
            .ok_or_else(|| FrameError::InvalidEnvelope("event field must be a string".into()))?
            .to_string();
        return Ok(BrokerMessage::Event {
            event,
            payload: Value::Object(map),
        });
    }

    if map.contains_key("op") {
        return Err(FrameError::InvalidEnvelope(
            "broker message must not include op key".into(),
        ));
    }

    let id = map
        .get("id")
        .and_then(value_as_u32)
        .ok_or_else(|| FrameError::InvalidEnvelope("response missing valid uint32 id".into()))?;

    let has_ok = map.contains_key("ok");
    let has_error = map.contains_key("error");
    match (has_ok, has_error) {
        (true, false) => {
            let ok = map.get("ok").cloned().unwrap();
            if !ok.is_object() {
                return Err(FrameError::InvalidEnvelope(
                    "response ok payload must be a JSON object".into(),
                ));
            }
            Ok(BrokerMessage::Ok { id, ok })
        }
        (false, true) => {
            let err_val = map.get("error").cloned().unwrap();
            let error: ApiError = serde_json::from_value(err_val).map_err(|e| {
                FrameError::InvalidEnvelope(format!("invalid error payload: {e}"))
            })?;
            validate_open_code(&error.code).map_err(|e| {
                FrameError::InvalidEnvelope(format!("invalid error.code: {e}"))
            })?;
            validate_diagnostic_message(&error.message).map_err(|e| {
                FrameError::InvalidEnvelope(format!("invalid error.message: {e}"))
            })?;
            Ok(BrokerMessage::Error { id, error })
        }
        _ => Err(FrameError::InvalidEnvelope(
            "response must contain exactly one of ok or error".into(),
        )),
    }
}

fn finalize_frame(mut bytes: Vec<u8>) -> Result<Vec<u8>, FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if bytes.len() + 1 > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge);
    }
    if bytes.iter().any(|&b| b == b'\n' || b == b'\r') {
        return Err(FrameError::CarriageReturn);
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// Serialize a JSON object into a single-line LF-terminated NDJSON frame bounded by `MAX_FRAME_BYTES`.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, FrameError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| FrameError::InvalidJson(format!("serialization failed: {e}")))?;
    finalize_frame(bytes)
}

/// Encode a flat command frame `{ "id": id, "op": "...", ... }\n` from a `serde_json::Value`.
pub fn encode_command_value(id: u32, request: Value) -> Result<Vec<u8>, FrameError> {
    let Value::Object(mut map) = request else {
        return Err(FrameError::TopLevelNotObject);
    };
    if map.contains_key("id")
        || map.contains_key("ok")
        || map.contains_key("error")
        || map.contains_key("event")
    {
        return Err(FrameError::InvalidEnvelope(
            "request payload must not already contain id, ok, error, or event keys".into(),
        ));
    }
    if !map.get("op").is_some_and(Value::is_string) {
        return Err(FrameError::InvalidEnvelope(
            "request payload must contain a string op".into(),
        ));
    }
    map.insert("id".into(), Value::from(id));
    encode_frame(&Value::Object(map))
}

/// Encode a flat command frame `{ "id": id, "op": "...", ... }\n` from a typed request.
pub fn encode_command<T: Serialize>(id: u32, request: &T) -> Result<Vec<u8>, FrameError> {
    let val = serde_json::to_value(request)
        .map_err(|e| FrameError::InvalidJson(format!("serialization failed: {e}")))?;
    encode_command_value(id, val)
}

/// Encode a Broker success response `{ "id": id, "ok": { ... } }\n`.
pub fn encode_ok<T: Serialize>(id: u32, ok: &T) -> Result<Vec<u8>, FrameError> {
    let ok_val = serde_json::to_value(ok)
        .map_err(|e| FrameError::InvalidJson(format!("serialization failed: {e}")))?;
    if !ok_val.is_object() {
        return Err(FrameError::InvalidEnvelope(
            "ok reply payload must serialize to a JSON object".into(),
        ));
    }
    #[derive(Serialize)]
    struct WireOk {
        id: u32,
        ok: Value,
    }
    encode_frame(&WireOk { id, ok: ok_val })
}

/// Encode a Broker error response `{ "id": id, "error": { "code": ..., "message": ... } }\n`.
pub fn encode_error(id: u32, error: &ApiError) -> Result<Vec<u8>, FrameError> {
    #[derive(Serialize)]
    struct WireError<'a> {
        id: u32,
        error: &'a ApiError,
    }
    encode_frame(&WireError { id, error })
}

/// Encode a Broker event `{ "event": "...", ... }\n`.
pub fn encode_event<T: Serialize>(event: &T) -> Result<Vec<u8>, FrameError> {
    let val = serde_json::to_value(event)
        .map_err(|e| FrameError::InvalidJson(format!("serialization failed: {e}")))?;
    let Value::Object(ref map) = val else {
        return Err(FrameError::TopLevelNotObject);
    };
    if !map.get("event").is_some_and(Value::is_string) {
        return Err(FrameError::InvalidEnvelope(
            "event must serialize with a string event field".into(),
        ));
    }
    if map.contains_key("id")
        || map.contains_key("op")
        || map.contains_key("ok")
        || map.contains_key("error")
    {
        return Err(FrameError::InvalidEnvelope(
            "event must not contain id, op, ok, or error keys".into(),
        ));
    }
    encode_frame(&val)
}

/// Write a single UTF-8 JSON object payload (without trailing LF) as an NDJSON frame.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    let frame = finalize_frame(payload.to_vec())?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}
