//! Raw byte-level NDJSON framing over `AF_UNIX` `SOCK_STREAM` (RFC §3.5).
//!
//! Intentionally thin and transparent: no hidden protocol state machines. Tests build and
//! inspect raw `serde_json::Value` frames directly.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::schema::SchemaSet;
use crate::validate::{parse_wire_frame, validate_broker_frame_envelope, MAX_FRAME_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRole {
    Consumer,
    Provider,
}

#[derive(Debug)]
pub enum ReadEvent {
    Frame(Value),
    Eof,
    Timeout,
}

pub struct RawConn {
    stream: UnixStream,
    role: PeerRole,
    schemas: Option<SchemaSet>,
    buf: Vec<u8>,
    next_cmd_id: u32,
}

impl RawConn {
    pub fn connect(
        sock_path: &Path,
        role: PeerRole,
        schemas: Option<SchemaSet>,
    ) -> Result<Self, String> {
        let stream = UnixStream::connect(sock_path)
            .map_err(|e| format!("connect {} failed: {e}", sock_path.display()))?;
        Ok(Self::from_stream(stream, role, schemas))
    }

    pub fn from_stream(
        stream: UnixStream,
        role: PeerRole,
        schemas: Option<SchemaSet>,
    ) -> Self {
        Self {
            stream,
            role,
            schemas,
            buf: Vec::with_capacity(4096),
            next_cmd_id: 1,
        }
    }

    pub fn next_id(&mut self) -> u32 {
        let id = self.next_cmd_id;
        self.next_cmd_id = self.next_cmd_id.wrapping_add(1);
        id
    }

    /// Write raw bytes verbatim without framing or validation (for hostile/framing tests).
    pub fn write_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| format!("set_write_timeout: {e}"))?;
        self.stream
            .write_all(bytes)
            .map_err(|e| format!("write_all failed: {e}"))?;
        self.stream.flush().map_err(|e| format!("flush failed: {e}"))
    }

    /// Serialize `val` as single-line JSON terminated by `%x0A` and send it.
    pub fn send_json(&mut self, val: &Value) -> Result<(), String> {
        let mut s = serde_json::to_string(val).map_err(|e| format!("json encode: {e}"))?;
        s.push('\n');
        self.write_raw(s.as_bytes())
    }

    /// Assign a fresh `id`, merge it into command object `cmd`, send it, and return `id`.
    pub fn send_cmd(&mut self, mut cmd: Value) -> Result<u32, String> {
        let id = self.next_id();
        cmd.as_object_mut()
            .ok_or("command must be a JSON object")?
            .insert("id".to_string(), Value::from(id));
        self.send_json(&cmd)?;
        Ok(id)
    }

    /// Read one raw `%x0A`-terminated line (including trailing `0x0A`) before UTF-8/JSON decode.
    pub fn read_raw_line(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(Some(line));
            }
            if self.buf.len() > MAX_FRAME_BYTES {
                return Err(format!(
                    "peer exceeded MAX_FRAME_BYTES ({MAX_FRAME_BYTES}) without LF"
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("timeout".into());
            }
            let rem = deadline - now;
            self.stream
                .set_read_timeout(Some(rem))
                .map_err(|e| format!("set_read_timeout: {e}"))?;
            let mut tmp = [0u8; 4096];
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(format!(
                        "EOF with {} trailing bytes lacking LF",
                        self.buf.len()
                    ));
                }
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut
                    ) =>
                {
                    return Err("timeout".into());
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                    ) =>
                {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(format!("connection reset ({e}) with partial buffered frame"));
                }
                Err(e) => return Err(format!("read failed: {e}")),
            }
        }
    }

    /// Read and strictly validate the next Broker frame (I-JSON, framing, envelope, optional schema).
    pub fn read_frame(&mut self, timeout: Duration) -> Result<ReadEvent, String> {
        match self.read_raw_line(timeout) {
            Ok(None) => Ok(ReadEvent::Eof),
            Ok(Some(line)) => {
                let val = parse_wire_frame(&line)
                    .map_err(|e| format!("Broker violated wire framing/I-JSON: {e}"))?;
                validate_broker_frame_envelope(&val)
                    .map_err(|e| format!("Broker violated frame envelope ({val}): {e}"))?;
                if let Some(schemas) = &self.schemas {
                    let res = match self.role {
                        PeerRole::Consumer => schemas.validate_consumer_frame(&val),
                        PeerRole::Provider => schemas.validate_provider_frame(&val),
                    };
                    if let Err(e) = res {
                        return Err(format!(
                            "Broker frame failed companion JSON Schema ({val}): {e}"
                        ));
                    }
                }
                Ok(ReadEvent::Frame(val))
            }
            Err(e) if e == "timeout" => Ok(ReadEvent::Timeout),
            Err(e) => Err(e),
        }
    }

    /// Expect a valid Broker frame within `timeout`.
    pub fn expect_frame(&mut self, timeout: Duration) -> Result<Value, String> {
        match self.read_frame(timeout)? {
            ReadEvent::Frame(v) => Ok(v),
            ReadEvent::Eof => Err("unexpected EOF while waiting for frame".into()),
            ReadEvent::Timeout => Err(format!("timed out after {timeout:?} waiting for frame")),
        }
    }

    /// Read frames until a response matching `cmd_id` arrives, returning `(response, skipped_events)`.
    pub fn read_reply(
        &mut self,
        cmd_id: u32,
        timeout: Duration,
    ) -> Result<(Value, Vec<Value>), String> {
        let deadline = Instant::now() + timeout;
        let mut events = Vec::new();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "timed out waiting for reply id={cmd_id} (saw {} events: {events:?})",
                    events.len()
                ));
            }
            let frame = self.expect_frame(deadline - now)?;
            if frame.get("id").and_then(Value::as_u64) == Some(cmd_id as u64) {
                return Ok((frame, events));
            }
            if frame.get("event").is_some() {
                events.push(frame);
            } else {
                return Err(format!(
                    "received reply for unexpected id while waiting for id={cmd_id}: {frame}"
                ));
            }
        }
    }

    /// Send a command and require an `ok` reply (returning `ok` object).
    pub fn call_ok(&mut self, cmd: Value, timeout: Duration) -> Result<(Value, Vec<Value>), String> {
        let id = self.send_cmd(cmd)?;
        let (reply, events) = self.read_reply(id, timeout)?;
        if let Some(ok) = reply.get("ok") {
            Ok((ok.clone(), events))
        } else {
            Err(format!("expected ok reply for id={id}, got {reply}"))
        }
    }

    /// Send a command and require an `error` reply with expected `code`.
    pub fn call_err(
        &mut self,
        cmd: Value,
        expected_code: &str,
        timeout: Duration,
    ) -> Result<(Value, Vec<Value>), String> {
        let id = self.send_cmd(cmd)?;
        let (reply, events) = self.read_reply(id, timeout)?;
        let Some(err) = reply.get("error") else {
            return Err(format!(
                "expected error(code={expected_code:?}) for id={id}, got {reply}"
            ));
        };
        let actual = err.get("code").and_then(Value::as_str).unwrap_or("");
        if actual != expected_code {
            return Err(format!(
                "expected error code {expected_code:?}, got {actual:?} (full: {reply})"
            ));
        }
        Ok((err.clone(), events))
    }

    /// Read until an event matching `event_name` arrives within `timeout`.
    pub fn expect_event(
        &mut self,
        event_name: &str,
        timeout: Duration,
    ) -> Result<(Value, Vec<Value>), String> {
        let deadline = Instant::now() + timeout;
        let mut others = Vec::new();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "timed out after {timeout:?} waiting for event {event_name:?} (saw: {others:?})"
                ));
            }
            let frame = self.expect_frame(deadline - now)?;
            if frame.get("event").and_then(Value::as_str) == Some(event_name) {
                return Ok((frame, others));
            }
            others.push(frame);
        }
    }

    /// Verify that the Broker closes the connection within `timeout`.
    /// Allows an optional preceding `disconnected` event (validating its `code` if `expected_code` is `Some`).
    pub fn expect_closed(
        &mut self,
        timeout: Duration,
        expected_disconnect_code: Option<&str>,
    ) -> Result<Option<Value>, String> {
        let deadline = Instant::now() + timeout;
        let mut disconnect_event: Option<Value> = None;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "connection did not close within {timeout:?} (disconnect_event={disconnect_event:?})"
                ));
            }
            match self.read_frame(deadline - now) {
                Ok(ReadEvent::Eof) => return Ok(disconnect_event),
                Ok(ReadEvent::Timeout) => {
                    return Err(format!(
                        "connection did not close within {timeout:?} (disconnect_event={disconnect_event:?})"
                    ));
                }
                Ok(ReadEvent::Frame(f)) => {
                    if f.get("event").and_then(Value::as_str) == Some("disconnected") {
                        if let Some(want) = expected_disconnect_code {
                            let got = f.get("code").and_then(Value::as_str).unwrap_or("");
                            if got != want {
                                return Err(format!(
                                    "expected disconnected code {want:?}, got {got:?} ({f})"
                                ));
                            }
                        }
                        disconnect_event = Some(f);
                    } else {
                        return Err(format!(
                            "expected EOF or disconnected event, got unexpected frame: {f}"
                        ));
                    }
                }
                Err(e) => {
                    // Connection reset during abrupt Broker close is valid transport close.
                    if e.contains("connection reset") || e.contains("Broken pipe") {
                        return Ok(disconnect_event);
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Assert that NO frames arrive during `duration` (nor EOF).
    pub fn expect_silence(&mut self, duration: Duration) -> Result<(), String> {
        match self.read_frame(duration)? {
            ReadEvent::Timeout => Ok(()),
            ReadEvent::Eof => Err("unexpected EOF during expected silence".into()),
            ReadEvent::Frame(f) => Err(format!("expected silence for {duration:?}, got {f}")),
        }
    }

    /// Drain any frames that arrive within `duration` and return them.
    pub fn drain_for(&mut self, duration: Duration) -> Result<Vec<Value>, String> {
        let deadline = Instant::now() + duration;
        let mut out = Vec::new();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(out);
            }
            match self.read_frame(deadline - now)? {
                ReadEvent::Frame(f) => out.push(f),
                ReadEvent::Timeout | ReadEvent::Eof => return Ok(out),
            }
        }
    }
}
