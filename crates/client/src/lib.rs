//! Two-sided DDP 0.1 client SDK for Consumer applications and speech Providers.

mod transport;

pub use dictation_protocol::*;

use dictation_protocol::wire::{
    BrokerMessage, FrameError, encode_command, encode_command_value, parse_broker_message,
    read_frame, validate_ijson,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::HashMap,
    io::{BufReader, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use transport::IpcStream;

/// Default timeout for Broker command replies (covers `START_TIMEOUT` and `END_INTENT_TIMEOUT`).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Bounded capacity of the inbound event channel per `Connection`.
const EVENT_CHANNEL_CAPACITY: usize = 512;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Frame(#[from] FrameError),
    #[error("{0}")]
    Validation(#[from] ValidationError),
    #[error("{0}")]
    Broker(#[from] ApiError),
    #[error("endpoint does not expose a {0:?} path")]
    MissingRoleEndpoint(Role),
    #[error("unsupported transport for this platform: {0:?}")]
    UnsupportedTransport(Transport),
    #[error("broker disconnected")]
    Disconnected,
    #[error("broker request timed out")]
    Timeout,
    #[error("invalid broker response: {0}")]
    InvalidResponse(String),
}

pub type Result<T> = std::result::Result<T, Error>;

type ReplyResult = std::result::Result<Value, ApiError>;
type Pending = Arc<Mutex<HashMap<u32, mpsc::Sender<ReplyResult>>>>;

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Resolve the per-user Broker runtime directory per RFC §3.2.
///
/// Order:
/// - `$DICTATION_API_HOME` if set and non-empty
/// - macOS: `$HOME/Library/Caches/dictation-api` (stays within the 104-byte `sun_path` limit)
/// - Windows: `%LOCALAPPDATA%\dictation-api`
/// - Linux/BSD: `$XDG_RUNTIME_DIR/dictation-api` -> `$XDG_DATA_HOME/dictation-api` ->
///   `$HOME/.local/share/dictation-api`
pub fn default_home() -> PathBuf {
    if let Some(path) = non_empty_env_path("DICTATION_API_HOME") {
        return path;
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = non_empty_env_path("HOME") {
            return home.join("Library/Caches/dictation-api");
        }
        let dirs = directories::BaseDirs::new().expect("user home directory");
        dirs.cache_dir().join("dictation-api")
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = non_empty_env_path("LOCALAPPDATA") {
            return local_app_data.join("dictation-api");
        }
        let dirs = directories::BaseDirs::new().expect("user local app data directory");
        dirs.data_local_dir().join("dictation-api")
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(runtime_dir) = non_empty_env_path("XDG_RUNTIME_DIR") {
            return runtime_dir.join("dictation-api");
        }
        if let Some(data_home) = non_empty_env_path("XDG_DATA_HOME") {
            return data_home.join("dictation-api");
        }
        if let Some(home) = non_empty_env_path("HOME") {
            return home.join(".local/share/dictation-api");
        }
        let dirs = directories::BaseDirs::new().expect("user home directory");
        dirs.data_local_dir().join("dictation-api")
    }
}

/// Default path to the per-user discovery file (`$DICTATION_API_HOME/endpoint.json`).
pub fn default_endpoint() -> PathBuf {
    default_home().join("endpoint.json")
}

/// Read, parse (strict I-JSON), and validate the Broker discovery file (RFC §3.2).
pub fn load_endpoint(path: Option<&Path>) -> Result<Endpoint> {
    let path = path.map(Path::to_path_buf).unwrap_or_else(default_endpoint);
    let bytes = std::fs::read(path)?;
    let value = validate_ijson(&bytes)?;
    let endpoint: Endpoint = serde_json::from_value(value)?;
    endpoint.validate()?;
    Ok(endpoint)
}

struct Inner {
    role: Role,
    writer: Mutex<IpcStream>,
    pending: Pending,
    events: Mutex<mpsc::Receiver<Value>>,
    next_id: AtomicU32,
    request_timeout_ms: AtomicU64,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Ok(stream) = self.writer.lock() {
            let _ = stream.shutdown();
        }
    }
}

/// Low-level local IPC connection to the Broker's Consumer or Provider endpoint.
#[derive(Clone)]
pub struct Connection(Arc<Inner>);

impl Connection {
    /// Connect to the Broker using the discovery file for `role` (`Consumer` or `Provider`).
    pub fn connect(role: Role, endpoint: Option<&Path>) -> Result<Self> {
        let ep = load_endpoint(endpoint)?;
        match ep.transport {
            #[cfg(unix)]
            Transport::Unix => {}
            #[cfg(windows)]
            Transport::NamedPipe => {}
            other => return Err(Error::UnsupportedTransport(other)),
        }
        let socket_path = ep
            .path_for(role)
            .ok_or(Error::MissingRoleEndpoint(role))?;
        Self::connect_path(role, Path::new(socket_path))
    }

    /// Connect directly to a local Unix socket or Windows Named Pipe path.
    pub fn connect_path(role: Role, socket_path: &Path) -> Result<Self> {
        let stream = IpcStream::connect(socket_path)?;
        let read_stream = stream.try_clone()?;
        let pending: Pending = Arc::default();
        let pending_reader = Arc::clone(&pending);
        let (events_tx, events_rx) = mpsc::sync_channel::<Value>(EVENT_CHANNEL_CAPACITY);

        std::thread::Builder::new()
            .name("dictation-api-reader".into())
            .spawn(move || {
                let mut reader = BufReader::new(read_stream);
                loop {
                    let frame = match read_frame(&mut reader) {
                        Ok(Some(bytes)) => bytes,
                        Ok(None) | Err(_) => break,
                    };
                    match parse_broker_message(&frame) {
                        Ok(BrokerMessage::Ok { id, ok }) => {
                            if let Some(tx) = pending_reader.lock().unwrap().remove(&id) {
                                let _ = tx.send(Ok(ok));
                            }
                        }
                        Ok(BrokerMessage::Error { id, error }) => {
                            if let Some(tx) = pending_reader.lock().unwrap().remove(&id) {
                                let _ = tx.send(Err(error));
                            }
                        }
                        Ok(BrokerMessage::Event { payload, .. }) => {
                            if events_tx.try_send(payload).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                // Wake all pending callers immediately; drop `events_tx` without fabricating
                // a synthetic `disconnected` event so abrupt EOF is distinguishable from a
                // Broker-emitted `disconnected(code)` notice (RFC §5.4.3, §8.2).
                pending_reader.lock().unwrap().clear();
                let _ = reader.get_ref().shutdown();
            })?;

        Ok(Self(Arc::new(Inner {
            role,
            writer: Mutex::new(stream),
            pending,
            events: Mutex::new(events_rx),
            next_id: AtomicU32::new(1),
            request_timeout_ms: AtomicU64::new(DEFAULT_REQUEST_TIMEOUT.as_millis() as u64),
        })))
    }

    pub fn role(&self) -> Role {
        self.0.role
    }

    pub fn set_request_timeout(&self, timeout: Duration) {
        let ms = timeout.as_millis().clamp(1, u64::MAX as u128) as u64;
        self.0.request_timeout_ms.store(ms, Ordering::Relaxed);
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.0.request_timeout_ms.load(Ordering::Relaxed))
    }

    fn send_and_wait<F>(&self, encode: F) -> Result<Value>
    where
        F: FnOnce(u32) -> std::result::Result<Vec<u8>, FrameError>,
    {
        let (sender, receiver) = mpsc::channel();
        let id = {
            let mut pending = self.0.pending.lock().unwrap();
            loop {
                let candidate = self.0.next_id.fetch_add(1, Ordering::Relaxed);
                if !pending.contains_key(&candidate) {
                    pending.insert(candidate, sender);
                    break candidate;
                }
            }
        };

        let encoded = match encode(id) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.0.pending.lock().unwrap().remove(&id);
                return Err(Error::Frame(err));
            }
        };

        let write_res = {
            let mut stream = self.0.writer.lock().unwrap();
            stream.write_all(&encoded).and_then(|()| stream.flush())
        };
        if let Err(err) = write_res {
            self.0.pending.lock().unwrap().remove(&id);
            return Err(Error::Io(err));
        }

        match receiver.recv_timeout(self.request_timeout()) {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(api_err)) => Err(Error::Broker(api_err)),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(Error::Disconnected),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.0.pending.lock().unwrap().remove(&id);
                Err(Error::Timeout)
            }
        }
    }

    /// Send a raw JSON request object (must contain `"op"` and must not contain `"id"`)
    /// and return the `"ok"` JSON object payload.
    pub fn request_value(&self, request: Value) -> Result<Value> {
        self.send_and_wait(|id| encode_command_value(id, request))
    }

    /// Send a typed request (e.g. `ConsumerRequest` or `ProviderRequest`) and decode the reply.
    pub fn request_typed<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        request: &Req,
    ) -> Result<Resp> {
        let ok = self.send_and_wait(|id| encode_command(id, request))?;
        serde_json::from_value(ok).map_err(|e| Error::InvalidResponse(e.to_string()))
    }

    /// Send a JSON-encoded request string (for FFI/language bindings) and return the `"ok"` JSON.
    pub fn request_json(&self, json: &str) -> Result<String> {
        let value = validate_ijson(json.as_bytes())?;
        let reply = self.request_value(value)?;
        Ok(serde_json::to_string(&reply)?)
    }

    /// Wait up to `timeout` for the next raw Broker event JSON object.
    ///
    /// Returns `Ok(None)` on timeout, or `Err(Error::Disconnected)` once the connection closes
    /// and all buffered events have been drained.
    pub fn next_raw_event(&self, timeout: Duration) -> Result<Option<Value>> {
        match self.0.events.lock().unwrap().recv_timeout(timeout) {
            Ok(event) => Ok(Some(event)),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(Error::Disconnected),
        }
    }

    /// Wait up to `timeout_ms` milliseconds for the next event serialized as JSON.
    pub fn next_event_json(&self, timeout_ms: u32) -> Result<Option<String>> {
        self.next_raw_event(Duration::from_millis(u64::from(timeout_ms)))?
            .map(|ev| serde_json::to_string(&ev).map_err(Error::from))
            .transpose()
    }

    /// Close the underlying IPC connection and stop the reader thread.
    pub fn close(&self) -> Result<()> {
        self.0.writer.lock().unwrap().shutdown()?;
        Ok(())
    }
}

fn resolve_hello_security_levels(
    connection: &Connection,
    levels: Option<Vec<String>>,
) -> Result<Vec<String>> {
    match levels {
        Some(levels) => {
            if let Err(err) = validate_security_level_list(&levels, "security_levels") {
                let _ = connection.close();
                return Err(Error::InvalidResponse(err.to_string()));
            }
            Ok(levels)
        }
        None => Ok(DEFAULT_SECURITY_LEVELS
            .iter()
            .map(|s| (*s).to_string())
            .collect()),
    }
}

/// High-level DDP 0.1 Consumer client (performs `hello` on `connect`).
#[derive(Clone)]
pub struct Consumer {
    connection: Connection,
    protocol_minor: u32,
    features: Vec<String>,
    security_levels: Vec<String>,
}

impl Consumer {
    /// Connect to the Consumer endpoint via `endpoint.json` (or default) and perform `hello`.
    pub fn connect(
        application: ApplicationInfo,
        features: Vec<String>,
        endpoint: Option<&Path>,
    ) -> Result<Self> {
        Self::connect_with_security(application, features, None, endpoint)
    }

    /// Connect to the Consumer endpoint via `endpoint.json` (or default) and perform `hello`
    /// with an optional standing `min_security` requirement (RFC §5.5, §6.1).
    pub fn connect_with_security(
        application: ApplicationInfo,
        features: Vec<String>,
        min_security: Option<String>,
        endpoint: Option<&Path>,
    ) -> Result<Self> {
        let connection = Connection::connect(Role::Consumer, endpoint)?;
        Self::from_connection_with_security(connection, application, features, min_security)
    }

    /// Connect directly to a Consumer socket/pipe path and perform `hello`.
    pub fn connect_path(
        application: ApplicationInfo,
        features: Vec<String>,
        socket_path: &Path,
    ) -> Result<Self> {
        Self::connect_path_with_security(application, features, None, socket_path)
    }

    /// Connect directly to a Consumer socket/pipe path and perform `hello`
    /// with an optional standing `min_security` requirement (RFC §5.5, §6.1).
    pub fn connect_path_with_security(
        application: ApplicationInfo,
        features: Vec<String>,
        min_security: Option<String>,
        socket_path: &Path,
    ) -> Result<Self> {
        let connection = Connection::connect_path(Role::Consumer, socket_path)?;
        Self::from_connection_with_security(connection, application, features, min_security)
    }

    /// Complete the Consumer `hello` handshake over an existing `Connection`.
    pub fn from_connection(
        connection: Connection,
        application: ApplicationInfo,
        features: Vec<String>,
    ) -> Result<Self> {
        Self::from_connection_with_security(connection, application, features, None)
    }

    /// Complete the Consumer `hello` handshake over an existing `Connection`
    /// with an optional standing `min_security` requirement (RFC §5.5, §6.1).
    pub fn from_connection_with_security(
        connection: Connection,
        application: ApplicationInfo,
        features: Vec<String>,
        min_security: Option<String>,
    ) -> Result<Self> {
        let reply: HelloReply = connection.request_typed(&ConsumerRequest::Hello {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            application,
            features,
            min_security,
        })?;
        if reply.major != PROTOCOL_MAJOR {
            let _ = connection.close();
            return Err(Error::InvalidResponse(format!(
                "unsupported broker major version {}",
                reply.major
            )));
        }
        let security_levels = resolve_hello_security_levels(&connection, reply.security_levels)?;
        Ok(Self {
            connection,
            protocol_minor: reply.minor,
            features: reply.features,
            security_levels,
        })
    }

    pub fn protocol_minor(&self) -> u32 {
        self.protocol_minor
    }

    pub fn features(&self) -> &[String] {
        &self.features
    }

    pub fn security_levels(&self) -> &[String] {
        &self.security_levels
    }

    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn close(&self) -> Result<()> {
        self.connection.close()
    }

    pub fn set_security(&self, min_security: Option<String>) -> Result<()> {
        let _: EmptyOk = self
            .connection
            .request_typed(&ConsumerRequest::SetSecurity { min_security })?;
        Ok(())
    }

    pub fn start(&self, context: Option<DictationContext>) -> Result<SessionSnapshot> {
        self.start_with_security(context, None)
    }

    pub fn start_with_security(
        &self,
        context: Option<DictationContext>,
        min_security: Option<String>,
    ) -> Result<SessionSnapshot> {
        self.connection.request_typed(&ConsumerRequest::Start {
            context,
            min_security,
        })
    }

    pub fn accept(
        &self,
        session: &str,
        context: Option<DictationContext>,
    ) -> Result<SessionSnapshot> {
        self.connection.request_typed(&ConsumerRequest::Accept {
            session: session.to_string(),
            context,
        })
    }

    pub fn decline(&self, session: &str) -> Result<()> {
        self.decline_with_security(session, None)
    }

    pub fn decline_with_security(
        &self,
        session: &str,
        min_security: Option<String>,
    ) -> Result<()> {
        let _: EmptyOk = self.connection.request_typed(&ConsumerRequest::Decline {
            session: session.to_string(),
            min_security,
        })?;
        Ok(())
    }

    pub fn query_active(&self) -> Result<bool> {
        let reply: ActiveStatusReply = self
            .connection
            .request_typed(&ConsumerRequest::QueryActive)?;
        Ok(reply.active)
    }

    pub fn claim(&self, context: Option<DictationContext>) -> Result<SessionSnapshot> {
        self.claim_with_security(context, None)
    }

    pub fn claim_with_security(
        &self,
        context: Option<DictationContext>,
        min_security: Option<String>,
    ) -> Result<SessionSnapshot> {
        self.connection.request_typed(&ConsumerRequest::Claim {
            context,
            min_security,
        })
    }

    pub fn context(&self, session: &str, context: Option<DictationContext>) -> Result<()> {
        let _: EmptyOk = self.connection.request_typed(&ConsumerRequest::Context {
            session: session.to_string(),
            context,
        })?;
        Ok(())
    }

    pub fn live_transcript_edit(
        &self,
        session: &str,
        edit: LiveTranscriptEdit,
    ) -> Result<()> {
        let _: EmptyOk = self
            .connection
            .request_typed(&ConsumerRequest::LiveTranscriptEdit {
                session: session.to_string(),
                edit,
            })?;
        Ok(())
    }

    pub fn end(&self, session: &str) -> Result<EndReply> {
        self.connection.request_typed(&ConsumerRequest::End {
            session: session.to_string(),
        })
    }

    pub fn ack(&self, session: &str, applied: bool, message: Option<String>) -> Result<()> {
        let _: EmptyOk = self.connection.request_typed(&ConsumerRequest::Ack {
            session: session.to_string(),
            applied,
            message,
        })?;
        Ok(())
    }

    pub fn cancel(
        &self,
        session: &str,
        code: Option<String>,
        message: Option<String>,
    ) -> Result<()> {
        let _: EmptyOk = self.connection.request_typed(&ConsumerRequest::Cancel {
            session: session.to_string(),
            code,
            message,
        })?;
        Ok(())
    }

    /// Wait up to `timeout` for the next DDP 0.1 `ConsumerEvent`.
    ///
    /// Unrecognized future/extension event names are ignored per RFC §4.2 rule 4.
    pub fn next_event(&self, timeout: Duration) -> Result<Option<ConsumerEvent>> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Some(val) = self.connection.next_raw_event(remaining)? else {
                return Ok(None);
            };
            let name = val
                .get("event")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::InvalidResponse("event missing string 'event' field".into()))?;
            if !ConsumerEvent::is_known_event_name(name) {
                continue;
            }
            let event: ConsumerEvent =
                serde_json::from_value(val).map_err(|e| Error::InvalidResponse(e.to_string()))?;
            return Ok(Some(event));
        }
    }

    /// Wait up to `timeout` for the next raw event JSON object, including extension events.
    pub fn next_raw_event(&self, timeout: Duration) -> Result<Option<Value>> {
        self.connection.next_raw_event(timeout)
    }
}

/// High-level DDP 0.1 Provider client (performs `hello` on `connect`).
#[derive(Clone)]
pub struct Provider {
    connection: Connection,
    role: ProviderRole,
    protocol_minor: u32,
    features: Vec<String>,
    security_levels: Vec<String>,
}

impl Provider {
    /// Connect to the Provider endpoint via `endpoint.json` (or default) as `ProviderRole::Capture`
    /// and perform `hello`.
    pub fn connect(
        name: impl Into<String>,
        features: Vec<String>,
        endpoint: Option<&Path>,
    ) -> Result<Self> {
        Self::connect_with_role(name, ProviderRole::Capture, features, endpoint)
    }

    /// Connect to the Provider endpoint via `endpoint.json` (or default) with an explicit `ProviderRole`
    /// and perform `hello`.
    pub fn connect_with_role(
        name: impl Into<String>,
        role: ProviderRole,
        features: Vec<String>,
        endpoint: Option<&Path>,
    ) -> Result<Self> {
        let connection = Connection::connect(Role::Provider, endpoint)?;
        Self::from_connection_with_role(connection, name, role, features)
    }

    /// Connect to the Provider endpoint via `endpoint.json` (or default) as `ProviderRole::Processor`
    /// and perform `hello`.
    pub fn connect_processor(
        name: impl Into<String>,
        features: Vec<String>,
        endpoint: Option<&Path>,
    ) -> Result<Self> {
        Self::connect_with_role(name, ProviderRole::Processor, features, endpoint)
    }

    /// Connect directly to a Provider socket/pipe path as `ProviderRole::Capture` and perform `hello`.
    pub fn connect_path(
        name: impl Into<String>,
        features: Vec<String>,
        socket_path: &Path,
    ) -> Result<Self> {
        Self::connect_path_with_role(name, ProviderRole::Capture, features, socket_path)
    }

    /// Connect directly to a Provider socket/pipe path with an explicit `ProviderRole` and perform `hello`.
    pub fn connect_path_with_role(
        name: impl Into<String>,
        role: ProviderRole,
        features: Vec<String>,
        socket_path: &Path,
    ) -> Result<Self> {
        let connection = Connection::connect_path(Role::Provider, socket_path)?;
        Self::from_connection_with_role(connection, name, role, features)
    }

    /// Connect directly to a Provider socket/pipe path as `ProviderRole::Processor` and perform `hello`.
    pub fn connect_processor_path(
        name: impl Into<String>,
        features: Vec<String>,
        socket_path: &Path,
    ) -> Result<Self> {
        Self::connect_path_with_role(name, ProviderRole::Processor, features, socket_path)
    }

    /// Complete the Provider `hello` handshake over an existing `Connection` as `ProviderRole::Capture`.
    pub fn from_connection(
        connection: Connection,
        name: impl Into<String>,
        features: Vec<String>,
    ) -> Result<Self> {
        Self::from_connection_with_role(connection, name, ProviderRole::Capture, features)
    }

    /// Complete the Provider `hello` handshake over an existing `Connection` with an explicit `ProviderRole`.
    pub fn from_connection_with_role(
        connection: Connection,
        name: impl Into<String>,
        role: ProviderRole,
        features: Vec<String>,
    ) -> Result<Self> {
        let reply: HelloReply = connection.request_typed(&ProviderRequest::Hello {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            name: name.into(),
            role: Some(role),
            features,
        })?;
        if reply.major != PROTOCOL_MAJOR {
            let _ = connection.close();
            return Err(Error::InvalidResponse(format!(
                "unsupported broker major version {}",
                reply.major
            )));
        }
        let security_levels = resolve_hello_security_levels(&connection, reply.security_levels)?;
        Ok(Self {
            connection,
            role,
            protocol_minor: reply.minor,
            features: reply.features,
            security_levels,
        })
    }

    pub fn role(&self) -> ProviderRole {
        self.role
    }

    pub fn protocol_minor(&self) -> u32 {
        self.protocol_minor
    }

    pub fn features(&self) -> &[String] {
        &self.features
    }

    pub fn security_levels(&self) -> &[String] {
        &self.security_levels
    }

    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn close(&self) -> Result<()> {
        self.connection.close()
    }

    pub fn begin(&self) -> Result<String> {
        let reply: BeginReply = self.connection.request_typed(&ProviderRequest::Begin)?;
        Ok(reply.session)
    }

    pub fn start_result(
        &self,
        session: &str,
        accepted: bool,
        message: Option<String>,
    ) -> Result<()> {
        let _: EmptyOk = self
            .connection
            .request_typed(&ProviderRequest::StartResult {
                session: session.to_string(),
                accepted,
                message,
            })?;
        Ok(())
    }

    pub fn visualization(&self, session: &str, frame: VisualizationFrame) -> Result<()> {
        let _: EmptyOk = self
            .connection
            .request_typed(&ProviderRequest::Visualization {
                session: session.to_string(),
                frame,
            })?;
        Ok(())
    }

    pub fn live_transcript(&self, session: &str, transcript: LiveTranscript) -> Result<()> {
        let _: EmptyOk = self
            .connection
            .request_typed(&ProviderRequest::LiveTranscript {
                session: session.to_string(),
                transcript,
            })?;
        Ok(())
    }

    pub fn status(&self, session: &str, status: ProviderStatus) -> Result<()> {
        let _: EmptyOk = self.connection.request_typed(&ProviderRequest::Status {
            session: session.to_string(),
            status,
        })?;
        Ok(())
    }

    pub fn heartbeat(&self, session: &str) -> Result<()> {
        let _: EmptyOk = self.connection.request_typed(&ProviderRequest::Heartbeat {
            session: session.to_string(),
        })?;
        Ok(())
    }

    pub fn resolve_end(
        &self,
        session: &str,
        request_id: u64,
        accepted: bool,
        code: Option<String>,
        message: Option<String>,
    ) -> Result<()> {
        let _: EmptyOk = self
            .connection
            .request_typed(&ProviderRequest::ResolveEnd {
                session: session.to_string(),
                request_id,
                accepted,
                code,
                message,
            })?;
        Ok(())
    }

    pub fn complete(&self, session: &str, transcript: Transcript) -> Result<()> {
        self.complete_with_options(session, transcript, None)
    }

    pub fn complete_with_options(
        &self,
        session: &str,
        transcript: Transcript,
        post_process: Option<bool>,
    ) -> Result<()> {
        let _: EmptyOk = self.connection.request_typed(&ProviderRequest::Complete {
            session: session.to_string(),
            transcript,
            post_process,
        })?;
        Ok(())
    }

    pub fn cancel(
        &self,
        session: &str,
        code: Option<String>,
        message: Option<String>,
    ) -> Result<()> {
        let _: EmptyOk = self.connection.request_typed(&ProviderRequest::Cancel {
            session: session.to_string(),
            code,
            message,
        })?;
        Ok(())
    }

    /// Wait up to `timeout` for the next DDP 0.1 `ProviderEvent`.
    ///
    /// Unrecognized future/extension event names are ignored per RFC §4.2 rule 4.
    pub fn next_event(&self, timeout: Duration) -> Result<Option<ProviderEvent>> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Some(val) = self.connection.next_raw_event(remaining)? else {
                return Ok(None);
            };
            let name = val
                .get("event")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::InvalidResponse("event missing string 'event' field".into()))?;
            if !ProviderEvent::is_known_event_name(name) {
                continue;
            }
            let event: ProviderEvent =
                serde_json::from_value(val).map_err(|e| Error::InvalidResponse(e.to_string()))?;
            return Ok(Some(event));
        }
    }

    /// Wait up to `timeout` for the next raw event JSON object, including extension events.
    pub fn next_raw_event(&self, timeout: Duration) -> Result<Option<Value>> {
        self.connection.next_raw_event(timeout)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use dictation_protocol::wire::{
        encode_error, encode_event, encode_ok, parse_raw_command, read_frame,
    };
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicUsize;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_sock_path(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ddp-client-test-{}-{}-{n}.sock",
            std::process::id(),
            label
        ))
    }

    #[test]
    fn load_endpoint_validates_discovery_file() {
        let dir = std::env::temp_dir().join(format!(
            "ddp-ep-test-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ep_path = dir.join("endpoint.json");

        std::fs::write(
            &ep_path,
            r#"{"major":0,"minor":1,"transport":"unix","consumer":"/tmp/c.sock","provider":"/tmp/p.sock"}"#,
        )
        .unwrap();
        let ep = load_endpoint(Some(&ep_path)).unwrap();
        assert_eq!(ep.major, 0);
        assert_eq!(ep.minor, 1);
        assert_eq!(ep.transport, Transport::Unix);

        // Duplicate key rejected by strict I-JSON
        std::fs::write(
            &ep_path,
            r#"{"major":0,"major":0,"minor":1,"transport":"unix","consumer":"/tmp/c.sock"}"#,
        )
        .unwrap();
        assert!(load_endpoint(Some(&ep_path)).is_err());

        // Unsupported major rejected
        std::fs::write(
            &ep_path,
            r#"{"major":1,"minor":0,"transport":"unix","consumer":"/tmp/c.sock"}"#,
        )
        .unwrap();
        assert!(load_endpoint(Some(&ep_path)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn consumer_full_flow_and_forward_compat_events() {
        let sock = temp_sock_path("consumer");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            // 1. hello
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(cmd.op, "hello");
            let req = cmd.parse_consumer_request().unwrap();
            assert!(matches!(req, ConsumerRequest::Hello { major: 0, minor: 1, .. }));
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &HelloReply {
                            major: 0,
                            minor: 1,
                            features: vec![FEATURE_CONTEXT.into(), FEATURE_END_INTENT.into()],
                            security_levels: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            // 2. query_active
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(cmd.parse_consumer_request().unwrap(), ConsumerRequest::QueryActive);
            stream
                .write_all(&encode_ok(cmd.id, &ActiveStatusReply { active: true }).unwrap())
                .unwrap();

            // 3. start
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert!(matches!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::Start {
                    context: Some(_),
                    min_security: None,
                }
            ));
            let snap = SessionSnapshot {
                session: "s-1".into(),
                provider: "Mock ASR".into(),
                security_level: Some(security_levels::ONLINE.into()),
                features: vec![FEATURE_CONTEXT.into(), FEATURE_END_INTENT.into()],
                status: SessionStatus::initial_capturing(),
                latest_transcript: None,
                last_edit_revision: None,
            };
            stream.write_all(&encode_ok(cmd.id, &snap).unwrap()).unwrap();

            // 4. context(None) MUST arrive with explicit "context": null
            let frame = read_frame(&mut reader).unwrap().unwrap();
            assert!(std::str::from_utf8(&frame).unwrap().contains(r#""context":null"#));
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::Context {
                    session: "s-1".into(),
                    context: None,
                }
            );
            stream.write_all(&encode_ok(cmd.id, &EmptyOk {}).unwrap()).unwrap();

            // 5. end -> rejected
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &EndReply {
                            accepted: false,
                            code: Some("user_continuing".into()),
                            message: Some("PTT held".into()),
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            // Emit an unrecognized future event followed by transcript + graceful disconnected
            stream
                .write_all(b"{\"event\":\"future_ext_event\",\"data\":123}\n")
                .unwrap();
            stream
                .write_all(
                    &encode_event(&ConsumerEvent::Transcript {
                        session: "s-1".into(),
                        transcript: Transcript {
                            text: "Hello world.".into(),
                            submit: false,
                            acked_edit_revision: None,
                        },
                    })
                    .unwrap(),
                )
                .unwrap();

            // 6. ack
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert!(matches!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::Ack { applied: true, .. }
            ));
            stream.write_all(&encode_ok(cmd.id, &EmptyOk {}).unwrap()).unwrap();

            // Graceful broker_shutdown event before closing
            stream
                .write_all(
                    &encode_event(&ConsumerEvent::Disconnected {
                        code: disconnected_codes::BROKER_SHUTDOWN.into(),
                        message: Some("bye".into()),
                    })
                    .unwrap(),
                )
                .unwrap();
        });

        let consumer = Consumer::connect_path(
            ApplicationInfo {
                id: "org.example.app".into(),
                name: "Example".into(),
                icon_png: None,
            },
            vec![
                FEATURE_CONTEXT.into(),
                FEATURE_END_INTENT.into(),
                FEATURE_VISUALIZATION.into(),
            ],
            &sock,
        )
        .unwrap();

        assert_eq!(consumer.protocol_minor(), 1);
        assert!(consumer.has_feature(FEATURE_CONTEXT));
        assert!(!consumer.has_feature(FEATURE_VISUALIZATION));

        assert!(consumer.query_active().unwrap());

        let snap = consumer
            .start(Some(DictationContext {
                field_kind: Some("prompt".into()),
                before_cursor: Some("Hi ".into()),
                ..Default::default()
            }))
            .unwrap();
        assert_eq!(snap.session, "s-1");

        consumer.context("s-1", None).unwrap();

        let end = consumer.end("s-1").unwrap();
        assert!(!end.accepted);
        assert_eq!(end.code.as_deref(), Some("user_continuing"));

        // Future unknown event skipped automatically; transcript arrives cleanly
        let ev = consumer.next_event(Duration::from_secs(2)).unwrap().unwrap();
        assert!(matches!(
            ev,
            ConsumerEvent::Transcript {
                ref session,
                ref transcript
            } if session == "s-1" && transcript.text == "Hello world."
        ));

        consumer.ack("s-1", true, None).unwrap();

        // Graceful disconnected event precedes Disconnected error
        let ev = consumer.next_event(Duration::from_secs(2)).unwrap().unwrap();
        assert!(matches!(
            ev,
            ConsumerEvent::Disconnected { ref code, .. } if code == disconnected_codes::BROKER_SHUTDOWN
        ));
        assert!(matches!(
            consumer.next_event(Duration::from_secs(2)),
            Err(Error::Disconnected)
        ));

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn abrupt_eof_does_not_fabricate_disconnected_event() {
        let sock = temp_sock_path("abrupt-eof");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &HelloReply {
                            major: 0,
                            minor: 1,
                            features: vec![],
                            security_levels: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();
            // Drop socket abruptly without sending `disconnected` event
        });

        let provider = Provider::connect_path("CrashTest", vec![], &sock).unwrap();
        assert!(matches!(
            provider.next_event(Duration::from_secs(2)),
            Err(Error::Disconnected)
        ));

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn provider_full_flow_and_out_of_order_replies() {
        let sock = temp_sock_path("provider");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            // hello
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &HelloReply {
                            major: 0,
                            minor: 1,
                            features: vec![
                                FEATURE_VISUALIZATION.into(),
                                FEATURE_LIVE_TRANSCRIPT.into(),
                                FEATURE_END_INTENT.into(),
                                FEATURE_CONTEXT.into(),
                            ],
                            security_levels: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            // Read two pipelined commands and answer them OUT OF ORDER
            let f1 = read_frame(&mut reader).unwrap().unwrap();
            let c1 = parse_raw_command(&f1).unwrap();
            let f2 = read_frame(&mut reader).unwrap().unwrap();
            let c2 = parse_raw_command(&f2).unwrap();

            // Reply to c2 first, then c1!
            let reply_for = |c: &dictation_protocol::wire::RawCommand| match c.op.as_str() {
                "begin" => encode_ok(c.id, &BeginReply { session: "s-99".into() }).unwrap(),
                "heartbeat" => encode_error(
                    c.id,
                    &ApiError::new(error_codes::UNKNOWN_SESSION, "Unknown session"),
                )
                .unwrap(),
                other => panic!("unexpected op {other}"),
            };
            stream.write_all(&reply_for(&c2)).unwrap();
            stream.write_all(&reply_for(&c1)).unwrap();

            // Emit ProviderEvent::Context(null) and EndRequested
            stream
                .write_all(
                    &encode_event(&ProviderEvent::Context {
                        session: "s-99".into(),
                        context: None,
                    })
                    .unwrap(),
                )
                .unwrap();
            stream
                .write_all(
                    &encode_event(&ProviderEvent::EndRequested {
                        session: "s-99".into(),
                        request_id: 1,
                    })
                    .unwrap(),
                )
                .unwrap();

            // Expect resolve_end and complete
            for _ in 0..2 {
                let f = read_frame(&mut reader).unwrap().unwrap();
                let c = parse_raw_command(&f).unwrap();
                c.parse_provider_request().unwrap();
                stream.write_all(&encode_ok(c.id, &EmptyOk {}).unwrap()).unwrap();
            }
        });

        let provider = Provider::connect_path(
            "Test ASR",
            vec![
                FEATURE_VISUALIZATION.into(),
                FEATURE_LIVE_TRANSCRIPT.into(),
                FEATURE_END_INTENT.into(),
                FEATURE_CONTEXT.into(),
            ],
            &sock,
        )
        .unwrap();

        // Fire two concurrent requests to verify out-of-order id correlation
        let p1 = provider.clone();
        let p2 = provider.clone();
        let t1 = std::thread::spawn(move || p1.begin());
        let t2 = std::thread::spawn(move || p2.heartbeat("nonexistent"));

        assert_eq!(t1.join().unwrap().unwrap(), "s-99");
        let err = t2.join().unwrap().unwrap_err();
        assert!(matches!(err, Error::Broker(ApiError { ref code, .. }) if code == error_codes::UNKNOWN_SESSION));

        let ev1 = provider.next_event(Duration::from_secs(2)).unwrap().unwrap();
        assert_eq!(
            ev1,
            ProviderEvent::Context {
                session: "s-99".into(),
                context: None,
            }
        );
        let ev2 = provider.next_event(Duration::from_secs(2)).unwrap().unwrap();
        assert_eq!(
            ev2,
            ProviderEvent::EndRequested {
                session: "s-99".into(),
                request_id: 1,
            }
        );

        provider.resolve_end("s-99", 1, true, None, None).unwrap();
        provider
            .complete(
                "s-99",
                Transcript {
                    text: "Done".into(),
                    submit: true,
                    acked_edit_revision: None,
                },
            )
            .unwrap();

        // Verify request_json round-trip on Connection (already tested via server exit)
        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn connection_request_json_and_next_event_json() {
        let sock = temp_sock_path("json-ffi");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let f = read_frame(&mut reader).unwrap().unwrap();
            let c = parse_raw_command(&f).unwrap();
            stream
                .write_all(&encode_ok(c.id, &ActiveStatusReply { active: false }).unwrap())
                .unwrap();
            stream
                .write_all(&encode_event(&ConsumerEvent::ActiveCleared).unwrap())
                .unwrap();
        });

        let conn = Connection::connect_path(Role::Consumer, &sock).unwrap();
        let reply = conn.request_json(r#"{"op":"query_active"}"#).unwrap();
        let v: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(v["active"], false);

        let ev = conn.next_event_json(2000).unwrap().unwrap();
        let v: Value = serde_json::from_str(&ev).unwrap();
        assert_eq!(v["event"], "active_cleared");

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn close_unblocks_inflight_request_and_missing_role_errors() {
        // Missing role endpoint check
        let dir = std::env::temp_dir().join(format!(
            "ddp-role-test-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ep_path = dir.join("endpoint.json");
        std::fs::write(
            &ep_path,
            r#"{"major":0,"minor":1,"transport":"unix","consumer":"/tmp/only-consumer.sock"}"#,
        )
        .unwrap();
        assert!(matches!(
            Connection::connect(Role::Provider, Some(&ep_path)),
            Err(Error::MissingRoleEndpoint(Role::Provider))
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // Close unblocks an in-flight request immediately
        let sock = temp_sock_path("close-unblock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            // Hold stream open without replying until client closes
            std::thread::sleep(Duration::from_millis(400));
        });

        let conn = Connection::connect_path(Role::Consumer, &sock).unwrap();
        let closer = conn.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let _ = closer.close();
        });

        let start = Instant::now();
        let res = conn.request_json(r#"{"op":"query_active"}"#);
        assert!(matches!(res, Err(Error::Disconnected)));
        assert!(start.elapsed() < Duration::from_secs(2));

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn consumer_live_transcript_edit_and_processor_provider_flow() {
        let consumer_sock = temp_sock_path("consumer-edit");
        let _ = std::fs::remove_file(&consumer_sock);
        let consumer_listener = UnixListener::bind(&consumer_sock).unwrap();

        let consumer_server = std::thread::spawn(move || {
            let (mut stream, _) = consumer_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            // hello
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &HelloReply {
                            major: 0,
                            minor: 1,
                            features: vec![
                                FEATURE_LIVE_TRANSCRIPT.into(),
                                FEATURE_LIVE_TRANSCRIPT_EDIT.into(),
                                FEATURE_CONTEXT.into(),
                            ],
                            security_levels: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            // live_transcript_edit
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::LiveTranscriptEdit {
                    session: "s-7".into(),
                    edit: LiveTranscriptEdit {
                        edit_revision: 1,
                        base_revision: 2,
                        text: "fixed RFC-Draft".into(),
                    },
                }
            );
            stream
                .write_all(&encode_ok(cmd.id, &EmptyOk {}).unwrap())
                .unwrap();
        });

        let consumer = Consumer::connect_path(
            ApplicationInfo {
                id: "org.example.editor".into(),
                name: "Editor".into(),
                icon_png: None,
            },
            vec![
                FEATURE_LIVE_TRANSCRIPT.into(),
                FEATURE_LIVE_TRANSCRIPT_EDIT.into(),
                FEATURE_CONTEXT.into(),
            ],
            &consumer_sock,
        )
        .unwrap();
        assert!(consumer.has_feature(FEATURE_LIVE_TRANSCRIPT_EDIT));
        consumer
            .live_transcript_edit(
                "s-7",
                LiveTranscriptEdit {
                    edit_revision: 1,
                    base_revision: 2,
                    text: "fixed RFC-Draft".into(),
                },
            )
            .unwrap();
        consumer_server.join().unwrap();
        let _ = std::fs::remove_file(&consumer_sock);

        // Processor provider handshake, process_session, live_transcript_edit event, complete_with_options
        let proc_sock = temp_sock_path("processor");
        let _ = std::fs::remove_file(&proc_sock);
        let proc_listener = UnixListener::bind(&proc_sock).unwrap();

        let proc_server = std::thread::spawn(move || {
            let (mut stream, _) = proc_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            // hello must declare role: processor
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert!(matches!(
                cmd.parse_provider_request().unwrap(),
                ProviderRequest::Hello {
                    role: Some(ProviderRole::Processor),
                    ..
                }
            ));
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &HelloReply {
                            major: 0,
                            minor: 1,
                            features: PROCESSING_FEATURES.iter().map(|s| (*s).to_string()).collect(),
                            security_levels: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            // Emit process_session and live_transcript_edit events
            stream
                .write_all(
                    &encode_event(&ProviderEvent::ProcessSession {
                        session: "s-7".into(),
                        transcript: Transcript {
                            text: "raw draft".into(),
                            submit: false,
                            acked_edit_revision: None,
                        },
                        last_revision: 2,
                        captured: true,
                        target: None,
                        context: Some(DictationContext {
                            field_kind: Some(field_kinds::COMMENT.into()),
                            items: Some(vec![ContextItem {
                                kind: context_item_kinds::QUOTED_EXCERPT.into(),
                                role: Some("assistant".into()),
                                label: None,
                                language: None,
                                text: "quoted".into(),
                            }]),
                            ..Default::default()
                        }),
                        latest_edit: Some(LiveTranscriptEdit {
                            edit_revision: 1,
                            base_revision: 2,
                            text: "fixed RFC-Draft".into(),
                        }),
                        features: PROCESSING_FEATURES.iter().map(|s| (*s).to_string()).collect(),
                    })
                    .unwrap(),
                )
                .unwrap();
            stream
                .write_all(
                    &encode_event(&ProviderEvent::LiveTranscriptEdit {
                        session: "s-7".into(),
                        edit: LiveTranscriptEdit {
                            edit_revision: 2,
                            base_revision: 3,
                            text: "fixed RFC-Draft!".into(),
                        },
                    })
                    .unwrap(),
                )
                .unwrap();

            // Expect complete_with_options(post_process = Some(false))
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(
                cmd.parse_provider_request().unwrap(),
                ProviderRequest::Complete {
                    session: "s-7".into(),
                    transcript: Transcript {
                        text: "Fixed RFC-Draft!".into(),
                        submit: false,
                        acked_edit_revision: Some(2),
                    },
                    post_process: Some(false),
                }
            );
            stream
                .write_all(&encode_ok(cmd.id, &EmptyOk {}).unwrap())
                .unwrap();
        });

        let processor = Provider::connect_processor_path(
            "LLM Cleanup",
            PROCESSING_FEATURES.iter().map(|s| (*s).to_string()).collect(),
            &proc_sock,
        )
        .unwrap();
        assert_eq!(processor.role(), ProviderRole::Processor);
        assert!(processor.has_feature(FEATURE_LIVE_TRANSCRIPT_EDIT));

        let ev1 = processor.next_event(Duration::from_secs(2)).unwrap().unwrap();
        assert!(matches!(
            ev1,
            ProviderEvent::ProcessSession {
                ref session,
                last_revision: 2,
                latest_edit: Some(_),
                ..
            } if session == "s-7"
        ));

        let ev2 = processor.next_event(Duration::from_secs(2)).unwrap().unwrap();
        assert!(matches!(
            ev2,
            ProviderEvent::LiveTranscriptEdit {
                ref session,
                ref edit
            } if session == "s-7" && edit.edit_revision == 2
        ));

        processor
            .complete_with_options(
                "s-7",
                Transcript {
                    text: "Fixed RFC-Draft!".into(),
                    submit: false,
                    acked_edit_revision: Some(2),
                },
                Some(false),
            )
            .unwrap();

        proc_server.join().unwrap();
        let _ = std::fs::remove_file(&proc_sock);
    }

    #[test]
    fn consumer_and_provider_security_level_apis() {
        let custom_levels = vec![
            "online".to_string(),
            "self_hosted".to_string(),
            "offline".to_string(),
        ];

        // Consumer with security levels + set_security + start/decline/claim_with_security + Offer.security_level
        let consumer_sock = temp_sock_path("consumer-security");
        let _ = std::fs::remove_file(&consumer_sock);
        let consumer_listener = UnixListener::bind(&consumer_sock).unwrap();
        let server_levels = custom_levels.clone();

        let consumer_server = std::thread::spawn(move || {
            let (mut stream, _) = consumer_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            // 1. hello with min_security
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert!(matches!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::Hello {
                    min_security: Some(ref level),
                    ..
                } if level == "self_hosted"
            ));
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &HelloReply {
                            major: 0,
                            minor: 1,
                            features: vec![],
                            security_levels: Some(server_levels),
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            // 2. set_security(Some("offline"))
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::SetSecurity {
                    min_security: Some("offline".into()),
                }
            );
            stream
                .write_all(&encode_ok(cmd.id, &EmptyOk {}).unwrap())
                .unwrap();

            // 3. set_security(None) MUST transmit explicit "min_security": null
            let frame = read_frame(&mut reader).unwrap().unwrap();
            assert!(
                std::str::from_utf8(&frame)
                    .unwrap()
                    .contains(r#""min_security":null"#)
            );
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::SetSecurity { min_security: None }
            );
            stream
                .write_all(&encode_ok(cmd.id, &EmptyOk {}).unwrap())
                .unwrap();

            // 4. start_with_security
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::Start {
                    context: None,
                    min_security: Some("offline".into()),
                }
            );
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &SessionSnapshot {
                            session: "s-sec-1".into(),
                            provider: "Local ASR".into(),
                            security_level: Some("offline".into()),
                            features: vec![],
                            status: SessionStatus::initial_capturing(),
                            latest_transcript: None,
                            last_edit_revision: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            // Emit Offer carrying security_level: "online"
            stream
                .write_all(
                    &encode_event(&ConsumerEvent::Offer {
                        session: "s-sec-2".into(),
                        provider: "Cloud ASR".into(),
                        security_level: Some("online".into()),
                        features: vec![],
                    })
                    .unwrap(),
                )
                .unwrap();

            // 5. decline_with_security
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::Decline {
                    session: "s-sec-2".into(),
                    min_security: Some("offline".into()),
                }
            );
            stream
                .write_all(&encode_ok(cmd.id, &EmptyOk {}).unwrap())
                .unwrap();

            // 6. claim_with_security
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            assert_eq!(
                cmd.parse_consumer_request().unwrap(),
                ConsumerRequest::Claim {
                    context: None,
                    min_security: Some("self_hosted".into()),
                }
            );
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &SessionSnapshot {
                            session: "s-sec-3".into(),
                            provider: "Self-Hosted ASR".into(),
                            security_level: Some("self_hosted".into()),
                            features: vec![],
                            status: SessionStatus::initial_capturing(),
                            latest_transcript: None,
                            last_edit_revision: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();
        });

        let consumer = Consumer::connect_path_with_security(
            ApplicationInfo {
                id: "org.example.vault".into(),
                name: "Vault".into(),
                icon_png: None,
            },
            vec![],
            Some("self_hosted".into()),
            &consumer_sock,
        )
        .unwrap();
        assert_eq!(consumer.security_levels(), custom_levels.as_slice());

        consumer.set_security(Some("offline".into())).unwrap();
        consumer.set_security(None).unwrap();

        let snap = consumer
            .start_with_security(None, Some("offline".into()))
            .unwrap();
        assert_eq!(snap.security_level.as_deref(), Some("offline"));

        let offer = consumer.next_event(Duration::from_secs(2)).unwrap().unwrap();
        assert!(matches!(
            offer,
            ConsumerEvent::Offer {
                ref session,
                ref security_level,
                ..
            } if session == "s-sec-2" && security_level.as_deref() == Some("online")
        ));

        consumer
            .decline_with_security("s-sec-2", Some("offline".into()))
            .unwrap();

        let claimed = consumer
            .claim_with_security(None, Some("self_hosted".into()))
            .unwrap();
        assert_eq!(claimed.session, "s-sec-3");
        assert_eq!(claimed.security_level.as_deref(), Some("self_hosted"));

        consumer_server.join().unwrap();
        let _ = std::fs::remove_file(&consumer_sock);

        // Provider receives security_levels (defaulting when omitted) and StartSession.reason
        let prov_sock = temp_sock_path("provider-security");
        let _ = std::fs::remove_file(&prov_sock);
        let prov_listener = UnixListener::bind(&prov_sock).unwrap();

        let prov_server = std::thread::spawn(move || {
            let (mut stream, _) = prov_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &HelloReply {
                            major: 0,
                            minor: 1,
                            features: vec![],
                            security_levels: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            stream
                .write_all(
                    &encode_event(&ProviderEvent::StartSession {
                        session: "s-sw-1".into(),
                        captured: false,
                        target: None,
                        context: None,
                        features: vec![],
                        reason: Some(start_reasons::SECURITY_SWITCH.into()),
                    })
                    .unwrap(),
                )
                .unwrap();
        });

        let provider = Provider::connect_path("Local ASR", vec![], &prov_sock).unwrap();
        assert_eq!(provider.security_levels(), DEFAULT_SECURITY_LEVELS);

        let ev = provider.next_event(Duration::from_secs(2)).unwrap().unwrap();
        assert!(matches!(
            ev,
            ProviderEvent::StartSession {
                ref session,
                ref reason,
                ..
            } if session == "s-sw-1" && reason.as_deref() == Some(start_reasons::SECURITY_SWITCH)
        ));

        prov_server.join().unwrap();
        let _ = std::fs::remove_file(&prov_sock);
    }

    #[test]
    fn hello_rejects_invalid_security_levels_from_broker() {
        let sock = temp_sock_path("bad-sec-levels");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let frame = read_frame(&mut reader).unwrap().unwrap();
            let cmd = parse_raw_command(&frame).unwrap();
            stream
                .write_all(
                    &encode_ok(
                        cmd.id,
                        &HelloReply {
                            major: 0,
                            minor: 1,
                            features: vec![],
                            security_levels: Some(vec!["online".into(), "online".into()]),
                        },
                    )
                    .unwrap(),
                )
                .unwrap();
        });

        let res = Consumer::connect_path(
            ApplicationInfo {
                id: "org.example.app".into(),
                name: "App".into(),
                icon_png: None,
            },
            vec![],
            &sock,
        );
        assert!(matches!(res, Err(Error::InvalidResponse(_))));

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }
}
