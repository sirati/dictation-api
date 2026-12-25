//! System Under Test (SUT) discovery, external control hooks, and distinct-PID proxy helper.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::schema::SchemaSet;
use crate::validate::{validate_endpoint_doc, validate_ijson_object};
use crate::wire::{PeerRole, RawConn};

static PROXY_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub struct SutConfig {
    pub endpoint_path: Option<PathBuf>,
    pub consumer_sock: Option<PathBuf>,
    pub provider_sock: Option<PathBuf>,
    pub schemas: Option<SchemaSet>,
    pub focus_cmd: Option<String>,
    pub policy_cmd: Option<String>,
    pub broker_shutdown_cmd: Option<String>,
    pub broker_trigger_cmd: Option<String>,
    pub run_timeouts: bool,
    pub run_slow_timeouts: bool,
    pub use_distinct_pid_proxy: bool,
}

#[derive(Clone, Debug)]
pub struct ResolvedEndpoints {
    pub endpoint_path: Option<PathBuf>,
    pub endpoint_json: Option<Value>,
    pub broker_minor: Option<u32>,
    pub consumer_sock: Option<PathBuf>,
    pub provider_sock: Option<PathBuf>,
}

/// Resolve endpoint discovery path per RFC §3.2.
pub fn default_endpoint_path() -> Option<PathBuf> {
    if let Ok(home) = env::var("DICTATION_API_HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home).join("endpoint.json"));
        }
    }
    if let Ok(xdg) = env::var("XDG_RUNTIME_DIR") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("dictation-api").join("endpoint.json"));
        }
    }
    if let Ok(data) = env::var("XDG_DATA_HOME") {
        if !data.is_empty() {
            return Some(PathBuf::from(data).join("dictation-api").join("endpoint.json"));
        }
    }
    if let Ok(home) = env::var("HOME") {
        if !home.is_empty() {
            return Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("dictation-api")
                    .join("endpoint.json"),
            );
        }
    }
    None
}

pub fn resolve_endpoints(cfg: &SutConfig) -> Result<ResolvedEndpoints, String> {
    let ep_path = cfg.endpoint_path.clone().or_else(default_endpoint_path);
    let mut endpoint_json = None;
    let mut broker_minor = None;
    let mut consumer = cfg.consumer_sock.clone();
    let mut provider = cfg.provider_sock.clone();

    if let Some(ref p) = ep_path {
        if p.exists() {
            let raw = fs::read_to_string(p)
                .map_err(|e| format!("failed to read {}: {e}", p.display()))?;
            validate_ijson_object(&raw)
                .map_err(|e| format!("endpoint.json invalid I-JSON: {e}"))?;
            let val: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("endpoint.json parse error: {e}"))?;
            validate_endpoint_doc(&val)?;
            if let Some(ref schemas) = cfg.schemas {
                schemas.validate_endpoint(&val)?;
            }
            broker_minor = val.get("minor").and_then(Value::as_u64).map(|m| m as u32);
            if consumer.is_none() {
                consumer = val.get("consumer").and_then(Value::as_str).map(PathBuf::from);
            }
            if provider.is_none() {
                provider = val.get("provider").and_then(Value::as_str).map(PathBuf::from);
            }
            endpoint_json = Some(val);
        } else if cfg.endpoint_path.is_some() {
            return Err(format!("explicit --endpoint path does not exist: {}", p.display()));
        }
    }

    Ok(ResolvedEndpoints {
        endpoint_path: ep_path.filter(|p| p.exists()),
        endpoint_json,
        broker_minor,
        consumer_sock: consumer,
        provider_sock: provider,
    })
}

/// Outcome of calling an external SUT hook (`focus_cmd`, `policy_cmd`, etc.).
#[derive(Debug)]
pub enum HookOutcome {
    Ok,
    Unsupported(String),
    Failed(String),
}

pub fn run_hook(cmd_template: &str, args: &[&str]) -> HookOutcome {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(format!("{cmd_template} \"$@\""))
        .arg("--");
    for a in args {
        cmd.arg(a);
    }
    match cmd.output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            match code {
                0 => HookOutcome::Ok,
                2 => HookOutcome::Unsupported(if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("hook exited 2 (unsupported) for args {args:?}")
                }),
                _ => HookOutcome::Failed(format!(
                    "hook exited {code} for args {args:?}: stdout={stdout:?} stderr={stderr:?}"
                )),
            }
        }
        Err(e) => HookOutcome::Failed(format!("failed to execute hook {cmd_template:?}: {e}")),
    }
}

/// A separate OS child process that connects to the Broker's Unix socket on demand,
/// giving the Broker a genuine distinct OS PID (`SO_PEERCRED`) per logical Application Instance.
/// Multiple connections opened via the same `AppInstanceProxy` share that single OS PID.
pub struct AppInstanceProxy {
    child: Child,
    pid: u32,
    bridge_sock: PathBuf,
    role: PeerRole,
    schemas: Option<SchemaSet>,
}

impl AppInstanceProxy {
    pub fn spawn(
        target_sock: &Path,
        role: PeerRole,
        schemas: Option<SchemaSet>,
    ) -> Result<Self, String> {
        let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let seq = PROXY_SEQ.fetch_add(1, Ordering::Relaxed);
        let bridge_sock = env::temp_dir().join(format!(
            "ddp-conf-proxy-{}-{}.sock",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_file(&bridge_sock);

        let mut child = Command::new(exe)
            .arg("--internal-app-proxy")
            .arg(&bridge_sock)
            .arg(target_sock)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn internal proxy failed: {e}"))?;

        let pid = child.id();
        let stdout = child
            .stdout
            .take()
            .ok_or("internal proxy missing stdout pipe")?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("reading proxy readiness failed: {e}"))?;
        if line.trim() != "READY" {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("internal proxy failed to become ready: {line:?}"));
        }
        Ok(Self {
            child,
            pid,
            bridge_sock,
            role,
            schemas,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn connect(&self) -> Result<RawConn, String> {
        let stream = UnixStream::connect(&self.bridge_sock).map_err(|e| {
            format!(
                "connect to proxy bridge {} failed: {e}",
                self.bridge_sock.display()
            )
        })?;
        // Wait for 1-byte connect status from proxy (0x00 = connected, else error).
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|e| format!("set_read_timeout: {e}"))?;
        let mut ack = [0u8; 1];
        let mut s_ref = &stream;
        s_ref
            .read_exact(&mut ack)
            .map_err(|e| format!("proxy connect handshake failed: {e}"))?;
        if ack[0] != 0 {
            return Err(format!(
                "proxy failed to connect to target socket (status={})",
                ack[0]
            ));
        }
        stream
            .set_read_timeout(None)
            .map_err(|e| format!("clear read timeout: {e}"))?;
        Ok(RawConn::from_stream(stream, self.role, self.schemas.clone()))
    }
}

impl Drop for AppInstanceProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.bridge_sock);
    }
}

/// Entry point for `--internal-app-proxy <bridge_sock> <target_sock>`.
pub fn run_internal_app_proxy(bridge_sock: &Path, target_sock: &Path) -> Result<(), String> {
    let _ = fs::remove_file(bridge_sock);
    let listener = UnixListener::bind(bridge_sock)
        .map_err(|e| format!("proxy bind {} failed: {e}", bridge_sock.display()))?;
    println!("READY");
    let _ = std::io::stdout().flush();

    let target = target_sock.to_path_buf();
    for incoming in listener.incoming() {
        let Ok(mut bridge) = incoming else {
            break;
        };
        let target_clone = target.clone();
        thread::spawn(move || {
            let Ok(target_stream) = UnixStream::connect(&target_clone) else {
                let _ = bridge.write_all(&[1u8]);
                return;
            };
            if bridge.write_all(&[0u8]).is_err() {
                return;
            }
            let _ = bridge.flush();
            bridge_streams(bridge, target_stream);
        });
    }
    Ok(())
}

/// Bidirectional raw byte pipe between parent bridge socket and Broker target socket.
/// When parent closes/drops `bridge`, shuts down `target` (`Both`) immediately so the Broker
/// sees an authentic peer disconnect without hanging.
pub fn bridge_streams(bridge: UnixStream, target: UnixStream) {
    let (Ok(mut bridge_r), Ok(mut target_w)) = (bridge.try_clone(), target.try_clone()) else {
        return;
    };
    let mut target_r = target;
    let mut bridge_w = bridge;

    let t1 = thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match bridge_r.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = target_w.shutdown(Shutdown::Both);
                    break;
                }
                Ok(n) => {
                    if target_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut buf = [0u8; 8192];
    loop {
        match target_r.read(&mut buf) {
            Ok(0) | Err(_) => {
                let _ = bridge_w.shutdown(Shutdown::Write);
                break;
            }
            Ok(n) => {
                if bridge_w.write_all(&buf[..n]).is_err() {
                    let _ = target_r.shutdown(Shutdown::Both);
                    break;
                }
            }
        }
    }
    let _ = t1.join();
}

/// Wait briefly for a condition or clean teardown between tests.
pub fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}
