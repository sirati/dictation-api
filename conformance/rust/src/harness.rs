//! Conformance test runner, metadata registry, and thin test environment helpers.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::sut::{
    resolve_endpoints, run_hook, AppInstanceProxy, HookOutcome, ResolvedEndpoints, SutConfig,
};
use crate::validate::{
    validate_hello_reply, validate_session_snapshot, validate_start_session,
};
use crate::wire::{PeerRole, RawConn};

pub const SHORT_TIMEOUT: Duration = Duration::from_secs(2);

pub const CORE_FEATURES: &[&str] = &[
    "visualization",
    "live_transcript",
    "live_transcript_edit",
    "end_intent",
    "context",
];

#[derive(Clone, Copy, Debug, Default)]
pub struct TestRequirements {
    pub consumer_sock: bool,
    pub provider_sock: bool,
    pub endpoint_file: bool,
    pub focus_hook: bool,
    pub policy_hook: bool,
    pub broker_shutdown_hook: bool,
    pub broker_trigger_hook: bool,
    pub timeout_1s_to_10s: bool,
    pub timeout_slow_30s: bool,
}

impl TestRequirements {
    pub const fn consumer() -> Self {
        Self {
            consumer_sock: true,
            provider_sock: false,
            endpoint_file: false,
            focus_hook: false,
            policy_hook: false,
            broker_shutdown_hook: false,
            broker_trigger_hook: false,
            timeout_1s_to_10s: false,
            timeout_slow_30s: false,
        }
    }

    pub const fn provider() -> Self {
        Self {
            consumer_sock: false,
            provider_sock: true,
            endpoint_file: false,
            focus_hook: false,
            policy_hook: false,
            broker_shutdown_hook: false,
            broker_trigger_hook: false,
            timeout_1s_to_10s: false,
            timeout_slow_30s: false,
        }
    }

    pub const fn both() -> Self {
        Self {
            consumer_sock: true,
            provider_sock: true,
            endpoint_file: false,
            focus_hook: false,
            policy_hook: false,
            broker_shutdown_hook: false,
            broker_trigger_hook: false,
            timeout_1s_to_10s: false,
            timeout_slow_30s: false,
        }
    }

    pub const fn both_focus() -> Self {
        Self {
            consumer_sock: true,
            provider_sock: true,
            endpoint_file: false,
            focus_hook: true,
            policy_hook: false,
            broker_shutdown_hook: false,
            broker_trigger_hook: false,
            timeout_1s_to_10s: false,
            timeout_slow_30s: false,
        }
    }

    pub const fn with_endpoint(mut self) -> Self {
        self.endpoint_file = true;
        self
    }

    pub const fn with_focus(mut self) -> Self {
        self.focus_hook = true;
        self
    }

    pub const fn with_policy(mut self) -> Self {
        self.policy_hook = true;
        self
    }

    pub const fn with_shutdown(mut self) -> Self {
        self.broker_shutdown_hook = true;
        self
    }

    pub const fn with_trigger(mut self) -> Self {
        self.broker_trigger_hook = true;
        self
    }

    pub const fn with_timeout(mut self) -> Self {
        self.timeout_1s_to_10s = true;
        self
    }

    pub const fn with_slow_timeout(mut self) -> Self {
        self.timeout_slow_30s = true;
        self
    }

    pub fn tags(&self) -> Vec<&'static str> {
        let mut t = Vec::new();
        if self.endpoint_file {
            t.push("endpoint-file");
        }
        if self.consumer_sock {
            t.push("consumer");
        }
        if self.provider_sock {
            t.push("provider");
        }
        if self.focus_hook {
            t.push("focus-hook");
        }
        if self.policy_hook {
            t.push("policy-hook");
        }
        if self.broker_shutdown_hook {
            t.push("shutdown-hook");
        }
        if self.broker_trigger_hook {
            t.push("trigger-hook");
        }
        if self.timeout_1s_to_10s {
            t.push("timeout");
        }
        if self.timeout_slow_30s {
            t.push("slow-timeout");
        }
        t
    }
}

#[derive(Debug)]
pub enum TestOutcome {
    Pass,
    Fail(String),
    Skip(String),
}

pub type TestFn = fn(&mut TestEnv) -> TestOutcome;

pub struct TestCase {
    pub id: &'static str,
    pub section: &'static str,
    pub title: &'static str,
    pub rfc_ref: &'static str,
    pub req: TestRequirements,
    pub run: TestFn,
}

/// Helper handle representing a Consumer Application Instance (either a distinct-PID child
/// proxy or direct connections sharing the test runner PID).
pub struct ConsumerApp {
    pub slot: String,
    proxy: Option<AppInstanceProxy>,
    sock_path: std::path::PathBuf,
    schemas: Option<crate::schema::SchemaSet>,
}

impl ConsumerApp {
    pub fn pid(&self) -> u32 {
        self.proxy
            .as_ref()
            .map_or_else(std::process::id, AppInstanceProxy::pid)
    }

    pub fn connect(&self) -> Result<RawConn, String> {
        if let Some(ref p) = self.proxy {
            p.connect()
        } else {
            RawConn::connect(&self.sock_path, PeerRole::Consumer, self.schemas.clone())
        }
    }
}

pub struct TestEnv {
    pub cfg: SutConfig,
    pub ep: ResolvedEndpoints,
}

impl TestEnv {
    pub fn consumer_sock(&self) -> Result<&Path, String> {
        self.ep
            .consumer_sock
            .as_deref()
            .ok_or_else(|| "consumer socket path unavailable".into())
    }

    pub fn provider_sock(&self) -> Result<&Path, String> {
        self.ep
            .provider_sock
            .as_deref()
            .ok_or_else(|| "provider socket path unavailable".into())
    }

    pub fn connect_consumer(&self) -> Result<RawConn, String> {
        RawConn::connect(
            self.consumer_sock()?,
            PeerRole::Consumer,
            self.cfg.schemas.clone(),
        )
    }

    pub fn connect_provider(&self) -> Result<RawConn, String> {
        RawConn::connect(
            self.provider_sock()?,
            PeerRole::Provider,
            self.cfg.schemas.clone(),
        )
    }

    /// Spawn a distinct-PID Consumer Application Instance (`app_a`, `app_b`, etc.).
    pub fn spawn_consumer_app(&self, slot: &str) -> Result<ConsumerApp, String> {
        let sock = self.consumer_sock()?.to_path_buf();
        let proxy = if self.cfg.use_distinct_pid_proxy {
            Some(AppInstanceProxy::spawn(
                &sock,
                PeerRole::Consumer,
                self.cfg.schemas.clone(),
            )?)
        } else {
            None
        };
        Ok(ConsumerApp {
            slot: slot.to_string(),
            proxy,
            sock_path: sock,
            schemas: self.cfg.schemas.clone(),
        })
    }

    /// Focus a ConsumerApp via `--focus-cmd`. Returns `Err(TestOutcome::Skip/Fail)` on non-zero.
    pub fn focus_app(&self, app: &ConsumerApp) -> Result<(), TestOutcome> {
        let cmd = self
            .cfg
            .focus_cmd
            .as_deref()
            .ok_or_else(|| TestOutcome::Skip("requires --focus-cmd / DDP_TEST_FOCUS_CMD".into()))?;
        let pid_str = app.pid().to_string();
        match run_hook(cmd, &["focus", &app.slot, &pid_str]) {
            HookOutcome::Ok => Ok(()),
            HookOutcome::Unsupported(msg) => Err(TestOutcome::Skip(msg)),
            HookOutcome::Failed(msg) => Err(TestOutcome::Fail(msg)),
        }
    }

    pub fn refocus_internal(&self, app: &ConsumerApp) -> Result<(), TestOutcome> {
        let cmd = self
            .cfg
            .focus_cmd
            .as_deref()
            .ok_or_else(|| TestOutcome::Skip("requires --focus-cmd / DDP_TEST_FOCUS_CMD".into()))?;
        let pid_str = app.pid().to_string();
        match run_hook(cmd, &["refocus_internal", &app.slot, &pid_str]) {
            HookOutcome::Ok => Ok(()),
            HookOutcome::Unsupported(msg) => Err(TestOutcome::Skip(msg)),
            HookOutcome::Failed(msg) => Err(TestOutcome::Fail(msg)),
        }
    }

    pub fn unfocus(&self) -> Result<(), TestOutcome> {
        let cmd = self
            .cfg
            .focus_cmd
            .as_deref()
            .ok_or_else(|| TestOutcome::Skip("requires --focus-cmd / DDP_TEST_FOCUS_CMD".into()))?;
        match run_hook(cmd, &["unfocus"]) {
            HookOutcome::Ok => Ok(()),
            HookOutcome::Unsupported(msg) => Err(TestOutcome::Skip(msg)),
            HookOutcome::Failed(msg) => Err(TestOutcome::Fail(msg)),
        }
    }

    pub fn policy(&self, args: &[&str]) -> Result<(), TestOutcome> {
        let cmd = self.cfg.policy_cmd.as_deref().ok_or_else(|| {
            TestOutcome::Skip("requires --policy-cmd / DDP_TEST_POLICY_CMD".into())
        })?;
        match run_hook(cmd, args) {
            HookOutcome::Ok => Ok(()),
            HookOutcome::Unsupported(msg) => Err(TestOutcome::Skip(msg)),
            HookOutcome::Failed(msg) => Err(TestOutcome::Fail(msg)),
        }
    }

    pub fn policy_reset_best_effort(&self) {
        if let Some(ref cmd) = self.cfg.policy_cmd {
            let _ = run_hook(cmd, &["reset"]);
        }
    }

    pub fn trigger_broker_session(&self) -> Result<(), TestOutcome> {
        let cmd = self.cfg.broker_trigger_cmd.as_deref().ok_or_else(|| {
            TestOutcome::Skip("requires --broker-trigger-cmd / DDP_TEST_BROKER_TRIGGER_CMD".into())
        })?;
        match run_hook(cmd, &["trigger"]) {
            HookOutcome::Ok => Ok(()),
            HookOutcome::Unsupported(msg) => Err(TestOutcome::Skip(msg)),
            HookOutcome::Failed(msg) => Err(TestOutcome::Fail(msg)),
        }
    }

    pub fn trigger_broker_shutdown(&self) -> Result<(), TestOutcome> {
        let cmd = self.cfg.broker_shutdown_cmd.as_deref().ok_or_else(|| {
            TestOutcome::Skip(
                "requires --broker-shutdown-cmd / DDP_TEST_BROKER_SHUTDOWN_CMD".into(),
            )
        })?;
        match run_hook(cmd, &["shutdown"]) {
            HookOutcome::Ok => Ok(()),
            HookOutcome::Unsupported(msg) => Err(TestOutcome::Skip(msg)),
            HookOutcome::Failed(msg) => Err(TestOutcome::Fail(msg)),
        }
    }
}

/// RAII guard that restores Broker policy defaults (`reset`) on scope exit.
pub struct PolicyResetGuard<'a> {
    env: &'a TestEnv,
}

impl<'a> PolicyResetGuard<'a> {
    pub fn new(env: &'a TestEnv) -> Self {
        Self { env }
    }
}

impl Drop for PolicyResetGuard<'_> {
    fn drop(&mut self) {
        self.env.policy_reset_best_effort();
    }
}

// --- Tiny explicit wire helpers shared across tests (zero hidden state) ---

pub fn consumer_hello(
    conn: &mut RawConn,
    app_id: &str,
    app_name: &str,
    features: &[&str],
) -> Result<Vec<String>, String> {
    let (feats, _) = consumer_hello_with_security(conn, app_id, app_name, features, None)?;
    Ok(feats)
}

pub fn consumer_hello_with_security(
    conn: &mut RawConn,
    app_id: &str,
    app_name: &str,
    features: &[&str],
    min_security: Option<&str>,
) -> Result<(Vec<String>, Option<Vec<String>>), String> {
    let mut cmd = json!({
        "op": "hello",
        "major": 0,
        "minor": 1,
        "application": { "id": app_id, "name": app_name },
        "features": features,
    });
    if let Some(ms) = min_security {
        cmd.as_object_mut()
            .unwrap()
            .insert("min_security".into(), Value::from(ms));
    }
    let (ok, _) = conn.call_ok(cmd, SHORT_TIMEOUT)?;
    let (_, feats, sec_levels) = validate_hello_reply(&ok)?;
    Ok((feats, sec_levels))
}

pub fn provider_hello(
    conn: &mut RawConn,
    name: &str,
    features: &[&str],
) -> Result<Vec<String>, String> {
    provider_hello_with_role(conn, name, None, features)
}

pub fn provider_hello_with_role(
    conn: &mut RawConn,
    name: &str,
    role: Option<&str>,
    features: &[&str],
) -> Result<Vec<String>, String> {
    let (feats, _) = provider_hello_full(conn, name, role, features)?;
    Ok(feats)
}

pub fn provider_hello_full(
    conn: &mut RawConn,
    name: &str,
    role: Option<&str>,
    features: &[&str],
) -> Result<(Vec<String>, Option<Vec<String>>), String> {
    let mut cmd = json!({
        "op": "hello",
        "major": 0,
        "minor": 1,
        "name": name,
        "features": features,
    });
    if let Some(r) = role {
        cmd.as_object_mut()
            .unwrap()
            .insert("role".into(), Value::from(r));
    }
    let (ok, _) = conn.call_ok(cmd, SHORT_TIMEOUT)?;
    let (_, feats, sec_levels) = validate_hello_reply(&ok)?;
    Ok((feats, sec_levels))
}

/// Run a complete Consumer `start` -> Provider `start_session` -> `start_result(true)` handshake,
/// returning `(session_id, SessionSnapshot, start_session_event)`.
pub fn start_captured_session(
    consumer: &mut RawConn,
    provider: &mut RawConn,
    context: Option<Value>,
) -> Result<(String, Value, Value), String> {
    let mut cmd = json!({ "op": "start" });
    if let Some(ctx) = context {
        cmd.as_object_mut().unwrap().insert("context".into(), ctx);
    }
    let start_id = consumer.send_cmd(cmd)?;
    let (start_ev, _) = provider.expect_event("start_session", SHORT_TIMEOUT)?;
    validate_start_session(&start_ev)?;
    let sid = start_ev
        .get("session")
        .and_then(Value::as_str)
        .ok_or("start_session missing session")?
        .to_string();
    let (_, _) = provider.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        SHORT_TIMEOUT,
    )?;
    let (reply, _) = consumer.read_reply(start_id, SHORT_TIMEOUT)?;
    let snap = reply
        .get("ok")
        .cloned()
        .ok_or_else(|| format!("start did not reply ok: {reply}"))?;
    validate_session_snapshot(&snap)?;
    Ok((sid, snap, start_ev))
}

/// Check if a feature list contains a given feature name.
pub fn has_feature(features: &[String], name: &str) -> bool {
    features.iter().any(|f| f == name)
}

/// Check if test requirements are satisfied by `cfg` and `ep`; returns `Some(skip_reason)` if not.
pub fn check_requirements(
    req: &TestRequirements,
    cfg: &SutConfig,
    ep: &ResolvedEndpoints,
) -> Option<String> {
    if req.endpoint_file && ep.endpoint_path.is_none() {
        return Some("no endpoint.json file available".into());
    }
    if req.consumer_sock && ep.consumer_sock.is_none() {
        return Some("no consumer socket path configured or discovered".into());
    }
    if req.provider_sock && ep.provider_sock.is_none() {
        return Some("no provider socket path configured or discovered".into());
    }
    if req.focus_hook && cfg.focus_cmd.is_none() {
        return Some("requires --focus-cmd (or DDP_TEST_FOCUS_CMD)".into());
    }
    if req.policy_hook && cfg.policy_cmd.is_none() {
        return Some("requires --policy-cmd (or DDP_TEST_POLICY_CMD)".into());
    }
    if req.broker_shutdown_hook && cfg.broker_shutdown_cmd.is_none() {
        return Some("requires --broker-shutdown-cmd (or DDP_TEST_BROKER_SHUTDOWN_CMD)".into());
    }
    if req.broker_trigger_hook && cfg.broker_trigger_cmd.is_none() {
        return Some("requires --broker-trigger-cmd (or DDP_TEST_BROKER_TRIGGER_CMD)".into());
    }
    if req.timeout_slow_30s && !cfg.run_slow_timeouts {
        return Some("slow timeout (>=30s); pass --run-slow-timeouts to execute".into());
    }
    if req.timeout_1s_to_10s && !(cfg.run_timeouts || cfg.run_slow_timeouts) {
        return Some("protocol timeout test (1s-10s); pass --run-timeouts or --run-slow-timeouts".into());
    }
    None
}

#[derive(Debug)]
pub struct RunSummary {
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub results: Vec<Value>,
}

pub fn run_suite(
    cases: &[TestCase],
    cfg: &SutConfig,
    filter: Option<&str>,
    section_filter: Option<&str>,
    json_output: bool,
) -> Result<RunSummary, String> {
    let ep = resolve_endpoints(cfg)?;
    let mut env = TestEnv {
        cfg: cfg.clone(),
        ep,
    };

    let selected: Vec<&TestCase> = cases
        .iter()
        .filter(|tc| matches_filters(tc, filter, section_filter))
        .collect();

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut results = Vec::with_capacity(selected.len());

    for tc in selected {
        if let Some(reason) = check_requirements(&tc.req, &env.cfg, &env.ep) {
            skipped += 1;
            if !json_output {
                println!("SKIP  [{}] {} — {}", tc.section, tc.id, reason);
            }
            results.push(json!({
                "id": tc.id,
                "section": tc.section,
                "title": tc.title,
                "status": "skip",
                "reason": reason,
            }));
            continue;
        }

        // Reset external hooks cleanly before each test when available.
        if let Some(ref pcmd) = env.cfg.policy_cmd {
            let _ = run_hook(pcmd, &["reset"]);
        }
        if let Some(ref fcmd) = env.cfg.focus_cmd {
            let _ = run_hook(fcmd, &["unfocus"]);
        }

        let started = Instant::now();
        let outcome = (tc.run)(&mut env);
        let elapsed_ms = started.elapsed().as_millis() as u64;

        // Best-effort policy reset after test.
        if let Some(ref pcmd) = env.cfg.policy_cmd {
            let _ = run_hook(pcmd, &["reset"]);
        }

        match outcome {
            TestOutcome::Pass => {
                passed += 1;
                if !json_output {
                    println!("PASS  [{}] {} ({elapsed_ms} ms)", tc.section, tc.id);
                }
                results.push(json!({
                    "id": tc.id,
                    "section": tc.section,
                    "title": tc.title,
                    "status": "pass",
                    "duration_ms": elapsed_ms,
                }));
            }
            TestOutcome::Skip(reason) => {
                skipped += 1;
                if !json_output {
                    println!("SKIP  [{}] {} — {}", tc.section, tc.id, reason);
                }
                results.push(json!({
                    "id": tc.id,
                    "section": tc.section,
                    "title": tc.title,
                    "status": "skip",
                    "reason": reason,
                    "duration_ms": elapsed_ms,
                }));
            }
            TestOutcome::Fail(msg) => {
                failed += 1;
                if !json_output {
                    println!("FAIL  [{}] {} ({elapsed_ms} ms)\n      {}", tc.section, tc.id, msg);
                }
                results.push(json!({
                    "id": tc.id,
                    "section": tc.section,
                    "title": tc.title,
                    "status": "fail",
                    "error": msg,
                    "duration_ms": elapsed_ms,
                }));
            }
        }
    }

    if json_output {
        let report = json!({
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "total": passed + failed + skipped,
            "results": results,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "\nSummary: {} passed, {} failed, {} skipped ({} total)",
            passed,
            failed,
            skipped,
            passed + failed + skipped
        );
    }

    Ok(RunSummary {
        passed,
        failed,
        skipped,
        results,
    })
}

pub fn matches_filters(
    tc: &TestCase,
    filter: Option<&str>,
    section_filter: Option<&str>,
) -> bool {
    if let Some(sec) = section_filter {
        let norm_req = sec.trim_start_matches('§');
        let norm_tc = tc.section.trim_start_matches('§');
        let matches_sec = norm_tc == norm_req
            || norm_tc
                .strip_prefix(norm_req)
                .is_some_and(|rest| rest.starts_with('.'));
        if !matches_sec {
            return false;
        }
    }
    if let Some(f) = filter {
        let fl = f.to_lowercase();
        let hay = format!("{} {} {} {}", tc.id, tc.section, tc.title, tc.rfc_ref).to_lowercase();
        if !hay.contains(&fl) {
            return false;
        }
    }
    true
}

pub fn print_list(cases: &[TestCase], filter: Option<&str>, section_filter: Option<&str>) {
    let mut by_major: BTreeMap<String, usize> = BTreeMap::new();
    let mut shown = 0usize;
    for tc in cases {
        if !matches_filters(tc, filter, section_filter) {
            continue;
        }
        shown += 1;
        let major = tc
            .section
            .trim_start_matches('§')
            .split('.')
            .next()
            .unwrap_or("?")
            .to_string();
        *by_major.entry(major).or_insert(0) += 1;
        let tags = tc.req.tags().join(",");
        println!(
            "{:<48} {:<6} [{}] {}",
            tc.id, tc.section, tags, tc.title
        );
    }
    println!("\nTotal listed: {shown}");
    print!("By RFC section:");
    for (sec, cnt) in by_major {
        print!(" §{sec}={cnt}");
    }
    println!();
}

/// Convenience macro for concise, readable fail/skip returns inside small test functions.
#[macro_export]
macro_rules! check {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return $crate::harness::TestOutcome::Fail(format!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! try_fail {
    ($expr:expr) => {
        match $expr {
            Ok(v) => v,
            Err(e) => return $crate::harness::TestOutcome::Fail(e.to_string()),
        }
    };
}

#[macro_export]
macro_rules! try_outcome {
    ($expr:expr) => {
        match $expr {
            Ok(v) => v,
            Err(outcome) => return outcome,
        }
    };
}
