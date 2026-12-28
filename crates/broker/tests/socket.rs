#![cfg(unix)]

use dictation_api::{
    ApplicationInfo, CORE_FEATURES, Consumer, ConsumerEvent, ContextItem, DictationContext,
    FEATURE_CONTEXT, FEATURE_END_INTENT, FEATURE_LIVE_TRANSCRIPT, FEATURE_LIVE_TRANSCRIPT_EDIT,
    FEATURE_VISUALIZATION, LiveTranscript, LiveTranscriptEdit, Provider, ProviderEvent,
    ProviderStatus, SessionPhase, Transcript, VisualizationFrame, load_endpoint,
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};

struct Broker {
    child: Child,
    endpoint: PathBuf,
    control: PathBuf,
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_broker(home: &Path, with_control: bool) -> Broker {
    let control = home.join("control.sock");
    let mut cmd = Command::new(
        std::env::var_os("DICTATION_BROKER_EXE")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_dictation-broker").into()),
    );
    cmd.arg("run")
        .env("DICTATION_API_NO_NATIVE_FOCUS", "1")
        .env("DICTATION_API_NO_DBUS", "1")
        .env("DICTATION_API_HOME", home);
    if with_control {
        cmd.env("DICTATION_BROKER_TEST_CONTROL_SOCK", &control);
    }
    let child = cmd.spawn().unwrap();
    let endpoint = home.join("endpoint.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !endpoint.exists() || (with_control && !control.exists()) {
        assert!(Instant::now() < deadline, "broker startup timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
    Broker {
        child,
        endpoint,
        control,
    }
}

fn control_call(sock: &Path, req: Value) -> Value {
    let mut stream = UnixStream::connect(sock).unwrap();
    writeln!(stream, "{req}").unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    let val: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(val["ok"], json!(true), "control request failed: {val}");
    val
}

fn all_features() -> Vec<String> {
    CORE_FEATURES.iter().map(|s| (*s).to_string()).collect()
}

fn event_consumer(consumer: &Consumer) -> ConsumerEvent {
    consumer
        .next_event(Duration::from_secs(3))
        .unwrap()
        .expect("consumer event")
}

fn event_provider(provider: &Provider) -> ProviderEvent {
    provider
        .next_event(Duration::from_secs(3))
        .unwrap()
        .expect("provider event")
}

#[test]
fn full_session_and_permissions_over_unix_ipc() {
    let home = tempfile::tempdir().unwrap();
    let broker = spawn_broker(home.path(), true);

    // RFC §3.1 & §3.2 permissions: dir 0700, endpoint.json 0600, sockets 0600.
    assert_eq!(
        std::fs::metadata(home.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&broker.endpoint)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let ep = load_endpoint(Some(&broker.endpoint)).unwrap();
    assert_eq!(ep.major, 0);
    assert_eq!(ep.minor, 1);
    let c_sock = ep.consumer.as_deref().unwrap();
    let p_sock = ep.provider.as_deref().unwrap();
    assert_ne!(c_sock, p_sock);
    assert_eq!(
        std::fs::metadata(c_sock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(p_sock).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.editor".into(),
            name: "Test Editor".into(),
            icon_png: None,
        },
        all_features(),
        Some(&broker.endpoint),
    )
    .unwrap();
    let provider = Provider::connect("Speech engine", all_features(), Some(&broker.endpoint)).unwrap();

    control_call(
        &broker.control,
        json!({ "op": "focus", "pid": std::process::id(), "app": "editor" }),
    );

    let session = provider.begin().unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Offer { session: s, .. } if s == session
    ));

    // Focus away after offer: target retention keeps offer valid.
    control_call(&broker.control, json!({ "op": "clear_focus" }));

    let snap = consumer
        .accept(
            &session,
            Some(DictationContext {
                field_kind: Some("code".into()),
                before_cursor: Some("fn main() ".into()),
                ..Default::default()
            }),
        )
        .unwrap();
    assert_eq!(snap.session, session);

    assert!(matches!(
        event_provider(&provider),
        ProviderEvent::TargetUpdated {
            session: s,
            captured: true,
            target: Some(app),
            context: Some(ctx),
            ..
        } if s == session && app.id == "org.test.editor" && ctx.field_kind.as_deref() == Some("code")
    ));

    provider
        .visualization(
            &session,
            VisualizationFrame {
                level: 0.4,
                bands: Some(vec![0.2, 0.4, 0.6]),
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Visualization { frame, .. } if (frame.level - 0.4).abs() < 1e-6
    ));

    provider
        .live_transcript(
            &session,
            LiveTranscript {
                revision: 1,
                stable: "captured ".into(),
                tentative: "text".into(),
                acked_edit_revision: None,
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::LiveTranscript { transcript, .. } if transcript.revision == 1
    ));

    provider
        .status(
            &session,
            ProviderStatus {
                phase: SessionPhase::Processing,
                state: "ok".into(),
                code: Some("transcribing".into()),
                retry_after_ms: None,
                message: None,
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Status { status, .. }
            if status.phase == SessionPhase::Processing && !status.stalled
    ));

    provider
        .complete(
            &session,
            Transcript {
                text: "captured selection".into(),
                submit: true,
                acked_edit_revision: None,
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Transcript { transcript, .. }
            if transcript.text == "captured selection" && transcript.submit
    ));

    consumer.ack(&session, true, None).unwrap();
    assert!(matches!(
        event_provider(&provider),
        ProviderEvent::Finished { applied: true, .. }
    ));
}

#[test]
fn offer_timeout_expires_without_polling() {
    let home = tempfile::tempdir().unwrap();
    let broker = spawn_broker(home.path(), true);

    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.timeout".into(),
            name: "Timeout Consumer".into(),
            icon_png: None,
        },
        Vec::new(),
        Some(&broker.endpoint),
    )
    .unwrap();
    let provider = Provider::connect("Speech engine", Vec::new(), Some(&broker.endpoint)).unwrap();

    control_call(
        &broker.control,
        json!({ "op": "focus", "pid": std::process::id(), "app": "timeout" }),
    );
    let started = Instant::now();
    let session = provider.begin().unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Offer { session: s, .. } if s == session
    ));

    let expired = consumer
        .next_event(Duration::from_secs(8))
        .unwrap()
        .expect("offer timeout ended event");
    let elapsed = started.elapsed();
    assert!(matches!(
        expired,
        ConsumerEvent::Ended { session: s, code, .. }
            if s == session && code == "offer_expired"
    ));

    let updated = provider
        .next_event(Duration::from_secs(3))
        .unwrap()
        .expect("provider fallback target_updated");
    assert!(matches!(
        updated,
        ProviderEvent::TargetUpdated {
            session: s,
            captured: false,
            target: None,
            context: None,
            features,
        } if s == session && features.is_empty()
    ));
    assert!(
        elapsed >= Duration::from_millis(4500) && elapsed <= Duration::from_secs(8),
        "unexpected offer timeout duration: {elapsed:?}"
    );
}

#[test]
fn framing_protocol_error_and_graceful_shutdown() {
    let home = tempfile::tempdir().unwrap();
    let mut broker = spawn_broker(home.path(), true);
    let ep = load_endpoint(Some(&broker.endpoint)).unwrap();

    // 1. Raw CR framing violation closes connection with disconnected(protocol_error).
    let mut raw = UnixStream::connect(ep.consumer.as_deref().unwrap()).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    raw.write_all(b"{\"id\":1,\"op\":\"hello\"}\r\n").unwrap();
    raw.flush().unwrap();
    let mut line = String::new();
    let mut br = BufReader::new(raw);
    let n = br.read_line(&mut line).unwrap();
    if n > 0 {
        let val: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(val["event"], "disconnected");
        assert_eq!(val["code"], "protocol_error");
        line.clear();
        assert_eq!(br.read_line(&mut line).unwrap(), 0, "expected EOF after disconnected");
    }

    // 2. Connected Consumer receives disconnected(broker_shutdown) on graceful_shutdown.
    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.shutdown".into(),
            name: "Shutdown Consumer".into(),
            icon_png: None,
        },
        Vec::new(),
        Some(&broker.endpoint),
    )
    .unwrap();

    control_call(&broker.control, json!({ "op": "graceful_shutdown" }));

    assert!(matches!(
        consumer.next_event(Duration::from_secs(3)).unwrap(),
        Some(ConsumerEvent::Disconnected { code, .. }) if code == "broker_shutdown"
    ));
    assert!(matches!(
        consumer.next_event(Duration::from_secs(3)),
        Err(dictation_api::Error::Disconnected)
    ));

    let status = broker.child.wait().unwrap();
    assert!(status.success(), "expected clean broker exit, got {status}");
    assert!(!broker.endpoint.exists(), "endpoint.json should be removed on shutdown");
}

#[cfg(target_os = "linux")]
fn total_context_switches(pid: u32) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let status = std::fs::read_to_string(entry.unwrap().path().join("status")).unwrap();
        for line in status.lines() {
            if let Some(value) = line
                .strip_prefix("voluntary_ctxt_switches:")
                .or_else(|| line.strip_prefix("nonvoluntary_ctxt_switches:"))
            {
                total += value.trim().parse::<u64>().unwrap();
            }
        }
    }
    total
}

#[cfg(target_os = "linux")]
#[test]
fn idle_broker_causes_zero_wakeups() {
    let home = tempfile::tempdir().unwrap();
    let broker = spawn_broker(home.path(), true);
    let pid = broker.child.id();

    std::thread::sleep(Duration::from_millis(250));
    let before = total_context_switches(pid);
    std::thread::sleep(Duration::from_millis(1200));
    let after = total_context_switches(pid);
    assert_eq!(after, before, "idle broker woke up without connected peers");

    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.idle".into(),
            name: "Idle Consumer".into(),
            icon_png: None,
        },
        Vec::new(),
        Some(&broker.endpoint),
    )
    .unwrap();
    let provider = Provider::connect("Idle provider", Vec::new(), Some(&broker.endpoint)).unwrap();

    std::thread::sleep(Duration::from_millis(250));
    let before = total_context_switches(pid);
    std::thread::sleep(Duration::from_millis(1200));
    let after = total_context_switches(pid);
    assert_eq!(
        after, before,
        "idle broker woke up with connected peers and no active session"
    );

    control_call(
        &broker.control,
        json!({ "op": "focus", "pid": std::process::id(), "app": "idle" }),
    );
    let session = provider.begin().unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Offer { session: s, .. } if s == session
    ));
    consumer.accept(&session, None).unwrap();
    assert!(matches!(
        event_provider(&provider),
        ProviderEvent::TargetUpdated { captured: true, .. }
    ));
    provider
        .complete(
            &session,
            Transcript {
                text: "done".into(),
                submit: false,
                acked_edit_revision: None,
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Transcript { .. }
    ));
    consumer.ack(&session, true, None).unwrap();
    assert!(matches!(
        event_provider(&provider),
        ProviderEvent::Finished { applied: true, .. }
    ));

    std::thread::sleep(Duration::from_millis(250));
    let before = total_context_switches(pid);
    std::thread::sleep(Duration::from_millis(1200));
    let after = total_context_switches(pid);
    assert_eq!(
        after, before,
        "idle broker woke up after active session completed"
    );
}

#[test]
fn structured_context_live_edit_and_multi_processor_pipeline_over_unix_ipc() {
    let home = tempfile::tempdir().unwrap();
    let broker = spawn_broker(home.path(), true);

    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.rev2_editor".into(),
            name: "Rev2 Editor".into(),
            icon_png: None,
        },
        all_features(),
        Some(&broker.endpoint),
    )
    .unwrap();
    assert!(consumer.has_feature(FEATURE_LIVE_TRANSCRIPT_EDIT));

    // Capture provider without "context" or "live_transcript_edit" proves asymmetric storage for processors.
    let capture = Provider::connect(
        "Raw ASR",
        vec![FEATURE_VISUALIZATION.into(), FEATURE_LIVE_TRANSCRIPT.into()],
        Some(&broker.endpoint),
    )
    .unwrap();

    // Processor 1 & Processor 2 request all core features; Broker strips capture-only features.
    let proc1 = Provider::connect_processor("Cleanup LLM", all_features(), Some(&broker.endpoint))
        .unwrap();
    assert!(!proc1.has_feature(FEATURE_VISUALIZATION));
    assert!(!proc1.has_feature(FEATURE_END_INTENT));
    assert!(proc1.has_feature(FEATURE_LIVE_TRANSCRIPT));
    assert!(proc1.has_feature(FEATURE_LIVE_TRANSCRIPT_EDIT));
    assert!(proc1.has_feature(FEATURE_CONTEXT));

    let proc2 = Provider::connect_processor(
        "Formatter LLM",
        vec![FEATURE_LIVE_TRANSCRIPT.into(), FEATURE_CONTEXT.into()],
        Some(&broker.endpoint),
    )
    .unwrap();

    control_call(
        &broker.control,
        json!({ "op": "focus", "pid": std::process::id(), "app": "rev2_editor" }),
    );

    let session = capture.begin().unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Offer { session: s, .. } if s == session
    ));

    let snap = consumer
        .accept(
            &session,
            Some(DictationContext {
                field_kind: Some("code".into()),
                language: Some("rust".into()),
                title: Some("DDP Rev2".into()),
                summary: Some("Testing processor chaining and live edits.".into()),
                before_cursor: Some("fn reply() -> ".into()),
                items: Some(vec![ContextItem {
                    kind: "quoted_excerpt".into(),
                    role: Some("assistant".into()),
                    label: Some("Spec".into()),
                    language: Some("markdown".into()),
                    text: "Structured context flows to processors.".into(),
                }]),
                vocabulary: Some(vec!["DictationContext".into(), "LiveTranscriptEdit".into()]),
                ..Default::default()
            }),
        )
        .unwrap();
    assert_eq!(snap.last_edit_revision, Some(0));

    // Capture provider did NOT negotiate "context", so TargetUpdated omits it.
    assert!(matches!(
        event_provider(&capture),
        ProviderEvent::TargetUpdated {
            session: s,
            captured: true,
            context: None,
            ..
        } if s == session
    ));

    // Capture streams live transcript rev 1, Consumer edits inline (edit_revision 1).
    capture
        .live_transcript(
            &session,
            LiveTranscript {
                revision: 1,
                stable: "um ship ".into(),
                tentative: "rfc draft".into(),
                acked_edit_revision: None,
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::LiveTranscript { transcript, .. } if transcript.revision == 1
    ));

    consumer
        .live_transcript_edit(
            &session,
            LiveTranscriptEdit {
                edit_revision: 1,
                base_revision: 1,
                text: "ship RFC-Draft".into(),
            },
        )
        .unwrap();

    // Capture completes -> Processor 1 receives ProcessSession with stored context & latest_edit!
    capture
        .complete(
            &session,
            Transcript {
                text: "um ship rfc draft".into(),
                submit: false,
                acked_edit_revision: None,
            },
        )
        .unwrap();

    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Status { status, .. }
            if status.phase == SessionPhase::Processing && status.code.as_deref() == Some("formatting")
    ));

    match event_provider(&proc1) {
        ProviderEvent::ProcessSession {
            session: s,
            transcript,
            last_revision,
            captured,
            target,
            context,
            latest_edit,
            features,
        } => {
            assert_eq!(s, session);
            assert_eq!(transcript.text, "um ship rfc draft");
            assert_eq!(last_revision, 1);
            assert!(captured);
            assert_eq!(target.as_ref().unwrap().id, "org.test.rev2_editor");
            let ctx = context.expect("structured context forwarded to proc1");
            assert_eq!(ctx.title.as_deref(), Some("DDP Rev2"));
            assert_eq!(ctx.items.as_ref().unwrap().len(), 1);
            let edit = latest_edit.expect("latest_edit forwarded to proc1");
            assert_eq!(edit.edit_revision, 1);
            assert_eq!(edit.text, "ship RFC-Draft");
            assert!(features.iter().any(|f| f == FEATURE_LIVE_TRANSCRIPT_EDIT));
        }
        other => panic!("expected ProcessSession on proc1, got {other:?}"),
    }

    // Processor 1 streams rev 2 acknowledging edit 1, then completes -> advances to Processor 2.
    proc1
        .live_transcript(
            &session,
            LiveTranscript {
                revision: 2,
                stable: "Ship RFC-Draft".into(),
                tentative: "".into(),
                acked_edit_revision: Some(1),
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::LiveTranscript { transcript, .. }
            if transcript.revision == 2 && transcript.acked_edit_revision == Some(1)
    ));

    proc1
        .complete(
            &session,
            Transcript {
                text: "Ship RFC-Draft.".into(),
                submit: false,
                acked_edit_revision: Some(1),
            },
        )
        .unwrap();

    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Status { status, .. }
            if status.phase == SessionPhase::Processing && status.code.as_deref() == Some("formatting")
    ));
    assert!(matches!(
        event_provider(&proc2),
        ProviderEvent::ProcessSession {
            session: s,
            transcript,
            last_revision: 2,
            latest_edit: None,
            ..
        } if s == session && transcript.text == "Ship RFC-Draft."
    ));

    // Processor 2 crashes (disconnects) AND Capture disconnects -> fail-safe fallback delivers proc1's transcript!
    proc2.close().unwrap();
    drop(proc2);

    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Transcript { session: s, transcript }
            if s == session
                && transcript.text == "Ship RFC-Draft."
                && transcript.acked_edit_revision == Some(1)
    ));
    consumer.ack(&session, true, None).unwrap();
    assert!(matches!(
        event_provider(&capture),
        ProviderEvent::Finished {
            session: s,
            applied: true,
            transcript: None,
            ..
        } if s == session
    ));
}

fn broker_exe() -> std::ffi::OsString {
    std::env::var_os("DICTATION_BROKER_EXE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_dictation-broker").into())
}

fn spawn_broker_with_args(
    home: &Path,
    with_control: bool,
    extra_args: &[&str],
    extra_env: &[(&str, &Path)],
) -> Broker {
    let control = home.join("control.sock");
    let mut cmd = Command::new(broker_exe());
    cmd.arg("run")
        .args(extra_args)
        .env("DICTATION_API_NO_NATIVE_FOCUS", "1")
        .env("DICTATION_API_NO_DBUS", "1")
        .env("DICTATION_API_HOME", home);
    if with_control {
        cmd.env("DICTATION_BROKER_TEST_CONTROL_SOCK", &control);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let child = cmd.spawn().unwrap();
    let endpoint = home.join("endpoint.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !endpoint.exists() || (with_control && !control.exists()) {
        assert!(Instant::now() < deadline, "broker startup timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
    Broker {
        child,
        endpoint,
        control,
    }
}

#[test]
fn policy_file_cli_env_and_fail_closed_startup() {
    // 1. Invalid policy file fails closed at startup without publishing endpoint.json.
    let bad_home = tempfile::tempdir().unwrap();
    let bad_policy = bad_home.path().join("bad-policy.json");
    std::fs::write(
        &bad_policy,
        r#"{"security_levels":["online","offline"],"provider_security":[{"name":"Bad","security":"unknown"}]}"#,
    )
    .unwrap();
    let status = Command::new(broker_exe())
        .arg("run")
        .arg("--policy")
        .arg(&bad_policy)
        .env("DICTATION_API_NO_NATIVE_FOCUS", "1")
        .env("DICTATION_API_NO_DBUS", "1")
        .env("DICTATION_API_HOME", bad_home.path())
        .status()
        .unwrap();
    assert!(
        !status.success(),
        "broker must fail closed on invalid policy file"
    );
    assert!(!bad_home.path().join("endpoint.json").exists());

    // 2. Valid policy file via --policy classifies by executable_name and announces custom ladder!
    let exe_name = std::env::current_exe()
        .unwrap()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let home = tempfile::tempdir().unwrap();
    let policy_path = home.path().join("custom-policy.json");
    std::fs::write(
        &policy_path,
        serde_json::to_string(&json!({
            "security_levels": ["online", "self_hosted", "offline", "enclave"],
            "default_provider_security": "online",
            "provider_security": [
                {
                    "name": "LocalTestProvider",
                    "executable_name": exe_name,
                    "security": "enclave"
                }
            ],
            "app_security": [
                {
                    "app_id": "org.test.policy_vault",
                    "min_security": "enclave"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let policy_str = policy_path.to_str().unwrap();
    let broker = spawn_broker_with_args(home.path(), true, &["--policy", policy_str], &[]);

    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.policy_vault".into(),
            name: "Vault".into(),
            icon_png: None,
        },
        Vec::new(),
        Some(&broker.endpoint),
    )
    .unwrap();
    assert_eq!(
        consumer.security_levels(),
        &["online", "self_hosted", "offline", "enclave"]
    );

    let prov_online = Provider::connect("CloudASR", Vec::new(), Some(&broker.endpoint)).unwrap();
    let prov_enclave =
        Provider::connect("LocalTestProvider", Vec::new(), Some(&broker.endpoint)).unwrap();
    assert_eq!(
        prov_enclave.security_levels(),
        &["online", "self_hosted", "offline", "enclave"]
    );

    control_call(
        &broker.control,
        json!({ "op": "focus", "pid": std::process::id(), "app": "vault" }),
    );

    // CloudASR (unclassified -> "online") is rejected proactively and Broker switches to LocalTestProvider ("enclave")!
    let err = prov_online.begin().unwrap_err();
    assert!(matches!(
        err,
        dictation_api::Error::Broker(ref api_err) if api_err.code == "insufficient_security"
    ));

    let switched_sid = match event_provider(&prov_enclave) {
        ProviderEvent::StartSession {
            session,
            captured: false,
            target: None,
            context: None,
            features,
            reason: Some(reason),
        } if features.is_empty() && reason == "security_switch" => session,
        other => panic!("expected security_switch on prov_enclave, got {other:?}"),
    };
    prov_enclave.start_result(&switched_sid, true, None).unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Offer {
            session: s,
            provider,
            security_level: Some(lvl),
            ..
        } if s == switched_sid && provider == "LocalTestProvider" && lvl == "enclave"
    ));
    prov_enclave.cancel(&switched_sid, None, None).unwrap();
    drop(broker);

    // 3. DICTATION_BROKER_POLICY env var also loads policy.
    let env_home = tempfile::tempdir().unwrap();
    let env_broker = spawn_broker_with_args(
        env_home.path(),
        false,
        &[],
        &[("DICTATION_BROKER_POLICY", &policy_path)],
    );
    let env_consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.env_policy".into(),
            name: "EnvPolicy".into(),
            icon_png: None,
        },
        Vec::new(),
        Some(&env_broker.endpoint),
    )
    .unwrap();
    assert_eq!(
        env_consumer.security_levels(),
        &["online", "self_hosted", "offline", "enclave"]
    );
}

#[test]
fn security_levels_test_control_reactive_switch_and_processor_gating_over_unix_ipc() {
    let home = tempfile::tempdir().unwrap();
    let broker = spawn_broker(home.path(), true);

    control_call(
        &broker.control,
        json!({ "op": "set_provider_security", "provider": "OnlineCap", "security": "online" }),
    );
    control_call(
        &broker.control,
        json!({ "op": "set_provider_security", "provider": "OfflineCap", "security": "offline" }),
    );
    control_call(
        &broker.control,
        json!({ "op": "set_provider_security", "provider": "OnlineProc", "security": "online" }),
    );
    control_call(
        &broker.control,
        json!({ "op": "set_provider_security", "provider": "OfflineProc", "security": "offline" }),
    );

    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.sec_ipc".into(),
            name: "SecIPC".into(),
            icon_png: None,
        },
        all_features(),
        Some(&broker.endpoint),
    )
    .unwrap();
    assert_eq!(consumer.security_levels(), &["online", "offline"]);

    let p_online = Provider::connect("OnlineCap", all_features(), Some(&broker.endpoint)).unwrap();
    let p_offline =
        Provider::connect("OfflineCap", all_features(), Some(&broker.endpoint)).unwrap();
    let proc_on =
        Provider::connect_processor("OnlineProc", all_features(), Some(&broker.endpoint)).unwrap();
    let proc_off =
        Provider::connect_processor("OfflineProc", all_features(), Some(&broker.endpoint)).unwrap();

    control_call(
        &broker.control,
        json!({ "op": "focus", "pid": std::process::id(), "app": "sec_ipc" }),
    );

    // 1. Reactive decline(min_security: "offline") aborts OnlineCap with ended(insufficient_security)
    //    and switches to OfflineCap, which runs ONLY OfflineProc (skipping OnlineProc)!
    let sid1 = p_online.begin().unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Offer {
            session: s,
            security_level: Some(lvl),
            ..
        } if s == sid1 && lvl == "online"
    ));

    consumer
        .decline_with_security(&sid1, Some("offline".into()))
        .unwrap();

    assert!(matches!(
        event_provider(&p_online),
        ProviderEvent::Ended { session: s, code, .. }
            if s == sid1 && code == "insufficient_security"
    ));

    let sid2 = match event_provider(&p_offline) {
        ProviderEvent::StartSession {
            session,
            captured: false,
            reason: Some(r),
            ..
        } if r == "security_switch" => session,
        other => panic!("expected security_switch on OfflineCap, got {other:?}"),
    };
    p_offline.start_result(&sid2, true, None).unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Offer {
            session: s,
            provider,
            security_level: Some(lvl),
            ..
        } if s == sid2 && provider == "OfflineCap" && lvl == "offline"
    ));
    let snap = consumer.accept(&sid2, None).unwrap();
    assert_eq!(snap.security_level.as_deref(), Some("offline"));
    assert!(matches!(
        event_provider(&p_offline),
        ProviderEvent::TargetUpdated { captured: true, .. }
    ));

    p_offline
        .complete(
            &sid2,
            Transcript {
                text: "confidential raw".into(),
                submit: false,
                acked_edit_revision: None,
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Status { .. }
    ));

    // OfflineProc receives process_session; OnlineProc receives nothing!
    assert!(matches!(
        event_provider(&proc_off),
        ProviderEvent::ProcessSession { session: s, transcript, .. }
            if s == sid2 && transcript.text == "confidential raw"
    ));
    assert!(
        proc_on.next_event(Duration::from_millis(120)).unwrap().is_none(),
        "OnlineProc must not receive offline session"
    );

    proc_off
        .complete(
            &sid2,
            Transcript {
                text: "confidential clean".into(),
                submit: false,
                acked_edit_revision: None,
            },
        )
        .unwrap();
    assert!(matches!(
        event_consumer(&consumer),
        ConsumerEvent::Transcript { session: s, transcript }
            if s == sid2 && transcript.text == "confidential clean"
    ));
    consumer.ack(&sid2, true, None).unwrap();
    assert!(matches!(
        event_provider(&p_offline),
        ProviderEvent::Finished { applied: true, .. }
    ));

    // 2. Test set_app_security + clearing via empty string on non-DDP PID.
    let fake_pid = 999_999u32;
    control_call(
        &broker.control,
        json!({ "op": "set_app_security", "pid": fake_pid, "min_security": "offline" }),
    );
    control_call(
        &broker.control,
        json!({ "op": "focus", "pid": fake_pid, "app": "non-ddp" }),
    );
    let err = p_online.begin().unwrap_err();
    assert!(matches!(
        err,
        dictation_api::Error::Broker(ref api_err) if api_err.code == "insufficient_security"
    ));
    let sid3 = match event_provider(&p_offline) {
        ProviderEvent::StartSession {
            session,
            reason: Some(r),
            ..
        } if r == "security_switch" => session,
        other => panic!("expected security_switch for non-ddp pid, got {other:?}"),
    };
    p_offline.start_result(&sid3, false, None).unwrap();

    control_call(
        &broker.control,
        json!({ "op": "set_app_security", "pid": fake_pid, "min_security": "" }),
    );
    let sid4 = p_online.begin().unwrap();
    assert!(matches!(
        event_provider(&p_online),
        ProviderEvent::TargetUpdated { session: s, captured: false, .. } if s == sid4
    ));
    p_online.cancel(&sid4, None, None).unwrap();

    // 3. Test set_security_levels via control socket.
    control_call(
        &broker.control,
        json!({ "op": "set_security_levels", "levels": ["online", "self_hosted", "offline", "enclave"] }),
    );
    let c2 = Consumer::connect(
        ApplicationInfo {
            id: "org.test.ladder_ipc".into(),
            name: "LadderIPC".into(),
            icon_png: None,
        },
        Vec::new(),
        Some(&broker.endpoint),
    )
    .unwrap();
    assert_eq!(
        c2.security_levels(),
        &["online", "self_hosted", "offline", "enclave"]
    );
}
