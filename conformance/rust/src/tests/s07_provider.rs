//! RFC-Draft §7 conformance tests: Provider protocol (role/processor hello & feature filtering,
//! begin conflicts/policy, broker trigger, resolve_end stale/unissued matrix, post-processing
//! pipeline/chaining/bypass/uncaptured/fallback, uncaptured complete/cancel, cross-peer isolation).

use std::time::Duration;

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, has_feature, provider_hello, provider_hello_with_role, start_captured_session,
    TestCase, TestEnv, TestOutcome, TestRequirements, CORE_FEATURES, SHORT_TIMEOUT,
};
use crate::validate::{
    is_absent_or_null, validate_finished_event, validate_process_session, validate_target_binding,
};
use crate::wire::ReadEvent;
use crate::{check, try_fail, try_outcome};

pub fn tests() -> Vec<TestCase> {
    vec![
        TestCase {
            id: "s07_begin_conflicts_own_vs_other_provider",
            section: "§7.2",
            title: "begin rejects with invalid_state for same Provider and other_dictation_active for another Provider",
            rfc_ref: "RFC §7.2: Same Provider capturing -> invalid_state; another Provider capturing -> other_dictation_active; Processing does not block.",
            req: TestRequirements::provider(),
            run: test_begin_conflicts,
        },
        TestCase {
            id: "s07_begin_policy_not_authorized",
            section: "§7.2",
            title: "Reject begin with not_authorized when disallowed by Broker policy",
            rfc_ref: "RFC §1.2 & §7.2: begin fails with not_authorized if disallowed by Broker policy.",
            req: TestRequirements::provider().with_policy(),
            run: test_begin_policy,
        },
        TestCase {
            id: "s07_broker_triggered_start_session",
            section: "§7.2",
            title: "Handle Broker-triggered start_session(captured: false, features: []) and transition via start_result",
            rfc_ref: "RFC §7.2: Broker-triggered start_session has captured=false, target/context null/omitted, features=[].",
            req: TestRequirements::provider().with_trigger(),
            run: test_broker_triggered_start_session,
        },
        TestCase {
            id: "s07_resolve_end_unissued_and_stale_matrix",
            section: "§7.4",
            title: "Verify resolve_end Starting -> invalid_state, unissued request_id -> invalid_argument, stale accepted=true in Capturing -> invalid_state, stale false/Processing/Delivering -> {}",
            rfc_ref: "RFC §7.4: Exact resolve_end Starting, unissued, and stale request_id state rules.",
            req: TestRequirements::both_focus(),
            run: test_resolve_end_matrix,
        },
        TestCase {
            id: "s07_complete_and_cancel_uncaptured",
            section: "§7.4",
            title: "Uncaptured complete terminates immediately with finished(applied: false); uncaptured cancel terminates cleanly",
            rfc_ref: "RFC §7.4: Uncaptured complete (target==null, pending_offers empty) terminates immediately and emits finished(applied: false).",
            req: TestRequirements::provider(),
            run: test_complete_and_cancel_uncaptured,
        },
        TestCase {
            id: "s07_cross_peer_session_isolation",
            section: "§7",
            title: "Session-scoped commands from non-owning Provider or Consumer fail with unknown_session",
            rfc_ref: "RFC §6 & §7: Session-scoped commands fail with unknown_session if session belongs to another peer.",
            req: TestRequirements::both_focus(),
            run: test_cross_peer_isolation,
        },
        TestCase {
            id: "s07_provider_role_hello_features_and_capture_only_rejection",
            section: "§7.1",
            title: "Validate Provider role (capture/processor/default/invalid), processor feature filtering, and capture-only command rejection",
            rfc_ref: "RFC §4.3, §7.1, §7.2 & §7.4: role defaults to capture; invalid role -> invalid_argument; processor omits visualization/end_intent; begin/visualization/resolve_end -> invalid_state on processor.",
            req: TestRequirements::both_focus(),
            run: test_provider_role_hello_and_capture_only_rejection,
        },
        TestCase {
            id: "s07_processor_single_and_chained_pipeline",
            section: "§7.5",
            title: "Execute single and chained (P0 -> P1 -> P2 -> Consumer) post-processing pipeline with status(formatting), P0 lockout, streaming revisions, mid-session context/edits, and finished routing",
            rfc_ref: "RFC §7.4 & §7.5: Post-processing dispatch, P0 active_stage handoff lockout, monotonic revisions across stages, mid-session context/edits, and finished only to Capture Provider.",
            req: TestRequirements::both_focus(),
            run: test_processor_single_and_chained_pipeline,
        },
        TestCase {
            id: "s07_processor_bypass_rules",
            section: "§7.4",
            title: "Reject post_process: null; bypass connected processor on post_process: false and empty submit: true",
            rfc_ref: "RFC §7.4: post_process: false or transcript.text == \"\" (submit: true) bypasses processor stages; post_process: null -> invalid_argument.",
            req: TestRequirements::both_focus(),
            run: test_processor_bypass_rules,
        },
        TestCase {
            id: "s07_processor_uncaptured_flow",
            section: "§7.5",
            title: "Post-process uncaptured session and return refined transcript in Capture Provider finished(applied: false, transcript)",
            rfc_ref: "RFC §7.4 & §7.5: Uncaptured begin -> process_session(captured: false, features: []) -> Capture Provider finished(applied: false, transcript: refined).",
            req: TestRequirements::both_focus(),
            run: test_processor_uncaptured_flow,
        },
        TestCase {
            id: "s07_processor_fallback_abort_and_disconnects",
            section: "§7.5",
            title: "Verify processor disconnect/cancel(error) fail-safe fallback, cancel(user_cancelled/no_speech) semantic abort, P0 disconnect survival, and Consumer cancel/disconnect fan-out",
            rfc_ref: "RFC §5.2, §7.4 & §7.5: Fail-safe fallback on processor disconnect or cancel(error); semantic abort on user_cancelled/no_speech; P0 disconnect survival; Consumer cancel/disconnect emits ended to both.",
            req: TestRequirements::both_focus(),
            run: test_processor_fallback_abort_and_disconnects,
        },
    ]
}

fn test_begin_conflicts(env: &mut TestEnv) -> TestOutcome {
    if env.cfg.focus_cmd.is_some() {
        try_outcome!(env.unfocus());
    }
    let mut p1 = try_fail!(env.connect_provider());
    let mut p2 = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p1, "Provider 1", &[]));
    try_fail!(provider_hello(&mut p2, "Provider 2", &[]));

    let (ok1, _) = try_fail!(p1.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let s1 = try_fail!(ok1.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    // Same Provider second begin -> invalid_state
    try_fail!(p1.call_err(json!({ "op": "begin" }), "invalid_state", SHORT_TIMEOUT));
    // Other Provider begin -> other_dictation_active
    try_fail!(p2.call_err(
        json!({ "op": "begin" }),
        "other_dictation_active",
        SHORT_TIMEOUT,
    ));

    // Move s1 to Processing -> p2 begin MUST now succeed!
    try_fail!(p1.call_ok(
        json!({ "op": "status", "session": s1, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    let (ok2, _) = try_fail!(p2.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let s2 = try_fail!(ok2.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    try_fail!(p1.call_ok(json!({ "op": "cancel", "session": s1 }), SHORT_TIMEOUT));
    try_fail!(p2.call_ok(json!({ "op": "cancel", "session": s2 }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_begin_policy(env: &mut TestEnv) -> TestOutcome {
    let mut p = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p, "Pol Provider", &[]));
    try_outcome!(env.policy(&["deny_op", "provider", "begin"]));
    try_fail!(p.call_err(json!({ "op": "begin" }), "not_authorized", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_broker_triggered_start_session(env: &mut TestEnv) -> TestOutcome {
    if env.cfg.focus_cmd.is_some() {
        try_outcome!(env.unfocus());
    }
    let mut p = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p, "Trigger Provider", &["visualization"]));

    try_outcome!(env.trigger_broker_session());
    let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&ev));
    check!(
        ev.get("captured").and_then(Value::as_bool) == Some(false)
            && is_absent_or_null(&ev, "target")
            && is_absent_or_null(&ev, "context")
            && ev.get("features").and_then(Value::as_array).is_some_and(Vec::is_empty),
        "Broker-triggered start_session must have captured=false, null target/context, features=[]: {ev}"
    );
    let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true, "message": "ignored" }),
        SHORT_TIMEOUT,
    ));
    if env.cfg.focus_cmd.is_some() {
        let (tu, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
        try_fail!(validate_target_binding(&tu));
        check!(tu.get("captured").and_then(Value::as_bool) == Some(false), "expected uncaptured: {tu}");
    }
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_resolve_end_matrix(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    let cfa = try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &["end_intent"]));
    try_fail!(consumer_hello(&mut cb, "org.test.b", "AppB", &["end_intent"]));
    let pf = try_fail!(provider_hello(&mut p, "RE Provider", &["end_intent"]));
    if !has_feature(&cfa, "end_intent") || !has_feature(&pf, "end_intent") {
        return TestOutcome::Skip("Broker did not negotiate end_intent".into());
    }

    // 0) Starting phase -> invalid_state (phase checked BEFORE request_id, §7.4)
    try_outcome!(env.focus_app(&app_a));
    let start_id = try_fail!(ca.send_cmd(json!({ "op": "start" })));
    let (start_ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let s1 = try_fail!(start_ev
        .get("session")
        .and_then(Value::as_str)
        .ok_or("start_session missing session"))
    .to_string();
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": s1, "request_id": 1, "accepted": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": s1, "request_id": 1, "accepted": false }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": s1, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (start_rep, _) = try_fail!(ca.read_reply(start_id, SHORT_TIMEOUT));
    check!(start_rep.get("ok").is_some(), "start failed: {start_rep}");

    // 1) In Capturing, unissued request_id (0 or > last_request_id) -> invalid_argument
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": s1, "request_id": 0, "accepted": true }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": s1, "request_id": 1, "accepted": true }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // 2) Stale request_id after `claim` transfer (still Capturing!):
    // accepted: true MUST fail invalid_state; accepted: false MUST succeed {}!
    let end_id = try_fail!(ca.send_cmd(json!({ "op": "end", "session": s1 })));
    let (er, _) = try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    let rid = try_fail!(er.get("request_id").and_then(Value::as_u64).ok_or("no request_id"));

    // Unissued rid + 1 -> invalid_argument
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": s1, "request_id": rid + 1, "accepted": false }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // App B claims s1 -> supersedes pending_end (target_updated sent to Provider)
    try_outcome!(env.focus_app(&app_b));
    try_fail!(cb.call_ok(json!({ "op": "claim" }), SHORT_TIMEOUT));
    let (end_rep, _) = try_fail!(ca.read_reply(end_id, SHORT_TIMEOUT));
    check!(
        end_rep.pointer("/error/code").and_then(Value::as_str) == Some("invalid_state"),
        "expected invalid_state on superseded pending_end: {end_rep}"
    );
    let _ = ca.drain_for(std::time::Duration::from_millis(50));
    try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));

    // Now rid is STALE while session is still Capturing!
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": s1, "request_id": rid, "accepted": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": s1, "request_id": rid, "accepted": false }),
        SHORT_TIMEOUT,
    ));

    // 3) Stale request_id in Processing -> BOTH accepted=true and accepted=false succeed {}!
    let end_b = try_fail!(cb.send_cmd(json!({ "op": "end", "session": s1 })));
    let (er2, _) = try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    let rid2 = try_fail!(er2.get("request_id").and_then(Value::as_u64).ok_or("no request_id"));
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": s1, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(cb.read_reply(end_b, SHORT_TIMEOUT));
    try_fail!(cb.expect_event("status", SHORT_TIMEOUT));

    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": s1, "request_id": rid2, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": s1, "request_id": rid2, "accepted": false }),
        SHORT_TIMEOUT,
    ));

    // 4) Stale request_id in Delivering -> BOTH accepted=true and accepted=false succeed {}!
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": s1, "transcript": { "text": "done" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(cb.expect_event("transcript", SHORT_TIMEOUT));
    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": s1, "request_id": rid2, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": s1, "request_id": rid2, "accepted": false }),
        SHORT_TIMEOUT,
    ));
    // Unissued rid2 + 1 in Delivering -> invalid_argument
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": s1, "request_id": rid2 + 1, "accepted": false }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    try_fail!(cb.call_ok(json!({ "op": "ack", "session": s1, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_complete_and_cancel_uncaptured(env: &mut TestEnv) -> TestOutcome {
    if env.cfg.focus_cmd.is_some() {
        try_outcome!(env.unfocus());
    }
    let mut p = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p, "Uncap Provider", &[]));

    // 1) Uncaptured complete -> terminates immediately & emits finished(applied: false)
    let (ok1, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let s1 = try_fail!(ok1.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    if env.cfg.focus_cmd.is_some() {
        try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    }
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": s1, "transcript": { "text": "uncaptured" } }),
        SHORT_TIMEOUT,
    ));
    let (fin, _) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    check!(
        fin.get("session").and_then(Value::as_str) == Some(s1.as_str())
            && fin.get("applied").and_then(Value::as_bool) == Some(false),
        "uncaptured complete must emit finished(applied=false), got {fin}"
    );
    // Terminated -> heartbeat fails unknown_session
    try_fail!(p.call_err(
        json!({ "op": "heartbeat", "session": s1 }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));

    // 2) Uncaptured cancel -> terminates immediately
    let (ok2, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let s2 = try_fail!(ok2.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    if env.cfg.focus_cmd.is_some() {
        try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    }
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": s2 }), SHORT_TIMEOUT));
    try_fail!(p.call_err(
        json!({ "op": "heartbeat", "session": s2 }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_cross_peer_isolation(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p1 = try_fail!(env.connect_provider());
    let mut p2 = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(
        &mut ca,
        "org.test.a",
        "AppA",
        &["live_transcript", "live_transcript_edit", "context", "end_intent"]
    ));
    try_fail!(consumer_hello(
        &mut cb,
        "org.test.b",
        "AppB",
        &["live_transcript", "live_transcript_edit", "context", "end_intent"]
    ));
    try_fail!(provider_hello(
        &mut p1,
        "Prov 1",
        &["visualization", "live_transcript", "end_intent"]
    ));
    try_fail!(provider_hello(
        &mut p2,
        "Prov 2",
        &["visualization", "live_transcript", "end_intent"]
    ));

    try_outcome!(env.focus_app(&app_a));
    // Start session; Broker selects one of p1/p2 — figure out which received start_session!
    let start_id = try_fail!(ca.send_cmd(json!({ "op": "start" })));
    let (owner_p, other_p, sid) = match p1.read_frame(std::time::Duration::from_millis(400)) {
        Ok(crate::wire::ReadEvent::Frame(f))
            if f.get("event").and_then(Value::as_str) == Some("start_session") =>
        {
            let sid = try_fail!(f.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
            (&mut p1, &mut p2, sid)
        }
        _ => {
            let (f, _) = try_fail!(p2.expect_event("start_session", SHORT_TIMEOUT));
            let sid = try_fail!(f.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
            (&mut p2, &mut p1, sid)
        }
    };
    try_fail!(owner_p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.read_reply(start_id, SHORT_TIMEOUT));

    // Non-owning Provider commands MUST all fail with unknown_session
    let provider_cmds = [
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        json!({ "op": "visualization", "session": sid, "frame": { "level": 0.5 } }),
        json!({ "op": "live_transcript", "session": sid, "transcript": { "revision": 1, "stable": "x", "tentative": "" } }),
        json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
        json!({ "op": "heartbeat", "session": sid }),
        json!({ "op": "resolve_end", "session": sid, "request_id": 1, "accepted": true }),
        json!({ "op": "complete", "session": sid, "transcript": { "text": "hijack" } }),
        json!({ "op": "cancel", "session": sid }),
    ];
    for cmd in provider_cmds {
        try_fail!(other_p.call_err(cmd.clone(), "unknown_session", SHORT_TIMEOUT)
            .map_err(|e| format!("other Provider cmd {cmd} not blocked with unknown_session: {e}")));
    }

    // Non-owning Consumer commands MUST all fail with unknown_session
    let consumer_cmds = [
        json!({ "op": "accept", "session": sid }),
        json!({ "op": "decline", "session": sid }),
        json!({ "op": "context", "session": sid, "context": null }),
        json!({ "op": "live_transcript_edit", "session": sid, "edit": { "edit_revision": 1, "base_revision": 0, "text": "x" } }),
        json!({ "op": "end", "session": sid }),
        json!({ "op": "ack", "session": sid, "applied": true }),
        json!({ "op": "cancel", "session": sid }),
    ];
    for cmd in consumer_cmds {
        try_fail!(cb.call_err(cmd.clone(), "unknown_session", SHORT_TIMEOUT)
            .map_err(|e| format!("other Consumer cmd {cmd} not blocked with unknown_session: {e}")));
    }

    try_fail!(ca.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(owner_p.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_provider_role_hello_and_capture_only_rejection(env: &mut TestEnv) -> TestOutcome {
    // 1) Invalid role values on Provider hello -> invalid_argument (connection stays open)
    let mut p_bad = try_fail!(env.connect_provider());
    for bad_role in [json!(null), json!("unknown"), json!(""), json!("CAPTURE"), json!(123)] {
        try_fail!(p_bad
            .call_err(
                json!({
                    "op": "hello", "major": 0, "minor": 1,
                    "name": "Bad Role", "role": bad_role
                }),
                "invalid_argument",
                SHORT_TIMEOUT,
            )
            .map_err(|e| format!("invalid role {bad_role} was not rejected: {e}")));
    }
    // Valid retry with omitted role (defaults to "capture") -> begin MUST succeed!
    try_fail!(provider_hello_with_role(&mut p_bad, "Default Cap", None, &[]));
    try_outcome!(env.unfocus());
    let (ok_def, _) = try_fail!(p_bad.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_def = try_fail!(ok_def.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(p_bad.call_ok(json!({ "op": "cancel", "session": sid_def }), SHORT_TIMEOUT));
    drop(p_bad);

    // 2) Explicit role: "capture" works
    let mut p0 = try_fail!(env.connect_provider());
    try_fail!(provider_hello_with_role(&mut p0, "Explicit Cap", Some("capture"), CORE_FEATURES));

    // 3) role: "processor" MUST filter out capture-only features ("visualization", "end_intent")
    let mut p1 = try_fail!(env.connect_provider());
    let p1_feats = try_fail!(provider_hello_with_role(
        &mut p1,
        "Proc Role",
        Some("processor"),
        CORE_FEATURES
    ));
    check!(
        !has_feature(&p1_feats, "visualization") && !has_feature(&p1_feats, "end_intent"),
        "processor HelloReply MUST omit visualization and end_intent, got {p1_feats:?}"
    );

    // 4) Capture-only `begin` on processor -> invalid_state
    try_fail!(p1.call_err(json!({ "op": "begin" }), "invalid_state", SHORT_TIMEOUT));

    // 5) Capture-only `visualization` and `resolve_end` on active processor -> invalid_state
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    try_fail!(consumer_hello(&mut c, "org.test.procrej", "ProcRej", CORE_FEATURES));
    try_outcome!(env.focus_app(&app));

    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
    try_fail!(p0.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "raw text" } }),
        SHORT_TIMEOUT,
    ));
    let (proc_ev, _) = try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));
    try_fail!(validate_process_session(&proc_ev));

    try_fail!(p1.call_err(
        json!({ "op": "visualization", "session": sid, "frame": { "level": 0.5 } }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p1.call_err(
        json!({ "op": "resolve_end", "session": sid, "request_id": 1, "accepted": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));

    try_fail!(p1.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "clean text" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_processor_single_and_chained_pipeline(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));

    // Part A: Single processor P0 -> P1 -> Consumer
    {
        let mut c = try_fail!(app.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());

        let cf = try_fail!(consumer_hello(&mut c, "org.test.pipe1", "Pipe1", CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p0, "Pipe1 Cap", Some("capture"), CORE_FEATURES));
        let p1f = try_fail!(provider_hello_with_role(
            &mut p1,
            "Pipe1 Proc",
            Some("processor"),
            &["live_transcript", "live_transcript_edit", "context"]
        ));
        try_outcome!(env.focus_app(&app));

        let ctx = if has_feature(&cf, "context") {
            Some(json!({ "field_kind": "comment", "title": "Single Stage" }))
        } else {
            None
        };
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, ctx));
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "um single raw" } }),
            SHORT_TIMEOUT,
        ));

        // Consumer receives status(phase="processing", code="formatting")
        let (st, _) = try_fail!(c.expect_event("status", SHORT_TIMEOUT));
        check!(
            st.pointer("/status/phase").and_then(Value::as_str) == Some("processing")
                && st.pointer("/status/state").and_then(Value::as_str) == Some("ok")
                && st.pointer("/status/code").and_then(Value::as_str) == Some("formatting")
                && st.pointer("/status/stalled").and_then(Value::as_bool) == Some(false),
            "expected status(processing, ok, formatting, stalled=false) on processor dispatch, got {st}"
        );

        let (pe, _) = try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));
        try_fail!(validate_process_session(&pe));
        check!(
            pe.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && pe.pointer("/transcript/text").and_then(Value::as_str) == Some("um single raw")
                && pe.get("last_revision").and_then(Value::as_u64) == Some(0)
                && pe.get("captured").and_then(Value::as_bool) == Some(true),
            "unexpected single-stage process_session: {pe}"
        );
        if has_feature(&cf, "context") && has_feature(&p1f, "context") {
            check!(
                pe.pointer("/context/title").and_then(Value::as_str) == Some("Single Stage"),
                "process_session missing context: {pe}"
            );
        }

        try_fail!(p1.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "Single clean." } }),
            SHORT_TIMEOUT,
        ));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("Single clean."),
            "unexpected transcript: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
        let (fin, _) = try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
        try_fail!(validate_finished_event(&fin));
        check!(fin.get("applied").and_then(Value::as_bool) == Some(true), "expected applied=true: {fin}");
        try_fail!(p1.expect_silence(Duration::from_millis(120)));
    }

    // Part B: Chained P0 -> P1 -> P2 -> Consumer with full P0 lockout, live revisions, mid-session context & edits
    {
        let mut c = try_fail!(app.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut pa = try_fail!(env.connect_provider());
        let mut pb = try_fail!(env.connect_provider());

        let cf = try_fail!(consumer_hello(&mut c, "org.test.chain", "Chain", CORE_FEATURES));
        let p0f = try_fail!(provider_hello_with_role(&mut p0, "Chain Cap", Some("capture"), CORE_FEATURES));
        let paf = try_fail!(provider_hello_with_role(
            &mut pa,
            "Chain Proc A",
            Some("processor"),
            &["live_transcript", "live_transcript_edit", "context"]
        ));
        let pbf = try_fail!(provider_hello_with_role(
            &mut pb,
            "Chain Proc B",
            Some("processor"),
            &["live_transcript", "live_transcript_edit", "context"]
        ));
        try_outcome!(env.focus_app(&app));

        let init_ctx = if has_feature(&cf, "context") {
            Some(json!({ "field_kind": "prompt", "title": "Chain Init" }))
        } else {
            None
        };
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, init_ctx));

        let mut expected_last_rev: u64 = 0;
        if has_feature(&p0f, "live_transcript") {
            try_fail!(p0.call_ok(
                json!({
                    "op": "live_transcript", "session": sid,
                    "transcript": { "revision": 2, "stable": "um chain ", "tentative": "raw" }
                }),
                SHORT_TIMEOUT,
            ));
            expected_last_rev = 2;
            if has_feature(&cf, "live_transcript") {
                try_fail!(c.expect_event("live_transcript", SHORT_TIMEOUT));
            }
        }
        let has_edit_stage1 = has_feature(&cf, "live_transcript_edit") && has_feature(&paf, "live_transcript_edit") && has_feature(&pbf, "live_transcript_edit");
        if has_edit_stage1 {
            try_fail!(c.call_ok(
                json!({
                    "op": "live_transcript_edit", "session": sid,
                    "edit": { "edit_revision": 1, "base_revision": expected_last_rev, "text": "chain edit 1" }
                }),
                SHORT_TIMEOUT,
            ));
            if has_feature(&p0f, "live_transcript_edit") {
                try_fail!(p0.expect_event("live_transcript_edit", SHORT_TIMEOUT));
            }
        }

        // P0 hands off to processor chain!
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "um chain raw" } }),
            SHORT_TIMEOUT,
        ));
        let (st1, _) = try_fail!(c.expect_event("status", SHORT_TIMEOUT));
        check!(
            st1.pointer("/status/phase").and_then(Value::as_str) == Some("processing")
                && st1.pointer("/status/code").and_then(Value::as_str) == Some("formatting"),
            "expected status(processing, formatting) on stage 1 dispatch, got {st1}"
        );

        // Identify which of (pa, pb) is stage 1 (typically registration order pa -> pb)
        let (stage1, stage2, pe1) = match pa.read_frame(Duration::from_millis(500)) {
            Ok(ReadEvent::Frame(f))
                if f.get("event").and_then(Value::as_str) == Some("process_session") =>
            {
                (&mut pa, &mut pb, f)
            }
            _ => {
                let (f, _) = try_fail!(pb.expect_event("process_session", SHORT_TIMEOUT));
                (&mut pb, &mut pa, f)
            }
        };
        try_fail!(validate_process_session(&pe1));
        check!(
            pe1.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && pe1.pointer("/transcript/text").and_then(Value::as_str) == Some("um chain raw")
                && pe1.get("last_revision").and_then(Value::as_u64) == Some(expected_last_rev)
                && pe1.get("captured").and_then(Value::as_bool) == Some(true),
            "unexpected stage 1 process_session: {pe1}"
        );
        if has_edit_stage1 {
            check!(
                pe1.pointer("/latest_edit/edit_revision").and_then(Value::as_u64) == Some(1),
                "stage 1 process_session missing latest_edit: {pe1}"
            );
        }

        // After handoff to stage 1, P0 MUST fail status/heartbeat/complete/cancel with invalid_state!
        try_fail!(p0.call_err(
            json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
        try_fail!(p0.call_err(
            json!({ "op": "heartbeat", "session": sid }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
        try_fail!(p0.call_err(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "p0 hijack" } }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
        try_fail!(p0.call_err(
            json!({ "op": "cancel", "session": sid }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));

        // Stage 1 streams live_transcript: revision <= last_revision fails invalid_argument; last_revision + 1 succeeds!
        if has_feature(&paf, "live_transcript") && has_feature(&pbf, "live_transcript") {
            if expected_last_rev > 0 {
                try_fail!(stage1.call_err(
                    json!({
                        "op": "live_transcript", "session": sid,
                        "transcript": { "revision": expected_last_rev, "stable": "dup", "tentative": "" }
                    }),
                    "invalid_argument",
                    SHORT_TIMEOUT,
                ));
            }
            expected_last_rev += 1;
            try_fail!(stage1.call_ok(
                json!({
                    "op": "live_transcript", "session": sid,
                    "transcript": { "revision": expected_last_rev, "stable": "Stage 1 preview", "tentative": "" }
                }),
                SHORT_TIMEOUT,
            ));
            if has_feature(&cf, "live_transcript") {
                let (lt_s1, _) = try_fail!(c.expect_event("live_transcript", SHORT_TIMEOUT));
                check!(
                    lt_s1.pointer("/transcript/revision").and_then(Value::as_u64)
                        == Some(expected_last_rev),
                    "stage 1 live_transcript revision mismatch: {lt_s1}"
                );
            }
        }

        // Stage 1 receives mid-session context and live_transcript_edit (P0 must NOT receive them!)
        if has_feature(&cf, "context") && has_feature(&paf, "context") && has_feature(&pbf, "context") {
            try_fail!(c.call_ok(
                json!({
                    "op": "context", "session": sid,
                    "context": { "field_kind": "code", "title": "Chain Mid-Session" }
                }),
                SHORT_TIMEOUT,
            ));
            let (ce, _) = try_fail!(stage1.expect_event("context", SHORT_TIMEOUT));
            check!(
                ce.pointer("/context/title").and_then(Value::as_str) == Some("Chain Mid-Session"),
                "stage 1 did not receive mid-session context: {ce}"
            );
        }
        if has_edit_stage1 {
            try_fail!(c.call_ok(
                json!({
                    "op": "live_transcript_edit", "session": sid,
                    "edit": { "edit_revision": 2, "base_revision": expected_last_rev, "text": "chain edit 2" }
                }),
                SHORT_TIMEOUT,
            ));
            let (ee, _) = try_fail!(stage1.expect_event("live_transcript_edit", SHORT_TIMEOUT));
            check!(
                ee.pointer("/edit/edit_revision").and_then(Value::as_u64) == Some(2),
                "stage 1 did not receive mid-session live_transcript_edit: {ee}"
            );
        }
        try_fail!(p0.expect_silence(Duration::from_millis(80)));

        // Stage 1 completes (even with post_process: false, which is ignored on processors per §7.4!) -> dispatches to Stage 2
        try_fail!(stage1.call_ok(
            json!({
                "op": "complete", "session": sid,
                "transcript": { "text": "refined stage 1" },
                "post_process": false
            }),
            SHORT_TIMEOUT,
        ));
        let (st2, _) = try_fail!(c.expect_event("status", SHORT_TIMEOUT));
        check!(
            st2.pointer("/status/phase").and_then(Value::as_str) == Some("processing")
                && st2.pointer("/status/code").and_then(Value::as_str) == Some("formatting"),
            "expected status(processing, formatting) on stage 2 dispatch, got {st2}"
        );
        let (pe2, _) = try_fail!(stage2.expect_event("process_session", SHORT_TIMEOUT));
        try_fail!(validate_process_session(&pe2));
        check!(
            pe2.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && pe2.pointer("/transcript/text").and_then(Value::as_str) == Some("refined stage 1")
                && pe2.get("last_revision").and_then(Value::as_u64) == Some(expected_last_rev),
            "unexpected stage 2 process_session: {pe2}"
        );
        if has_feature(&cf, "context") && has_feature(&paf, "context") && has_feature(&pbf, "context") {
            check!(
                pe2.pointer("/context/title").and_then(Value::as_str) == Some("Chain Mid-Session"),
                "stage 2 missing updated mid-session context: {pe2}"
            );
        }
        if has_edit_stage1 {
            check!(
                pe2.pointer("/latest_edit/edit_revision").and_then(Value::as_u64) == Some(2),
                "stage 2 missing updated latest_edit: {pe2}"
            );
        }

        // Stage 2 completes -> Consumer gets refined stage 2 -> Consumer acks -> ONLY P0 gets finished!
        try_fail!(stage2.call_ok(
            json!({
                "op": "complete", "session": sid,
                "transcript": { "text": "Refined stage 2!" }
            }),
            SHORT_TIMEOUT,
        ));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("Refined stage 2!"),
            "Consumer did not receive stage 2 final transcript: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));

        let (fin, _) = try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
        try_fail!(validate_finished_event(&fin));
        check!(
            fin.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && fin.get("applied").and_then(Value::as_bool) == Some(true),
            "P0 did not receive finished(applied: true): {fin}"
        );
        try_fail!(stage1.expect_silence(Duration::from_millis(120)));
        try_fail!(stage2.expect_silence(Duration::from_millis(120)));
    }
    TestOutcome::Pass
}

fn test_processor_bypass_rules(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p0 = try_fail!(env.connect_provider());
    let mut p1 = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.bypass", "Bypass", CORE_FEATURES));
    try_fail!(provider_hello_with_role(&mut p0, "Bypass Cap", Some("capture"), CORE_FEATURES));
    try_fail!(provider_hello_with_role(
        &mut p1,
        "Bypass Proc",
        Some("processor"),
        &["live_transcript", "context"]
    ));
    try_outcome!(env.focus_app(&app));

    // 1) Explicit post_process: null -> invalid_argument (session stays alive)
    // 2) post_process: false -> bypasses P1 and delivers directly!
    let (s1, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
    try_fail!(p0.call_err(
        json!({
            "op": "complete", "session": s1,
            "transcript": { "text": "invalid null flag" },
            "post_process": null
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(p0.call_ok(
        json!({
            "op": "complete", "session": s1,
            "transcript": { "text": "already formatted" },
            "post_process": false
        }),
        SHORT_TIMEOUT,
    ));
    let (tr1, skipped1) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        skipped1.is_empty()
            && tr1.pointer("/transcript/text").and_then(Value::as_str) == Some("already formatted"),
        "post_process=false did not bypass processor directly: tr={tr1} skipped={skipped1:?}"
    );
    try_fail!(p1.expect_silence(Duration::from_millis(120)));
    try_fail!(c.call_ok(json!({ "op": "ack", "session": s1, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));

    // 3) Empty submit command { text: "", submit: true } -> bypasses P1 and delivers directly!
    let (s2, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
    try_fail!(p0.call_ok(
        json!({
            "op": "complete", "session": s2,
            "transcript": { "text": "", "submit": true }
        }),
        SHORT_TIMEOUT,
    ));
    let (tr2, skipped2) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        skipped2.is_empty()
            && tr2.pointer("/transcript/text").and_then(Value::as_str) == Some("")
            && tr2.pointer("/transcript/submit").and_then(Value::as_bool) == Some(true),
        "empty submit=true did not bypass processor directly: tr={tr2} skipped={skipped2:?}"
    );
    try_fail!(p1.expect_silence(Duration::from_millis(120)));
    try_fail!(c.call_ok(json!({ "op": "ack", "session": s2, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_processor_uncaptured_flow(env: &mut TestEnv) -> TestOutcome {
    try_outcome!(env.unfocus());
    let mut p0 = try_fail!(env.connect_provider());
    let mut p1 = try_fail!(env.connect_provider());

    try_fail!(provider_hello_with_role(&mut p0, "Uncap Cap", Some("capture"), CORE_FEATURES));
    try_fail!(provider_hello_with_role(
        &mut p1,
        "Uncap Proc",
        Some("processor"),
        &["live_transcript", "live_transcript_edit", "context"]
    ));

    let (ok, _) = try_fail!(p0.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    let (tu, _) = try_fail!(p0.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu));
    check!(
        tu.get("captured").and_then(Value::as_bool) == Some(false)
            && tu.get("features").and_then(Value::as_array).is_some_and(Vec::is_empty),
        "expected uncaptured target_updated(captured: false, features: []), got {tu}"
    );

    try_fail!(p0.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "um raw uncaptured" } }),
        SHORT_TIMEOUT,
    ));

    let (pe, _) = try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));
    try_fail!(validate_process_session(&pe));
    check!(
        pe.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && pe.get("captured").and_then(Value::as_bool) == Some(false)
            && is_absent_or_null(&pe, "target")
            && is_absent_or_null(&pe, "context")
            && is_absent_or_null(&pe, "latest_edit")
            && pe.get("features").and_then(Value::as_array).is_some_and(Vec::is_empty)
            && pe.pointer("/transcript/text").and_then(Value::as_str) == Some("um raw uncaptured"),
        "unexpected uncaptured process_session: {pe}"
    );

    try_fail!(p1.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "Refined uncaptured." } }),
        SHORT_TIMEOUT,
    ));

    let (fin, _) = try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
    try_fail!(validate_finished_event(&fin));
    check!(
        fin.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && fin.get("applied").and_then(Value::as_bool) == Some(false)
            && fin.pointer("/transcript/text").and_then(Value::as_str)
                == Some("Refined uncaptured."),
        "uncaptured post-processed finished must carry applied=false and refined transcript: {fin}"
    );
    try_fail!(p1.expect_silence(Duration::from_millis(120)));
    TestOutcome::Pass
}

fn test_processor_fallback_abort_and_disconnects(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));

    // 1) P1 disconnects mid-process_session -> fallback to stage_transcript (raw) delivered to Consumer!
    {
        let mut c = try_fail!(app.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.pfb1", "PFB1", CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p0, "PFB1 Cap", Some("capture"), CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p1, "PFB1 Proc", Some("processor"), &["context"]));
        try_outcome!(env.focus_app(&app));

        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "raw survives p1 drop" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));
        drop(p1);

        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("raw survives p1 drop"),
            "P1 disconnect did not fall back to stage_transcript: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
        let (fin, _) = try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
        check!(fin.get("applied").and_then(Value::as_bool) == Some(true), "expected applied=true: {fin}");
    }

    // 2) P1 calls cancel(code: "error") -> fallback to stage_transcript (raw) delivered to Consumer!
    {
        let mut c = try_fail!(app.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.pfb2", "PFB2", CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p0, "PFB2 Cap", Some("capture"), CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p1, "PFB2 Proc", Some("processor"), &["context"]));
        try_outcome!(env.focus_app(&app));

        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "raw survives p1 error" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));
        try_fail!(p1.call_ok(
            json!({ "op": "cancel", "session": sid, "code": "error", "message": "model crashed" }),
            SHORT_TIMEOUT,
        ));

        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("raw survives p1 error"),
            "P1 cancel(error) did not fall back to stage_transcript: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
        let (fin, _) = try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
        check!(fin.get("applied").and_then(Value::as_bool) == Some(true), "expected applied=true: {fin}");
    }

    // 3) P1 calls cancel(code: "user_cancelled") and cancel(code: "no_speech") -> semantic abort to Consumer AND P0!
    for abort_code in ["user_cancelled", "no_speech"] {
        let mut c = try_fail!(app.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.pab", "PAB", CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p0, "PAB Cap", Some("capture"), CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p1, "PAB Proc", Some("processor"), &["context"]));
        try_outcome!(env.focus_app(&app));

        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "abort me" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));
        try_fail!(p1.call_ok(
            json!({ "op": "cancel", "session": sid, "code": abort_code }),
            SHORT_TIMEOUT,
        ));

        let (ce, _) = try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
        check!(
            ce.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && ce.get("code").and_then(Value::as_str) == Some(abort_code),
            "Consumer did not receive ended({abort_code}): {ce}"
        );
        let (pe, _) = try_fail!(p0.expect_event("ended", SHORT_TIMEOUT));
        check!(
            pe.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && pe.get("code").and_then(Value::as_str) == Some(abort_code),
            "Capture Provider P0 did not receive ended({abort_code}): {pe}"
        );
    }

    // 4) P0 disconnects while P1 is processing a captured session -> session stays alive, P1 completes, Consumer acks cleanly!
    {
        let mut c = try_fail!(app.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.p0drop", "P0Drop", CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p0, "P0Drop Cap", Some("capture"), CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p1, "P0Drop Proc", Some("processor"), &["context"]));
        try_outcome!(env.focus_app(&app));

        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "raw before p0 drop" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("status", SHORT_TIMEOUT));
        try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));

        drop(p0);
        try_fail!(c.expect_silence(Duration::from_millis(120)));
        try_fail!(p1.expect_silence(Duration::from_millis(120)));

        try_fail!(p1.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "Refined after P0 drop." } }),
            SHORT_TIMEOUT,
        ));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("Refined after P0 drop."),
            "unexpected transcript after P0 drop: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
    }

    // 5) P0 disconnects while P1 is processing an UNCAPTURED session -> P1 gets ended(provider_disconnected) (§5.2)
    {
        try_outcome!(env.unfocus());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());
        try_fail!(provider_hello_with_role(&mut p0, "P0Uncap Cap", Some("capture"), CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p1, "P0Uncap Proc", Some("processor"), &[]));

        let (ok, _) = try_fail!(p0.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(p0.expect_event("target_updated", SHORT_TIMEOUT));
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "raw uncap" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));

        drop(p0);
        let (pe, _) = try_fail!(p1.expect_event("ended", SHORT_TIMEOUT));
        check!(
            pe.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && pe.get("code").and_then(Value::as_str) == Some("provider_disconnected"),
            "expected P1 ended(provider_disconnected) on uncaptured P0 drop, got {pe}"
        );
    }

    // 6) Consumer cancels while P1 is processing -> emits ended to BOTH P1 and P0!
    {
        let mut c = try_fail!(app.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.ccanc", "CCanc", CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p0, "CCanc Cap", Some("capture"), CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p1, "CCanc Proc", Some("processor"), &["context"]));
        try_outcome!(env.focus_app(&app));

        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "raw" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));

        try_fail!(c.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
        let (e1, _) = try_fail!(p1.expect_event("ended", SHORT_TIMEOUT));
        let (e0, _) = try_fail!(p0.expect_event("ended", SHORT_TIMEOUT));
        check!(
            e1.get("code").and_then(Value::as_str) == Some("user_cancelled")
                && e0.get("code").and_then(Value::as_str) == Some("user_cancelled"),
            "Consumer cancel during post-processing must emit ended(user_cancelled) to P1 & P0: p1={e1}, p0={e0}"
        );
    }

    // 7) Consumer disconnects while P1 is processing -> emits ended(consumer_disconnected) to BOTH P1 and P0!
    {
        let mut c = try_fail!(app.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.cdrop", "CDrop", CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p0, "CDrop Cap", Some("capture"), CORE_FEATURES));
        try_fail!(provider_hello_with_role(&mut p1, "CDrop Proc", Some("processor"), &["context"]));
        try_outcome!(env.focus_app(&app));

        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "raw" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));

        drop(c);
        let (e1, _) = try_fail!(p1.expect_event("ended", SHORT_TIMEOUT));
        let (e0, _) = try_fail!(p0.expect_event("ended", SHORT_TIMEOUT));
        check!(
            e1.get("code").and_then(Value::as_str) == Some("consumer_disconnected")
                && e0.get("code").and_then(Value::as_str) == Some("consumer_disconnected"),
            "Consumer disconnect during post-processing must emit ended(consumer_disconnected) to P1 & P0: p1={e1}, p0={e0}"
        );
    }
    TestOutcome::Pass
}
