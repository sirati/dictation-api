//! RFC-Draft §7 conformance tests: Provider protocol (begin conflicts/policy, broker trigger,
//! resolve_end stale/unissued matrix, uncaptured complete/cancel, cross-peer session isolation).

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, has_feature, provider_hello, TestCase, TestEnv, TestOutcome, TestRequirements,
    SHORT_TIMEOUT,
};
use crate::validate::{is_absent_or_null, validate_target_binding};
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
        &["context", "end_intent"]
    ));
    try_fail!(consumer_hello(
        &mut cb,
        "org.test.b",
        "AppB",
        &["context", "end_intent"]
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
