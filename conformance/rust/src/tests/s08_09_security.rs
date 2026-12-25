//! RFC-Draft §8 & §9 conformance tests: error invariance, parser hardening, Broker resilience,
//! PID non-leakage, and cross-Consumer context privacy isolation.

use std::time::Duration;

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, has_feature, provider_hello, start_captured_session, TestCase, TestEnv,
    TestOutcome, TestRequirements, SHORT_TIMEOUT,
};
use crate::validate::{is_absent_or_null, validate_target_binding};
use crate::wire::ReadEvent;
use crate::{check, try_fail, try_outcome};

pub fn tests() -> Vec<TestCase> {
    vec![
        TestCase {
            id: "s08_api_error_leaves_connection_and_session_intact",
            section: "§8.1",
            title: "Request ApiErrors leave connection open and session state unchanged",
            rfc_ref: "RFC §8.1: ApiError leaves connection open and state unchanged (except unsupported_version/limit_exceeded on hello).",
            req: TestRequirements::both_focus(),
            run: test_api_error_leaves_state_intact,
        },
        TestCase {
            id: "s09_deep_json_nesting_and_broker_resilience",
            section: "§9.4",
            title: "Reject deeply nested JSON cleanly and remain healthy for subsequent clean peers",
            rfc_ref: "RFC §9.4: Brokers MUST bound JSON nesting depth and survive malformed/hostile peers.",
            req: TestRequirements::both(),
            run: test_deep_nesting_and_resilience,
        },
        TestCase {
            id: "s09_no_consumer_pid_transmitted_to_provider",
            section: "§9.1",
            title: "Never transmit Consumer OS PID in start_session or target_updated",
            rfc_ref: "RFC §2.3, §3.1 & §9.1: The Broker MUST NEVER transmit a Consumer's OS PID to a Provider.",
            req: TestRequirements::both_focus(),
            run: test_no_pid_leaked_to_provider,
        },
        TestCase {
            id: "s09_context_privacy_drop_queued_on_claim",
            section: "§9.4",
            title: "Ensure prior Consumer context is cleared on target_updated and never leaked after transfer",
            rfc_ref: "RFC §3.5, §5.4.5, §6.3 & §9.4: Drop prior queued context on claim and clear prior context on target_updated.",
            req: TestRequirements::both_focus(),
            run: test_context_privacy_on_claim,
        },
    ]
}

fn test_api_error_leaves_state_intact(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.err", "Err", &[]));
    try_fail!(provider_hello(&mut p, "Err Provider", &[]));
    try_outcome!(env.focus_app(&app));

    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // Trigger several ApiErrors on both Consumer and Provider mid-session
    try_fail!(c.call_err(json!({ "op": "bogus_op" }), "unsupported_operation", SHORT_TIMEOUT));
    try_fail!(c.call_err(
        json!({ "op": "ack", "session": sid, "applied": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(c.call_err(
        json!({ "op": "cancel", "session": "does-not-exist" }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "" } }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // Session MUST still be intact and complete normally!
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "still alive" } }),
        SHORT_TIMEOUT,
    ));
    let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr.pointer("/transcript/text").and_then(Value::as_str) == Some("still alive"),
        "session damaged by prior ApiErrors: {tr}"
    );
    try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_deep_nesting_and_resilience(env: &mut TestEnv) -> TestOutcome {
    // 1) Deeply nested JSON (depth 512) -> must close or return invalid_argument cleanly
    let depth = 512;
    let mut nested = String::with_capacity(depth * 7 + 64);
    nested.push_str("{\"id\":1,\"op\":\"hello\",\"major\":1,\"minor\":0,\"application\":{\"id\":\"a\",\"name\":\"A\"},\"x\":");
    for _ in 0..depth {
        nested.push_str("{\"a\":");
    }
    nested.push('1');
    for _ in 0..depth {
        nested.push('}');
    }
    nested.push_str("}\n");

    let mut hostile = try_fail!(env.connect_consumer());
    let _ = hostile.write_raw(nested.as_bytes());
    match try_fail!(hostile.read_frame(SHORT_TIMEOUT)) {
        ReadEvent::Eof => {}
        ReadEvent::Frame(f) => {
            let ok_reject = f.pointer("/error/code").and_then(Value::as_str)
                == Some("invalid_argument")
                || f.get("event").and_then(Value::as_str) == Some("disconnected");
            check!(
                ok_reject,
                "deeply nested JSON (depth {depth}) should be rejected cleanly, got {f}"
            );
        }
        ReadEvent::Timeout => {
            return TestOutcome::Fail("Broker hung on deeply nested JSON".into());
        }
    }
    drop(hostile);

    // 2) Broker MUST still be completely healthy for clean Consumer and Provider
    let mut c = try_fail!(env.connect_consumer());
    let mut p = try_fail!(env.connect_provider());
    try_fail!(consumer_hello(&mut c, "org.test.clean", "Clean", &[]));
    try_fail!(provider_hello(&mut p, "Clean Provider", &[]));
    let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_no_pid_leaked_to_provider(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca, "org.test.nopid.a", "NoPidA", &[]));
    try_fail!(consumer_hello(&mut cb, "org.test.nopid.b", "NoPidB", &[]));
    try_fail!(provider_hello(&mut p, "NoPid Provider", &[]));

    try_outcome!(env.focus_app(&app_a));
    let (sid, _, start_ev) = try_fail!(start_captured_session(&mut ca, &mut p, None));
    try_fail!(validate_target_binding(&start_ev));
    check!(
        start_ev.get("pid").is_none()
            && start_ev.pointer("/target/pid").is_none()
            && start_ev.pointer("/target/process_id").is_none(),
        "start_session leaked OS PID: {start_ev}"
    );

    try_outcome!(env.focus_app(&app_b));
    try_fail!(cb.call_ok(json!({ "op": "claim" }), SHORT_TIMEOUT));
    let (tu, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu));
    check!(
        tu.get("pid").is_none()
            && tu.pointer("/target/pid").is_none()
            && tu.pointer("/target/process_id").is_none(),
        "target_updated leaked OS PID: {tu}"
    );

    try_fail!(ca.expect_event("ended", SHORT_TIMEOUT));
    try_fail!(cb.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_context_privacy_on_claim(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    let cfa = try_fail!(consumer_hello(&mut ca, "org.test.priv.a", "PrivA", &["context"]));
    let cfb = try_fail!(consumer_hello(&mut cb, "org.test.priv.b", "PrivB", &["context"]));
    let pf = try_fail!(provider_hello(&mut p, "Priv Provider", &["context"]));
    if !has_feature(&cfa, "context") || !has_feature(&cfb, "context") || !has_feature(&pf, "context")
    {
        return TestOutcome::Skip("Broker did not negotiate context".into());
    }

    try_outcome!(env.focus_app(&app_a));
    let (sid, _, _) = try_fail!(start_captured_session(
        &mut ca,
        &mut p,
        Some(json!({ "field_kind": "email", "before_cursor": "CONFIDENTIAL_APP_A" })),
    ));

    // App A queues a mid-session context update right before App B claims (without Provider reading yet)
    try_fail!(ca.call_ok(
        json!({
            "op": "context", "session": sid,
            "context": { "field_kind": "email", "before_cursor": "CONFIDENTIAL_QUEUED_A" }
        }),
        SHORT_TIMEOUT,
    ));

    // App B claims without context -> target_updated MUST clear context, and NO context from A
    // may arrive AFTER target_updated!
    try_outcome!(env.focus_app(&app_b));
    try_fail!(cb.call_ok(json!({ "op": "claim" }), SHORT_TIMEOUT));
    try_fail!(ca.expect_event("ended", SHORT_TIMEOUT));

    let (tu, _before) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu));
    check!(
        is_absent_or_null(&tu, "context"),
        "target_updated carried prior owner's context: {tu}"
    );
    // No leaked context event from App A may arrive after target_updated!
    let after = try_fail!(p.drain_for(Duration::from_millis(150)));
    check!(
        !after
            .iter()
            .any(|e| e.get("event").and_then(Value::as_str) == Some("context")),
        "stale context from prior owner arrived AFTER target_updated: {after:?}"
    );

    try_fail!(cb.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    TestOutcome::Pass
}
