//! RFC-Draft §5.5, §6.1–§6.5, §7.2, §7.5–§7.6 & §8.1–§8.2 conformance tests:
//! Provider security levels, arbitrary ordered security ladders, proactive `begin` rejection
//! and automatic switching, reactive `decline(min_security)` rejection and switching,
//! `start`/`query_active`/`claim` security gating, and `"processor"` stage security gating.

use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, consumer_hello_with_security, provider_hello, provider_hello_full,
    provider_hello_with_role, start_captured_session, PolicyResetGuard, TestCase, TestEnv,
    TestOutcome, TestRequirements, CORE_FEATURES, SHORT_TIMEOUT,
};
use crate::validate::{
    is_absent_or_null, validate_finished_event, validate_offer_event, validate_process_session,
    validate_session_snapshot, validate_start_session, validate_target_binding,
};
use crate::wire::{RawConn, ReadEvent};
use crate::{check, try_fail, try_outcome};

pub fn tests() -> Vec<TestCase> {
    vec![
        TestCase {
            id: "s05_security_levels_default_and_invalid_arguments",
            section: "§5.5",
            title: "Verify default HelloReply.security_levels [\"online\", \"offline\"], unclassified Provider default, and invalid_argument on unknown/missing min_security",
            rfc_ref: "RFC §5.5, §6.1, §6.2 & §6.3: Default ordered security_levels, unclassified fallback to security_levels[0], and fail-closed invalid_argument validation.",
            req: TestRequirements::both_focus(),
            run: test_default_security_levels_and_invalid_args,
        },
        TestCase {
            id: "s05_security_levels_custom_ladder_ordering",
            section: "§5.5",
            title: "Verify arbitrary 4-level ordered security ladder [\"online\", \"self_hosted\", \"offline\", \"enclave\"] and rank satisfaction",
            rfc_ref: "RFC §5.5: Arbitrary precision ordered security_levels list with index(A) >= index(B) satisfaction semantics.",
            req: TestRequirements::both_focus().with_policy(),
            run: test_custom_security_ladder,
        },
        TestCase {
            id: "s05_security_proactive_begin_rejection_and_switch",
            section: "§5.5",
            title: "Proactive begin rejection (insufficient_security), automatic security_switch via hello/set_security/app_security, fail-closed without offline Provider, and focus isolation",
            rfc_ref: "RFC §5.5, §6.1 & §7.2: Focused-app security floor, proactive begin rejection with insufficient_security, automatic start_session(reason: security_switch), focus isolation, and app_security on non-DDP PID.",
            req: TestRequirements::both_focus().with_policy(),
            run: test_proactive_begin_rejection_and_switch,
        },
        TestCase {
            id: "s05_security_reactive_decline_rejection_and_switch",
            section: "§6.2",
            title: "Reactive decline(min_security) aborts insecure session with ended(insufficient_security), triggers security_switch while focused, rejects already-satisfied levels, and suppresses switch after focus loss",
            rfc_ref: "RFC §5.5 & §6.2: Reactive decline(min_security) fail-closed abort (never target_updated(false)), automatic switch while focused, invalid_argument on non-strictly-higher level, and no switch after focus shift.",
            req: TestRequirements::both_focus().with_policy(),
            run: test_reactive_decline_rejection_and_switch,
        },
        TestCase {
            id: "s05_security_start_query_active_and_claim_gating",
            section: "§6.2",
            title: "Security gating on start (provider selection, insufficient_security vs provider_unavailable), query_active, and claim (probe budget spend)",
            rfc_ref: "RFC §5.5, §6.2 & §6.3: Effective min_security on start, standing min_security filtering on query_active, and insufficient_security spending failed-claim probe budget.",
            req: TestRequirements::both_focus().with_policy(),
            run: test_start_query_active_and_claim_gating,
        },
        TestCase {
            id: "s05_security_processor_stage_gating",
            section: "§7.5",
            title: "Skip lower-security processor stages for min_security sessions and mid-session set_security upgrades (never lowered)",
            rfc_ref: "RFC §5.5, §6.1 & §7.5: Skip processor stages below session.min_security; mid-session set_security raises (never lowers) session.min_security for subsequent processor selection.",
            req: TestRequirements::both_focus().with_policy(),
            run: test_processor_stage_gating,
        },
    ]
}

fn expect_security_switch(provider: &mut RawConn) -> Result<(String, Value), String> {
    let (ev, skipped) = provider.expect_event("start_session", SHORT_TIMEOUT)?;
    if !skipped.is_empty() {
        return Err(format!(
            "unexpected frames before security_switch start_session: {skipped:?}"
        ));
    }
    validate_start_session(&ev)?;
    if ev.get("captured").and_then(Value::as_bool) != Some(false) {
        return Err(format!(
            "security_switch start_session must have captured=false: {ev}"
        ));
    }
    if !is_absent_or_null(&ev, "target") || !is_absent_or_null(&ev, "context") {
        return Err(format!(
            "security_switch start_session must have null/omitted target and context: {ev}"
        ));
    }
    if ev
        .get("features")
        .and_then(Value::as_array)
        .is_none_or(|a| !a.is_empty())
    {
        return Err(format!(
            "security_switch start_session must have features=[]: {ev}"
        ));
    }
    if ev.get("reason").and_then(Value::as_str) != Some("security_switch") {
        return Err(format!(
            "security_switch start_session must have reason='security_switch': {ev}"
        ));
    }
    let sid = ev
        .get("session")
        .and_then(Value::as_str)
        .ok_or("start_session missing session")?
        .to_string();
    Ok((sid, ev))
}

fn test_default_security_levels_and_invalid_args(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));

    // 1) Pre-hello set_security -> not_authorized; invalid min_security on hello -> invalid_argument (connection stays open)
    let mut c_a = try_fail!(app_a.connect());
    try_fail!(c_a.call_err(
        json!({ "op": "set_security", "min_security": "offline" }),
        "not_authorized",
        SHORT_TIMEOUT,
    ));
    for bad_ms in [json!("nonexistent_level"), json!("UPPER"), json!(""), json!(123)] {
        try_fail!(c_a
            .call_err(
                json!({
                    "op": "hello", "major": 0, "minor": 1,
                    "application": { "id": "org.test.secdef.a", "name": "SecDefA" },
                    "min_security": bad_ms
                }),
                "invalid_argument",
                SHORT_TIMEOUT,
            )
            .map_err(|e| format!("hello with bad min_security {bad_ms} not rejected: {e}")));
    }

    // Valid Consumer hello: HelloReply.security_levels MUST default to ["online", "offline"]
    let (_, c_levels) = try_fail!(consumer_hello_with_security(
        &mut c_a,
        "org.test.secdef.a",
        "SecDefA",
        &[],
        None
    ));
    check!(
        c_levels.as_deref() == Some(&["online".to_string(), "offline".to_string()][..]),
        "Consumer default HelloReply.security_levels must be [\"online\", \"offline\"], got {c_levels:?}"
    );

    // Consumer hello with explicit min_security: null also succeeds and returns default security_levels
    let mut c_b = try_fail!(app_b.connect());
    let (ok_b, _) = try_fail!(c_b.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.secdef.b", "name": "SecDefB" },
            "min_security": null
        }),
        SHORT_TIMEOUT,
    ));
    let (_, _, b_levels) = try_fail!(crate::validate::validate_hello_reply(&ok_b));
    check!(
        b_levels.as_deref() == Some(&["online".to_string(), "offline".to_string()][..]),
        "Consumer HelloReply.security_levels with min_security:null must be [\"online\", \"offline\"], got {b_levels:?}"
    );

    // Consumer hello with explicit min_security: "online" also succeeds and returns default security_levels
    {
        let mut c_on = try_fail!(app_a.connect());
        let (_, on_levels) = try_fail!(consumer_hello_with_security(
            &mut c_on,
            "org.test.secdef.on",
            "SecDefOn",
            &[],
            Some("online"),
        ));
        check!(
            on_levels.as_deref() == Some(&["online".to_string(), "offline".to_string()][..]),
            "Consumer HelloReply.security_levels with min_security:'online' must be [\"online\", \"offline\"], got {on_levels:?}"
        );
    }

    // Unclassified Provider hello: if security_levels present, must also be ["online", "offline"]
    let mut p = try_fail!(env.connect_provider());
    let (_, p_levels) = try_fail!(provider_hello_full(&mut p, "Unclassified Default ASR", None, &[]));
    if let Some(levels) = p_levels {
        check!(
            levels == vec!["online".to_string(), "offline".to_string()],
            "Provider default HelloReply.security_levels must be [\"online\", \"offline\"], got {levels:?}"
        );
    }

    // 2) set_security validation: missing key and unknown/invalid values -> invalid_argument; valid values -> {}
    try_fail!(c_a.call_err(
        json!({ "op": "set_security" }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    for bad_ms in [json!("quantum_enclave"), json!("Offline"), json!(""), json!(42)] {
        try_fail!(c_a
            .call_err(
                json!({ "op": "set_security", "min_security": bad_ms }),
                "invalid_argument",
                SHORT_TIMEOUT,
            )
            .map_err(|e| format!("set_security with {bad_ms} not rejected: {e}")));
    }
    try_fail!(c_a.call_ok(
        json!({ "op": "set_security", "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c_a.call_ok(
        json!({ "op": "set_security", "min_security": "online" }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c_a.call_ok(
        json!({ "op": "set_security", "min_security": null }),
        SHORT_TIMEOUT,
    ));

    // 3) Unclassified Provider defaults to security_levels[0] ("online") on offer, accept, start, and claim
    try_outcome!(env.focus_app(&app_a));

    // Unknown min_security on start -> invalid_argument
    for bad_ms in [json!("nonexistent_level"), json!("BAD"), json!(123)] {
        try_fail!(c_a
            .call_err(
                json!({ "op": "start", "min_security": bad_ms }),
                "invalid_argument",
                SHORT_TIMEOUT,
            )
            .map_err(|e| format!("start with bad min_security {bad_ms} not rejected: {e}")));
    }

    // begin -> offer.security_level == "online"
    let (beg_ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid1 = try_fail!(beg_ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    let (offer1, _) = try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(validate_offer_event(&offer1));
    check!(
        offer1.get("security_level").and_then(Value::as_str) == Some("online"),
        "unclassified Provider offer.security_level must default to 'online', got {offer1}"
    );

    // Unknown min_security on decline -> invalid_argument (offer stays alive!)
    for bad_ms in [json!("nonexistent_level"), json!("BAD"), json!(123)] {
        try_fail!(c_a
            .call_err(
                json!({ "op": "decline", "session": sid1, "min_security": bad_ms }),
                "invalid_argument",
                SHORT_TIMEOUT,
            )
            .map_err(|e| format!("decline with bad min_security {bad_ms} not rejected: {e}")));
    }

    // Accept offer -> SessionSnapshot.security_level == "online"
    let (snap1, _) = try_fail!(c_a.call_ok(
        json!({ "op": "accept", "session": sid1 }),
        SHORT_TIMEOUT,
    ));
    try_fail!(validate_session_snapshot(&snap1));
    check!(
        snap1.get("security_level").and_then(Value::as_str) == Some("online"),
        "accept SessionSnapshot.security_level must default to 'online', got {snap1}"
    );
    try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));

    // Focus App B -> unknown min_security on claim fails with invalid_argument WITHOUT spending claim probe budget!
    try_outcome!(env.focus_app(&app_b));
    for bad_ms in [json!("nonexistent_level"), json!("BAD"), json!(123)] {
        try_fail!(c_b
            .call_err(
                json!({ "op": "claim", "min_security": bad_ms }),
                "invalid_argument",
                SHORT_TIMEOUT,
            )
            .map_err(|e| format!("claim with bad min_security {bad_ms} not rejected: {e}")));
    }
    // Valid claim MUST still succeed and return SessionSnapshot.security_level == "online"!
    let (claim_snap, _) = try_fail!(c_b.call_ok(json!({ "op": "claim" }), SHORT_TIMEOUT));
    try_fail!(validate_session_snapshot(&claim_snap));
    check!(
        claim_snap.get("security_level").and_then(Value::as_str) == Some("online"),
        "claim SessionSnapshot.security_level must default to 'online', got {claim_snap}"
    );
    try_fail!(c_a.expect_event("ended", SHORT_TIMEOUT));
    try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(c_b.call_ok(json!({ "op": "cancel", "session": sid1 }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));

    // Consumer start -> SessionSnapshot.security_level == "online"
    let (sid2, snap2, _) = try_fail!(start_captured_session(&mut c_b, &mut p, None));
    check!(
        snap2.get("security_level").and_then(Value::as_str) == Some("online"),
        "start SessionSnapshot.security_level must default to 'online', got {snap2}"
    );
    try_fail!(c_b.call_ok(json!({ "op": "cancel", "session": sid2 }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_custom_security_ladder(env: &mut TestEnv) -> TestOutcome {
    let _reset = PolicyResetGuard::new(env);
    let ladder = ["online", "self_hosted", "offline", "enclave"];

    try_outcome!(env.policy(&["set_security_levels", "online,self_hosted,offline,enclave"]));
    try_outcome!(env.policy(&["set_provider_security", "SelfHostedCap", "self_hosted"]));
    try_outcome!(env.policy(&["set_provider_security", "EnclaveCap", "enclave"]));

    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let (_, levels) = try_fail!(consumer_hello_with_security(
        &mut c,
        "org.test.ladder",
        "LadderApp",
        &[],
        None
    ));
    let expected: Vec<String> = ladder.iter().map(|s| (*s).to_string()).collect();
    check!(
        levels.as_ref() == Some(&expected),
        "HelloReply.security_levels did not reflect custom 4-level ladder: got {levels:?}, want {expected:?}"
    );
    try_outcome!(env.focus_app(&app));

    // 1) SelfHostedCap alone: satisfies "online" & "self_hosted", rejected for "offline" & "enclave"
    {
        let mut p_self = try_fail!(env.connect_provider());
        try_fail!(provider_hello(&mut p_self, "SelfHostedCap", &[]));

        for req_lvl in ["online", "self_hosted"] {
            let start_id = try_fail!(c.send_cmd(json!({ "op": "start", "min_security": req_lvl })));
            let (ev, _) = try_fail!(p_self.expect_event("start_session", SHORT_TIMEOUT));
            try_fail!(validate_start_session(&ev));
            let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
            try_fail!(p_self.call_ok(
                json!({ "op": "start_result", "session": sid, "accepted": true }),
                SHORT_TIMEOUT,
            ));
            let (rep, _) = try_fail!(c.read_reply(start_id, SHORT_TIMEOUT));
            let snap = try_fail!(rep.get("ok").ok_or_else(|| format!("start({req_lvl}) failed: {rep}")));
            try_fail!(validate_session_snapshot(snap));
            check!(
                snap.get("security_level").and_then(Value::as_str) == Some("self_hosted")
                    && snap.get("provider").and_then(Value::as_str) == Some("SelfHostedCap"),
                "expected self_hosted snapshot for req {req_lvl}, got {snap}"
            );
            try_fail!(c.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
            try_fail!(p_self.expect_event("ended", SHORT_TIMEOUT));
        }

        for req_lvl in ["offline", "enclave"] {
            try_fail!(c
                .call_err(
                    json!({ "op": "start", "min_security": req_lvl }),
                    "insufficient_security",
                    SHORT_TIMEOUT,
                )
                .map_err(|e| format!("SelfHostedCap should be rejected for start({req_lvl}): {e}")));
        }

        // Also check begin under standing set_security across all 4 levels
        for req_lvl in ["online", "self_hosted"] {
            try_fail!(c.call_ok(
                json!({ "op": "set_security", "min_security": req_lvl }),
                SHORT_TIMEOUT,
            ));
            let (ok, _) = try_fail!(p_self.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
            let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
            let (offer, _) = try_fail!(c.expect_event("offer", SHORT_TIMEOUT));
            try_fail!(validate_offer_event(&offer));
            check!(
                offer.get("security_level").and_then(Value::as_str) == Some("self_hosted"),
                "expected offer.security_level='self_hosted', got {offer}"
            );
            try_fail!(p_self.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
            try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
        }
        for req_lvl in ["offline", "enclave"] {
            try_fail!(c.call_ok(
                json!({ "op": "set_security", "min_security": req_lvl }),
                SHORT_TIMEOUT,
            ));
            try_fail!(p_self
                .call_err(json!({ "op": "begin" }), "insufficient_security", SHORT_TIMEOUT)
                .map_err(|e| format!("SelfHostedCap begin should fail for floor {req_lvl}: {e}")));
        }
        try_fail!(c.call_ok(
            json!({ "op": "set_security", "min_security": null }),
            SHORT_TIMEOUT,
        ));
    }
    thread::sleep(Duration::from_millis(50));

    // 2) EnclaveCap alone: satisfies ALL FOUR levels ("online", "self_hosted", "offline", "enclave")
    let mut p_enc = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p_enc, "EnclaveCap", &[]));
    for req_lvl in ladder {
        let start_id = try_fail!(c.send_cmd(json!({ "op": "start", "min_security": req_lvl })));
        let (ev, _) = try_fail!(p_enc.expect_event("start_session", SHORT_TIMEOUT));
        try_fail!(validate_start_session(&ev));
        let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(p_enc.call_ok(
            json!({ "op": "start_result", "session": sid, "accepted": true }),
            SHORT_TIMEOUT,
        ));
        let (rep, _) = try_fail!(c.read_reply(start_id, SHORT_TIMEOUT));
        let snap = try_fail!(rep.get("ok").ok_or_else(|| format!("EnclaveCap start({req_lvl}) failed: {rep}")));
        try_fail!(validate_session_snapshot(snap));
        check!(
            snap.get("security_level").and_then(Value::as_str) == Some("enclave")
                && snap.get("provider").and_then(Value::as_str) == Some("EnclaveCap"),
            "expected enclave snapshot for req {req_lvl}, got {snap}"
        );
        try_fail!(c.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
        try_fail!(p_enc.expect_event("ended", SHORT_TIMEOUT));
    }
    drop(p_enc);
    thread::sleep(Duration::from_millis(50));

    // 2b) With SelfHostedCap connected FIRST and EnclaveCap SECOND, start(offline) selects EnclaveCap
    {
        let mut p_self2 = try_fail!(env.connect_provider());
        try_fail!(provider_hello(&mut p_self2, "SelfHostedCap", &[]));
        let mut p_enc2 = try_fail!(env.connect_provider());
        try_fail!(provider_hello(&mut p_enc2, "EnclaveCap", &[]));

        let start_id = try_fail!(c.send_cmd(json!({ "op": "start", "min_security": "offline" })));
        let (ev, _) = try_fail!(p_enc2.expect_event("start_session", SHORT_TIMEOUT));
        try_fail!(validate_start_session(&ev));
        try_fail!(p_self2.expect_silence(Duration::from_millis(100)));
        let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(p_enc2.call_ok(
            json!({ "op": "start_result", "session": sid, "accepted": true }),
            SHORT_TIMEOUT,
        ));
        let (rep, _) = try_fail!(c.read_reply(start_id, SHORT_TIMEOUT));
        check!(
            rep.pointer("/ok/security_level").and_then(Value::as_str) == Some("enclave")
                && rep.pointer("/ok/provider").and_then(Value::as_str) == Some("EnclaveCap"),
            "expected EnclaveCap selected for min_security='offline', got {rep}"
        );
        try_fail!(c.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
        try_fail!(p_enc2.expect_event("ended", SHORT_TIMEOUT));
    }
    thread::sleep(Duration::from_millis(50));

    // 3) Unclassified Provider still defaults to security_levels[0] ("online") and is rejected for "self_hosted"
    let mut p_unclass = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p_unclass, "UnclassifiedLadderCap", &[]));
    try_fail!(c.call_ok(
        json!({ "op": "set_security", "min_security": "self_hosted" }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p_unclass.call_err(
        json!({ "op": "begin" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_proactive_begin_rejection_and_switch(env: &mut TestEnv) -> TestOutcome {
    let _reset = PolicyResetGuard::new(env);
    try_outcome!(env.policy(&["set_provider_security", "OnlineCap", "online"]));
    try_outcome!(env.policy(&["set_provider_security", "OfflineCap", "offline"]));

    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));

    // Part A: NO offline Provider connected -> fail closed with insufficient_security (no session created!)
    let mut p_online = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p_online, "OnlineCap", &[]));

    let mut c_a = try_fail!(app_a.connect());
    try_fail!(consumer_hello_with_security(
        &mut c_a,
        "org.test.proact.a",
        "ProactA",
        &[],
        Some("offline"),
    ));
    try_outcome!(env.focus_app(&app_a));

    try_fail!(p_online.call_err(
        json!({ "op": "begin" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    try_fail!(c_a.expect_silence(Duration::from_millis(150)));
    try_fail!(p_online.expect_silence(Duration::from_millis(100)));

    // Part B: Connect OfflineCap -> proactive begin rejection + automatic security_switch (via hello min_security)
    let mut p_offline = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p_offline, "OfflineCap", &[]));

    try_fail!(p_online.call_err(
        json!({ "op": "begin" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    let (sid1, _) = try_fail!(expect_security_switch(&mut p_offline));
    try_fail!(p_offline.call_ok(
        json!({ "op": "start_result", "session": sid1, "accepted": true }),
        SHORT_TIMEOUT,
    ));

    let (offer1, _) = try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(validate_offer_event(&offer1));
    check!(
        offer1.get("session").and_then(Value::as_str) == Some(sid1.as_str())
            && offer1.get("provider").and_then(Value::as_str) == Some("OfflineCap")
            && offer1.get("security_level").and_then(Value::as_str) == Some("offline"),
        "unexpected switched offer: {offer1}"
    );
    let (snap1, _) = try_fail!(c_a.call_ok(
        json!({ "op": "accept", "session": sid1 }),
        SHORT_TIMEOUT,
    ));
    try_fail!(validate_session_snapshot(&snap1));
    check!(
        snap1.get("security_level").and_then(Value::as_str) == Some("offline")
            && snap1.get("provider").and_then(Value::as_str) == Some("OfflineCap"),
        "unexpected switched snapshot: {snap1}"
    );
    let (tu1, _) = try_fail!(p_offline.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu1));
    check!(tu1.get("captured").and_then(Value::as_bool) == Some(true), "expected captured=true: {tu1}");

    try_fail!(p_offline.call_ok(
        json!({ "op": "complete", "session": sid1, "transcript": { "text": "secure via hello" } }),
        SHORT_TIMEOUT,
    ));
    let (tr1, _) = try_fail!(c_a.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr1.pointer("/transcript/text").and_then(Value::as_str) == Some("secure via hello"),
        "unexpected transcript: {tr1}"
    );
    try_fail!(c_a.call_ok(
        json!({ "op": "ack", "session": sid1, "applied": true }),
        SHORT_TIMEOUT,
    ));
    let (fin1, _) = try_fail!(p_offline.expect_event("finished", SHORT_TIMEOUT));
    try_fail!(validate_finished_event(&fin1));
    check!(fin1.get("applied").and_then(Value::as_bool) == Some(true), "expected applied=true: {fin1}");
    try_fail!(p_online.expect_silence(Duration::from_millis(100)));

    // Part C: Focus isolation — unfocused Consumer A (min_security: "offline") MUST NOT block focused Consumer B (min_security: null)!
    let mut c_b = try_fail!(app_b.connect());
    try_fail!(consumer_hello(&mut c_b, "org.test.proact.b", "ProactB", &[]));
    try_outcome!(env.focus_app(&app_b));

    let (ok_b, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_b = try_fail!(ok_b.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    let (offer_b, _) = try_fail!(c_b.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(validate_offer_event(&offer_b));
    check!(
        offer_b.get("session").and_then(Value::as_str) == Some(sid_b.as_str())
            && offer_b.get("provider").and_then(Value::as_str) == Some("OnlineCap")
            && offer_b.get("security_level").and_then(Value::as_str) == Some("online"),
        "focused Consumer B should receive online offer: {offer_b}"
    );
    try_fail!(c_a.expect_silence(Duration::from_millis(120)));
    try_fail!(p_offline.expect_silence(Duration::from_millis(120)));
    try_fail!(c_b.call_ok(json!({ "op": "accept", "session": sid_b }), SHORT_TIMEOUT));
    try_fail!(p_online.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(c_b.call_ok(json!({ "op": "cancel", "session": sid_b }), SHORT_TIMEOUT));
    try_fail!(p_online.expect_event("ended", SHORT_TIMEOUT));

    // Part D: Dynamic set_security("offline") triggers switch, and set_security(null) restores online begin
    try_fail!(c_b.call_ok(
        json!({ "op": "set_security", "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p_online.call_err(
        json!({ "op": "begin" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    let (sid_dyn, _) = try_fail!(expect_security_switch(&mut p_offline));
    try_fail!(p_offline.call_ok(
        json!({ "op": "start_result", "session": sid_dyn, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (offer_dyn, _) = try_fail!(c_b.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(validate_offer_event(&offer_dyn));
    check!(
        offer_dyn.get("session").and_then(Value::as_str) == Some(sid_dyn.as_str())
            && offer_dyn.get("security_level").and_then(Value::as_str) == Some("offline"),
        "dynamic set_security offer mismatch: {offer_dyn}"
    );
    try_fail!(c_b.call_ok(json!({ "op": "accept", "session": sid_dyn }), SHORT_TIMEOUT));
    try_fail!(p_offline.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(p_offline.call_ok(
        json!({ "op": "complete", "session": sid_dyn, "transcript": { "text": "secure via set_security" } }),
        SHORT_TIMEOUT,
    ));
    let (tr_dyn, _) = try_fail!(c_b.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr_dyn.pointer("/transcript/text").and_then(Value::as_str) == Some("secure via set_security"),
        "unexpected transcript: {tr_dyn}"
    );
    try_fail!(c_b.call_ok(
        json!({ "op": "ack", "session": sid_dyn, "applied": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p_offline.expect_event("finished", SHORT_TIMEOUT));

    // Clear standing security back to null -> online begin succeeds again
    try_fail!(c_b.call_ok(
        json!({ "op": "set_security", "min_security": null }),
        SHORT_TIMEOUT,
    ));
    let (ok_clr, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_clr = try_fail!(ok_clr.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    let (offer_clr, _) = try_fail!(c_b.expect_event("offer", SHORT_TIMEOUT));
    check!(
        offer_clr.get("security_level").and_then(Value::as_str) == Some("online"),
        "after set_security(null), online begin should offer online session: {offer_clr}"
    );
    try_fail!(p_online.call_ok(json!({ "op": "cancel", "session": sid_clr }), SHORT_TIMEOUT));
    try_fail!(c_b.expect_event("ended", SHORT_TIMEOUT));

    // Drop DDP Consumers before Part E so focused non-DDP PID has no DDP connections even with --no-pid-proxy
    drop(c_a);
    drop(c_b);
    thread::sleep(Duration::from_millis(50));

    // Part E: Broker-configured app_security on a focused non-DDP PID
    let non_ddp = try_fail!(env.spawn_consumer_app("app_non_ddp"));
    let non_ddp_pid = non_ddp.pid().to_string();
    try_outcome!(env.policy(&["set_app_security", &non_ddp_pid, "offline"]));
    try_outcome!(env.focus_app(&non_ddp));

    try_fail!(p_online.call_err(
        json!({ "op": "begin" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    let (sid_nd, _) = try_fail!(expect_security_switch(&mut p_offline));
    try_fail!(p_offline.call_ok(
        json!({ "op": "start_result", "session": sid_nd, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    // Non-DDP focused app -> OfflineCap receives target_updated(captured: false, features: [])
    let (tu_nd, _) = try_fail!(p_offline.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu_nd));
    check!(
        tu_nd.get("session").and_then(Value::as_str) == Some(sid_nd.as_str())
            && tu_nd.get("captured").and_then(Value::as_bool) == Some(false),
        "non-DDP switched session must emit target_updated(captured=false), got {tu_nd}"
    );
    try_fail!(p_offline.call_ok(json!({ "op": "cancel", "session": sid_nd }), SHORT_TIMEOUT));

    // Clearing app_security with empty string restores normal online begin
    try_outcome!(env.policy(&["set_app_security", &non_ddp_pid, ""]));
    let (ok_nd_clr, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_nd_clr = try_fail!(ok_nd_clr.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    let (tu_nd_clr, _) = try_fail!(p_online.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu_nd_clr));
    check!(
        tu_nd_clr.get("captured").and_then(Value::as_bool) == Some(false),
        "expected uncaptured after clearing app_security: {tu_nd_clr}"
    );
    try_fail!(p_online.call_ok(json!({ "op": "cancel", "session": sid_nd_clr }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_reactive_decline_rejection_and_switch(env: &mut TestEnv) -> TestOutcome {
    let _reset = PolicyResetGuard::new(env);
    try_outcome!(env.policy(&["set_provider_security", "OnlineCap", "online"]));
    try_outcome!(env.policy(&["set_provider_security", "OfflineCap", "offline"]));

    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut c_a = try_fail!(app_a.connect());
    let mut c_b = try_fail!(app_b.connect());
    let mut p_online = try_fail!(env.connect_provider());
    let mut p_offline = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c_a, "org.test.react.a", "ReactA", &[]));
    try_fail!(consumer_hello(&mut c_b, "org.test.react.b", "ReactB", &[]));
    try_fail!(provider_hello(&mut p_online, "OnlineCap", &[]));
    try_fail!(provider_hello(&mut p_offline, "OfflineCap", &[]));

    // Part A: End-to-end reactive decline(min_security: "offline") -> ended(insufficient_security) + security_switch
    try_outcome!(env.focus_app(&app_a));
    let (beg1, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid1 = try_fail!(beg1.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    let (offer1, _) = try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(validate_offer_event(&offer1));
    check!(
        offer1.get("session").and_then(Value::as_str) == Some(sid1.as_str())
            && offer1.get("security_level").and_then(Value::as_str) == Some("online"),
        "expected online offer: {offer1}"
    );

    try_fail!(c_a.call_ok(
        json!({ "op": "decline", "session": sid1, "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));

    // Online Provider MUST receive ended(code: "insufficient_security") directly — NEVER target_updated(captured: false)!
    let ev_online = try_fail!(p_online.expect_frame(SHORT_TIMEOUT));
    check!(
        ev_online.get("event").and_then(Value::as_str) == Some("ended")
            && ev_online.get("session").and_then(Value::as_str) == Some(sid1.as_str())
            && ev_online.get("code").and_then(Value::as_str) == Some("insufficient_security"),
        "reactive decline(min_security) MUST emit ended(insufficient_security) (never target_updated), got {ev_online}"
    );
    try_fail!(p_online.expect_silence(Duration::from_millis(120)));

    // Offline Provider automatically receives start_session(captured: false, features: [], reason: "security_switch")
    let (sid2, _) = try_fail!(expect_security_switch(&mut p_offline));
    check!(sid2 != sid1, "switched session must get a new session id");
    try_fail!(p_offline.call_ok(
        json!({ "op": "start_result", "session": sid2, "accepted": true }),
        SHORT_TIMEOUT,
    ));

    let (offer2, _) = try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(validate_offer_event(&offer2));
    check!(
        offer2.get("session").and_then(Value::as_str) == Some(sid2.as_str())
            && offer2.get("provider").and_then(Value::as_str) == Some("OfflineCap")
            && offer2.get("security_level").and_then(Value::as_str) == Some("offline"),
        "expected switched offline offer: {offer2}"
    );
    let (snap2, _) = try_fail!(c_a.call_ok(
        json!({ "op": "accept", "session": sid2 }),
        SHORT_TIMEOUT,
    ));
    try_fail!(validate_session_snapshot(&snap2));
    check!(
        snap2.get("security_level").and_then(Value::as_str) == Some("offline"),
        "expected offline SessionSnapshot: {snap2}"
    );
    try_fail!(p_offline.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(p_offline.call_ok(
        json!({ "op": "complete", "session": sid2, "transcript": { "text": "reactive switched" } }),
        SHORT_TIMEOUT,
    ));
    let (tr2, _) = try_fail!(c_a.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr2.pointer("/transcript/text").and_then(Value::as_str) == Some("reactive switched"),
        "unexpected transcript: {tr2}"
    );
    try_fail!(c_a.call_ok(
        json!({ "op": "ack", "session": sid2, "applied": true }),
        SHORT_TIMEOUT,
    ));
    let (fin2, _) = try_fail!(p_offline.expect_event("finished", SHORT_TIMEOUT));
    check!(fin2.get("applied").and_then(Value::as_bool) == Some(true), "expected applied=true: {fin2}");

    // Part B: decline with min_security already satisfied by offering Provider -> invalid_argument
    {
        // (i) Online offer declined with min_security: "online" -> invalid_argument
        let (beg_on, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid_on = try_fail!(beg_on.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
        try_fail!(c_a.call_err(
            json!({ "op": "decline", "session": sid_on, "min_security": "online" }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ));
        // Offer remains intact -> normal decline succeeds
        try_fail!(c_a.call_ok(
            json!({ "op": "decline", "session": sid_on }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p_online.expect_event("target_updated", SHORT_TIMEOUT));
        try_fail!(p_online.call_ok(json!({ "op": "cancel", "session": sid_on }), SHORT_TIMEOUT));

        // (ii) Offline offer declined with min_security: "online" OR "offline" -> invalid_argument
        let (beg_off, _) = try_fail!(p_offline.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid_off = try_fail!(beg_off.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        let (off_ev, _) = try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
        check!(
            off_ev.get("security_level").and_then(Value::as_str) == Some("offline"),
            "expected offline offer: {off_ev}"
        );
        try_fail!(c_a.call_err(
            json!({ "op": "decline", "session": sid_off, "min_security": "online" }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ));
        try_fail!(c_a.call_err(
            json!({ "op": "decline", "session": sid_off, "min_security": "offline" }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ));
        try_fail!(c_a.call_ok(
            json!({ "op": "decline", "session": sid_off }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p_offline.expect_event("target_updated", SHORT_TIMEOUT));
        try_fail!(p_offline.call_ok(json!({ "op": "cancel", "session": sid_off }), SHORT_TIMEOUT));
    }

    // Part C: decline(min_security: "offline") AFTER focus moved to App B ->
    // aborts insecure session fail-closed (ended(insufficient_security)) WITHOUT launching a switch on App B!
    try_outcome!(env.focus_app(&app_a));
    let (beg3, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid3 = try_fail!(beg3.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));

    // Focus moves away to App B BEFORE Consumer A declines!
    try_outcome!(env.focus_app(&app_b));
    try_fail!(c_a.call_ok(
        json!({ "op": "decline", "session": sid3, "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));

    let ev_on3 = try_fail!(p_online.expect_frame(SHORT_TIMEOUT));
    check!(
        ev_on3.get("event").and_then(Value::as_str) == Some("ended")
            && ev_on3.get("session").and_then(Value::as_str) == Some(sid3.as_str())
            && ev_on3.get("code").and_then(Value::as_str) == Some("insufficient_security"),
        "decline(min_security) after focus loss MUST still abort with ended(insufficient_security), got {ev_on3}"
    );
    try_fail!(p_offline.expect_silence(Duration::from_millis(180)));
    try_fail!(c_b.expect_silence(Duration::from_millis(180)));

    // Part D: Buffered complete in Delivering before decline(min_security: "offline") ->
    // OnlineCap gets finished(applied: false), and focused Consumer A still switches to OfflineCap!
    try_outcome!(env.focus_app(&app_a));
    let (beg4, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid4 = try_fail!(beg4.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(p_online.call_ok(
        json!({ "op": "complete", "session": sid4, "transcript": { "text": "buffered insecure" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c_a.call_ok(
        json!({ "op": "decline", "session": sid4, "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));
    let ev_on4 = try_fail!(p_online.expect_frame(SHORT_TIMEOUT));
    try_fail!(validate_finished_event(&ev_on4));
    check!(
        ev_on4.get("session").and_then(Value::as_str) == Some(sid4.as_str())
            && ev_on4.get("applied").and_then(Value::as_bool) == Some(false),
        "decline(min_security) in Delivering MUST emit finished(applied=false), got {ev_on4}"
    );
    let (sid5, _) = try_fail!(expect_security_switch(&mut p_offline));
    try_fail!(p_offline.call_ok(
        json!({ "op": "start_result", "session": sid5, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (offer5, _) = try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    check!(
        offer5.get("session").and_then(Value::as_str) == Some(sid5.as_str())
            && offer5.get("security_level").and_then(Value::as_str) == Some("offline"),
        "expected switched offline offer after Delivering decline: {offer5}"
    );
    try_fail!(p_offline.call_ok(json!({ "op": "cancel", "session": sid5 }), SHORT_TIMEOUT));
    try_fail!(c_a.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_start_query_active_and_claim_gating(env: &mut TestEnv) -> TestOutcome {
    let _reset = PolicyResetGuard::new(env);
    try_outcome!(env.policy(&["set_provider_security", "OnlineCap", "online"]));
    try_outcome!(env.policy(&["set_provider_security", "OfflineCap", "offline"]));

    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut c_a = try_fail!(app_a.connect());
    let mut c_b = try_fail!(app_b.connect());
    try_fail!(consumer_hello(&mut c_a, "org.test.gate.a", "GateA", &[]));
    try_fail!(consumer_hello(&mut c_b, "org.test.gate.b", "GateB", &[]));

    // Part A1: No Capture Provider connected -> start(min_security: "offline") -> provider_unavailable
    try_outcome!(env.focus_app(&app_a));
    try_fail!(c_a.call_err(
        json!({ "op": "start", "min_security": "offline" }),
        "provider_unavailable",
        SHORT_TIMEOUT,
    ));

    // Part A2: Only OnlineCap connected -> start(min_security: "offline") -> insufficient_security
    let mut p_online = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p_online, "OnlineCap", &[]));

    try_fail!(c_a.call_err(
        json!({ "op": "start", "min_security": "offline" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    // Also standing min_security: "offline" + omitted start.min_security -> insufficient_security
    try_fail!(c_a.call_ok(
        json!({ "op": "set_security", "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c_a.call_err(
        json!({ "op": "start" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    try_fail!(c_a.call_ok(
        json!({ "op": "set_security", "min_security": null }),
        SHORT_TIMEOUT,
    ));

    // Part A3: Connect OfflineCap SECOND (after OnlineCap) -> start(min_security: "offline") selects OfflineCap!
    let mut p_offline = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p_offline, "OfflineCap", &[]));

    let start_id = try_fail!(c_a.send_cmd(json!({ "op": "start", "min_security": "offline" })));
    let (se, _) = try_fail!(p_offline.expect_event("start_session", SHORT_TIMEOUT));
    try_fail!(validate_start_session(&se));
    try_fail!(p_online.expect_silence(Duration::from_millis(100)));
    let sid_off = try_fail!(se.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(p_offline.call_ok(
        json!({ "op": "start_result", "session": sid_off, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (rep, _) = try_fail!(c_a.read_reply(start_id, SHORT_TIMEOUT));
    let snap = try_fail!(rep.get("ok").ok_or_else(|| format!("start(offline) failed: {rep}")));
    try_fail!(validate_session_snapshot(snap));
    check!(
        snap.get("provider").and_then(Value::as_str) == Some("OfflineCap")
            && snap.get("security_level").and_then(Value::as_str) == Some("offline"),
        "expected OfflineCap offline snapshot, got {snap}"
    );
    try_fail!(c_a.call_ok(json!({ "op": "cancel", "session": sid_off }), SHORT_TIMEOUT));
    try_fail!(p_offline.expect_event("ended", SHORT_TIMEOUT));

    // Standing "offline" + request "online" -> effective max is "offline" -> STILL selects OfflineCap!
    try_fail!(c_a.call_ok(
        json!({ "op": "set_security", "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));
    let start_id2 = try_fail!(c_a.send_cmd(json!({ "op": "start", "min_security": "online" })));
    let (se2, _) = try_fail!(p_offline.expect_event("start_session", SHORT_TIMEOUT));
    let sid_off2 = try_fail!(se2.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(p_offline.call_ok(
        json!({ "op": "start_result", "session": sid_off2, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (rep2, _) = try_fail!(c_a.read_reply(start_id2, SHORT_TIMEOUT));
    check!(
        rep2.pointer("/ok/security_level").and_then(Value::as_str) == Some("offline"),
        "effective min_security must be max(standing, request): {rep2}"
    );
    try_fail!(c_a.call_ok(json!({ "op": "cancel", "session": sid_off2 }), SHORT_TIMEOUT));
    try_fail!(p_offline.expect_event("ended", SHORT_TIMEOUT));
    try_fail!(c_a.call_ok(
        json!({ "op": "set_security", "min_security": null }),
        SHORT_TIMEOUT,
    ));

    // Part B: query_active security gating for focused Consumer B with standing min_security: "offline"
    try_fail!(c_b.call_ok(
        json!({ "op": "set_security", "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));

    // B1: External capturing session is "online" -> query_active returns { active: false }
    try_outcome!(env.focus_app(&app_a));
    let (beg_on, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_q_on = try_fail!(beg_on.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(c_a.call_ok(json!({ "op": "accept", "session": sid_q_on }), SHORT_TIMEOUT));
    try_fail!(p_online.expect_event("target_updated", SHORT_TIMEOUT));

    try_outcome!(env.focus_app(&app_b));
    let (qa_on, _) = try_fail!(c_b.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(
        qa_on.get("active").and_then(Value::as_bool) == Some(false),
        "query_active for standing min_security='offline' against external 'online' session MUST be false, got {qa_on}"
    );
    // Budget was spent unconditionally
    try_fail!(c_b.call_err(
        json!({ "op": "query_active" }),
        "query_unavailable",
        SHORT_TIMEOUT,
    ));
    try_fail!(c_a.call_ok(json!({ "op": "cancel", "session": sid_q_on }), SHORT_TIMEOUT));
    try_fail!(p_online.expect_event("ended", SHORT_TIMEOUT));
    // active_cleared MUST NOT fire because active was false
    try_fail!(c_b.expect_silence(Duration::from_millis(120)));

    // B2: External capturing session is "offline" -> query_active returns { active: true }
    try_outcome!(env.focus_app(&app_a));
    let (beg_off, _) = try_fail!(p_offline.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_q_off = try_fail!(beg_off.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(c_a.call_ok(json!({ "op": "accept", "session": sid_q_off }), SHORT_TIMEOUT));
    try_fail!(p_offline.expect_event("target_updated", SHORT_TIMEOUT));

    try_outcome!(env.focus_app(&app_b));
    let (qa_off, _) = try_fail!(c_b.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(
        qa_off.get("active").and_then(Value::as_bool) == Some(true),
        "query_active for standing min_security='offline' against external 'offline' session MUST be true, got {qa_off}"
    );
    try_fail!(c_a.call_ok(json!({ "op": "cancel", "session": sid_q_off }), SHORT_TIMEOUT));
    try_fail!(p_offline.expect_event("ended", SHORT_TIMEOUT));
    try_fail!(c_b.expect_event("active_cleared", SHORT_TIMEOUT));

    // Part C: claim security gating & failed-claim probe budget spend
    // C1: External "online" session; Consumer B (standing null) calls claim(min_security: "offline") ->
    // insufficient_security AND spends probe budget so 2nd claim in same focus stay -> claim_unavailable!
    try_fail!(c_b.call_ok(
        json!({ "op": "set_security", "min_security": null }),
        SHORT_TIMEOUT,
    ));
    try_outcome!(env.focus_app(&app_a));
    let (beg_c1, _) = try_fail!(p_online.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_c1 = try_fail!(beg_c1.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(c_a.call_ok(json!({ "op": "accept", "session": sid_c1 }), SHORT_TIMEOUT));
    try_fail!(p_online.expect_event("target_updated", SHORT_TIMEOUT));

    try_outcome!(env.focus_app(&app_b));
    try_fail!(c_b.call_err(
        json!({ "op": "claim", "min_security": "offline" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    // App A still owns the session
    try_fail!(c_a.expect_silence(Duration::from_millis(100)));
    // Second claim in same focus stay (even without min_security!) MUST fail claim_unavailable (probe budget spent!)
    try_fail!(c_b.call_err(
        json!({ "op": "claim" }),
        "claim_unavailable",
        SHORT_TIMEOUT,
    ));

    // C2: Fresh focus stay with standing set_security("offline") -> claim {} also fails insufficient_security and spends probe!
    try_outcome!(env.unfocus());
    try_outcome!(env.focus_app(&app_b));
    try_fail!(c_b.call_ok(
        json!({ "op": "set_security", "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c_b.call_err(
        json!({ "op": "claim" }),
        "insufficient_security",
        SHORT_TIMEOUT,
    ));
    try_fail!(c_b.call_err(
        json!({ "op": "claim" }),
        "claim_unavailable",
        SHORT_TIMEOUT,
    ));

    try_fail!(c_a.call_ok(json!({ "op": "cancel", "session": sid_c1 }), SHORT_TIMEOUT));
    try_fail!(p_online.expect_event("ended", SHORT_TIMEOUT));

    // C3: Claiming an external "offline" session with min_security: "offline" succeeds!
    try_outcome!(env.focus_app(&app_a));
    let (beg_c3, _) = try_fail!(p_offline.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_c3 = try_fail!(beg_c3.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(c_a.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(c_a.call_ok(json!({ "op": "accept", "session": sid_c3 }), SHORT_TIMEOUT));
    try_fail!(p_offline.expect_event("target_updated", SHORT_TIMEOUT));

    try_outcome!(env.focus_app(&app_b));
    let (snap_c3, _) = try_fail!(c_b.call_ok(
        json!({ "op": "claim", "min_security": "offline" }),
        SHORT_TIMEOUT,
    ));
    try_fail!(validate_session_snapshot(&snap_c3));
    check!(
        snap_c3.get("session").and_then(Value::as_str) == Some(sid_c3.as_str())
            && snap_c3.get("security_level").and_then(Value::as_str) == Some("offline"),
        "expected offline SessionSnapshot on claim, got {snap_c3}"
    );
    let (ended_a, _) = try_fail!(c_a.expect_event("ended", SHORT_TIMEOUT));
    check!(
        ended_a.get("code").and_then(Value::as_str) == Some("transferred"),
        "expected ended(transferred) on prior owner: {ended_a}"
    );
    try_fail!(p_offline.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(c_b.call_ok(json!({ "op": "cancel", "session": sid_c3 }), SHORT_TIMEOUT));
    try_fail!(p_offline.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_processor_stage_gating(env: &mut TestEnv) -> TestOutcome {
    let _reset = PolicyResetGuard::new(env);
    try_outcome!(env.policy(&["set_provider_security", "OfflineCap", "offline"]));
    try_outcome!(env.policy(&["set_provider_security", "OnlineProc", "online"]));
    try_outcome!(env.policy(&["set_provider_security", "OfflineProc", "offline"]));

    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p_cap = try_fail!(env.connect_provider());
    let mut p_proc_on = try_fail!(env.connect_provider());
    let mut p_proc_off = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.procsec", "ProcSec", CORE_FEATURES));
    try_fail!(provider_hello_with_role(&mut p_cap, "OfflineCap", Some("capture"), CORE_FEATURES));
    // Connect OnlineProc FIRST and OfflineProc SECOND so OnlineProc would normally run first.
    try_fail!(provider_hello_with_role(
        &mut p_proc_on,
        "OnlineProc",
        Some("processor"),
        &["live_transcript", "context"]
    ));
    try_fail!(provider_hello_with_role(
        &mut p_proc_off,
        "OfflineProc",
        Some("processor"),
        &["live_transcript", "context"]
    ));
    try_outcome!(env.focus_app(&app));

    // Part A (Control): Session with min_security: null runs BOTH OnlineProc and OfflineProc (order-agnostic)
    {
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p_cap, None));
        try_fail!(p_cap.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "control raw" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("status", SHORT_TIMEOUT));

        // Verify BOTH OnlineProc and OfflineProc receive process_session in unconstrained sessions
        let (stage1, stage2, pe1) = match p_proc_on.read_frame(Duration::from_millis(500)) {
            Ok(ReadEvent::Frame(f))
                if f.get("event").and_then(Value::as_str) == Some("process_session") =>
            {
                (&mut p_proc_on, &mut p_proc_off, f)
            }
            _ => {
                let (f, _) = try_fail!(p_proc_off.expect_event("process_session", SHORT_TIMEOUT));
                (&mut p_proc_off, &mut p_proc_on, f)
            }
        };
        try_fail!(validate_process_session(&pe1));
        try_fail!(stage1.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "control p1" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("status", SHORT_TIMEOUT));

        let (pe2, _) = try_fail!(stage2.expect_event("process_session", SHORT_TIMEOUT));
        try_fail!(validate_process_session(&pe2));
        try_fail!(stage2.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "control p2" } }),
            SHORT_TIMEOUT,
        ));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("control p2"),
            "control pipeline transcript mismatch: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
        try_fail!(p_cap.expect_event("finished", SHORT_TIMEOUT));
    }

    // Part B: Session started with min_security: "offline" SKIPS OnlineProc completely and runs ONLY OfflineProc!
    {
        let start_id = try_fail!(c.send_cmd(json!({ "op": "start", "min_security": "offline" })));
        let (se, _) = try_fail!(p_cap.expect_event("start_session", SHORT_TIMEOUT));
        let sid = try_fail!(se.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(p_cap.call_ok(
            json!({ "op": "start_result", "session": sid, "accepted": true }),
            SHORT_TIMEOUT,
        ));
        let (rep, _) = try_fail!(c.read_reply(start_id, SHORT_TIMEOUT));
        check!(rep.get("ok").is_some(), "start(offline) failed: {rep}");

        try_fail!(p_cap.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "secret raw" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("status", SHORT_TIMEOUT));

        // OfflineProc MUST receive "secret raw" directly; OnlineProc MUST receive NOTHING!
        let (pe_off, _) = try_fail!(p_proc_off.expect_event("process_session", SHORT_TIMEOUT));
        try_fail!(validate_process_session(&pe_off));
        check!(
            pe_off.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && pe_off.pointer("/transcript/text").and_then(Value::as_str) == Some("secret raw"),
            "OfflineProc did not receive capture transcript directly: {pe_off}"
        );
        try_fail!(p_proc_on.expect_silence(Duration::from_millis(150)));

        try_fail!(p_proc_off.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "secret clean" } }),
            SHORT_TIMEOUT,
        ));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("secret clean"),
            "unexpected gated transcript: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
        try_fail!(p_cap.expect_event("finished", SHORT_TIMEOUT));
        try_fail!(p_proc_on.expect_silence(Duration::from_millis(100)));
    }

    // Part C: Mid-session set_security("offline") on an already-accepted "offline" capture session
    // skips OnlineProc when complete is called (and later set_security(null) MUST NOT lower it!)
    for lower_after in [false, true] {
        try_fail!(c.call_ok(
            json!({ "op": "set_security", "min_security": null }),
            SHORT_TIMEOUT,
        ));
        let (beg, _) = try_fail!(p_cap.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid = try_fail!(beg.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        let (offer, _) = try_fail!(c.expect_event("offer", SHORT_TIMEOUT));
        check!(
            offer.get("security_level").and_then(Value::as_str) == Some("offline"),
            "expected offline offer: {offer}"
        );
        try_fail!(c.call_ok(json!({ "op": "accept", "session": sid }), SHORT_TIMEOUT));
        try_fail!(p_cap.expect_event("target_updated", SHORT_TIMEOUT));

        // Raise session.min_security mid-session via set_security("offline")
        try_fail!(c.call_ok(
            json!({ "op": "set_security", "min_security": "offline" }),
            SHORT_TIMEOUT,
        ));
        if lower_after {
            // §6.1: clearing standing security MUST NOT lower session.min_security on already-owned session!
            try_fail!(c.call_ok(
                json!({ "op": "set_security", "min_security": null }),
                SHORT_TIMEOUT,
            ));
        }

        let raw_text = if lower_after {
            "mid-session raised then cleared"
        } else {
            "mid-session raised"
        };
        try_fail!(p_cap.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": raw_text } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("status", SHORT_TIMEOUT));

        let (pe_off, _) = try_fail!(p_proc_off.expect_event("process_session", SHORT_TIMEOUT));
        try_fail!(validate_process_session(&pe_off));
        check!(
            pe_off.pointer("/transcript/text").and_then(Value::as_str) == Some(raw_text),
            "OfflineProc did not receive mid-session gated transcript (lower_after={lower_after}): {pe_off}"
        );
        try_fail!(p_proc_on
            .expect_silence(Duration::from_millis(150))
            .map_err(|e| format!("OnlineProc leaked transcript (lower_after={lower_after}): {e}")));

        try_fail!(p_proc_off.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "mid-session clean" } }),
            SHORT_TIMEOUT,
        ));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("mid-session clean"),
            "unexpected mid-session gated transcript: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
        try_fail!(p_cap.expect_event("finished", SHORT_TIMEOUT));
    }

    TestOutcome::Pass
}
