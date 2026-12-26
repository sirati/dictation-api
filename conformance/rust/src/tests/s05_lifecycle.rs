//! RFC-Draft §5 conformance tests: concurrency invariant, state machine transitions,
//! disconnect matrix, visualization (+30 Hz), live_transcript, status/stall/heartbeat/timeout,
//! transcript, and DictationContext.

use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, has_feature, provider_hello, start_captured_session, TestCase, TestEnv,
    TestOutcome, TestRequirements, SHORT_TIMEOUT,
};
use crate::validate::{
    is_absent_or_null, validate_session_snapshot, validate_session_status, validate_target_binding,
};
use crate::wire::ReadEvent;
use crate::{check, try_fail, try_outcome};

pub fn tests() -> Vec<TestCase> {
    vec![
        TestCase {
            id: "s05_concurrent_processing_and_delivering_sessions",
            section: "§5.1",
            title: "Allow >= 8 concurrent Processing/Delivering sessions while starting new captures",
            rfc_ref: "RFC §5.1 & §8.3: Processing/Delivering do not block new Starting/Capturing; Broker SHOULD permit >= 8 concurrent sessions.",
            req: TestRequirements::both_focus(),
            run: test_concurrent_processing_delivering,
        },
        TestCase {
            id: "s05_state_machine_illegal_phase_transitions",
            section: "§5.2",
            title: "Reject illegal operations per phase with invalid_state, backward phase with invalid_argument, and terminated with unknown_session",
            rfc_ref: "RFC §5.2, §5.4.3, §6.4 & §7.4: Phase transition guards and backward phase -> invalid_argument.",
            req: TestRequirements::both_focus(),
            run: test_state_machine_illegal_transitions,
        },
        TestCase {
            id: "s05_disconnect_matrix_starting",
            section: "§5.2",
            title: "Disconnect matrix in Starting: Consumer drop -> ended(consumer_disconnected); Provider drop -> provider_unavailable",
            rfc_ref: "RFC §5.2 Disconnect Matrix (Starting row).",
            req: TestRequirements::both_focus(),
            run: test_disconnect_matrix_starting,
        },
        TestCase {
            id: "s05_disconnect_matrix_capturing_and_processing_captured",
            section: "§5.2",
            title: "Disconnect matrix in Capturing/Processing (captured): fail-closed abort on Consumer/Provider drop and invalid_state to pending_end",
            rfc_ref: "RFC §5.2 Disconnect Matrix (Capturing/Processing captured row).",
            req: TestRequirements::both_focus(),
            run: test_disconnect_matrix_capturing_processing,
        },
        TestCase {
            id: "s05_disconnect_matrix_uncaptured_pending_offers",
            section: "§5.2",
            title: "Disconnect matrix in Capturing (uncaptured pending_offers): Consumer drop -> target_updated(false); Provider drop -> ended(provider_disconnected)",
            rfc_ref: "RFC §5.2 Disconnect Matrix (Capturing/Processing uncaptured row).",
            req: TestRequirements::both_focus(),
            run: test_disconnect_matrix_uncaptured_offers,
        },
        TestCase {
            id: "s05_disconnect_matrix_delivering",
            section: "§5.2",
            title: "Disconnect matrix in Delivering: Consumer drop -> finished(false); Provider drop -> session SURVIVES to ack",
            rfc_ref: "RFC §5.2 Disconnect Matrix (Delivering row): Provider disconnect keeps Delivering alive.",
            req: TestRequirements::both_focus(),
            run: test_disconnect_matrix_delivering,
        },
        TestCase {
            id: "s05_visualization_bounds_and_30hz_throttling",
            section: "§5.4.1",
            title: "Validate VisualizationFrame level (0..=1), bands (1..=16), and outbound <= 30 Hz throttling",
            rfc_ref: "RFC §5.4.1 & §8.3: Reject out-of-range level or bands outside 1..=16; throttle outbound <= 30 Hz.",
            req: TestRequirements::both_focus(),
            run: test_visualization_bounds_and_throttle,
        },
        TestCase {
            id: "s05_live_transcript_monotonic_and_retroactive_rewrite",
            section: "§5.4.2",
            title: "Enforce strictly monotonic revision and allow retroactive rewrite/shortening/clearing of stable text",
            rfc_ref: "RFC §5.4.2: revision strictly increasing from 1; later revision may rewrite, shorten, or clear previously stable text.",
            req: TestRequirements::both_focus(),
            run: test_live_transcript_monotonic_and_rewrite,
        },
        TestCase {
            id: "s05_status_initial_forbid_stalled_and_atomic_replacement",
            section: "§5.4.3",
            title: "Verify initial Capturing status, reject Provider-sent stalled, and atomically replace status fields",
            rfc_ref: "RFC §5.1 & §5.4.3: Initial status {capturing, ok, stalled:false}; ProviderStatus forbids stalled; atomic replacement.",
            req: TestRequirements::both_focus(),
            run: test_status_initial_and_atomic_replacement,
        },
        TestCase {
            id: "s05_stall_timeout_and_recovery_paths",
            section: "§5.4.3",
            title: "Verify STALL_TIMEOUT (1 s) and recovery via heartbeat, status, and live_transcript (and Consumer context does not reset timer)",
            rfc_ref: "RFC §5.4.3 & §6.4: STALL_TIMEOUT=1s stamps stalled:true; recovery paths clear stalled:false cleanly.",
            req: TestRequirements::both_focus().with_timeout(),
            run: test_stall_timeout_and_recovery,
        },
        TestCase {
            id: "s05_provider_timeout_and_per_session_heartbeat_independence",
            section: "§5.4.3",
            title: "Verify PROVIDER_TIMEOUT (30 s) expires silent session while sibling heartbeated session stays alive past 30 s",
            rfc_ref: "RFC §5.4.3 & §8.3: Per-session watchdog; silent session ends with timeout at 30 s while heartbeated session stays alive indefinitely.",
            req: TestRequirements::both_focus().with_slow_timeout(),
            run: test_provider_timeout_and_heartbeat_independence,
        },
        TestCase {
            id: "s05_transcript_empty_rules_and_no_speech",
            section: "§5.4.4",
            title: "Reject empty Transcript.text without submit:true; accept empty text with submit:true; cancel(no_speech)",
            rfc_ref: "RFC §5.4.4: Empty text valid only when submit=true; silent capture uses cancel(no_speech).",
            req: TestRequirements::both_focus(),
            run: test_transcript_empty_rules,
        },
        TestCase {
            id: "s05_dictation_context_bounds_controls_and_replacement",
            section: "§5.4.5",
            title: "Validate DictationContext UTF-8 octet limits (4096), allowed/forbidden controls, vocabulary (<=128 unique), empty vs null, and replacement",
            rfc_ref: "RFC §5.4.5: ContextText <= 4096 UTF-8 octets allowing HT/LF/CR and forbidding NUL/ESC/DEL; vocabulary <= 128 unique.",
            req: TestRequirements::both_focus(),
            run: test_dictation_context_bounds_and_replacement,
        },
    ]
}

fn test_concurrent_processing_delivering(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.conc", "Conc", &[]));
    try_fail!(provider_hello(&mut p, "Conc Provider", &[]));
    try_outcome!(env.focus_app(&app));

    // Create 8 concurrent sessions: move first 7 to Processing (some to Delivering), 8th in Capturing
    let mut sids = Vec::with_capacity(8);
    for i in 0..8 {
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None)
            .map_err(|e| format!("failed starting concurrent session #{i}: {e}")));
        if i < 7 {
            try_fail!(p.call_ok(
                json!({
                    "op": "status", "session": sid,
                    "status": { "phase": "processing", "state": "ok", "code": "transcribing" }
                }),
                SHORT_TIMEOUT,
            ));
            try_fail!(c.expect_event("status", SHORT_TIMEOUT));
        }
        if i < 3 {
            // Put first 3 into Delivering simultaneously
            try_fail!(p.call_ok(
                json!({
                    "op": "complete", "session": sid,
                    "transcript": { "text": format!("transcript {i}") }
                }),
                SHORT_TIMEOUT,
            ));
            try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        }
        sids.push(sid);
    }

    // Complete remaining sessions in reverse order and ack all 8
    for i in (3..8).rev() {
        try_fail!(p.call_ok(
            json!({
                "op": "complete", "session": sids[i],
                "transcript": { "text": format!("transcript {i}") }
            }),
            SHORT_TIMEOUT,
        ));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.get("session").and_then(Value::as_str) == Some(sids[i].as_str()),
            "unexpected transcript session: {tr}"
        );
    }
    for sid in sids.iter().rev() {
        try_fail!(c.call_ok(
            json!({ "op": "ack", "session": sid, "applied": true }),
            SHORT_TIMEOUT,
        ));
        let (fin, _) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
        check!(
            fin.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && fin.get("applied").and_then(Value::as_bool) == Some(true),
            "unexpected finished event: {fin}"
        );
    }
    TestOutcome::Pass
}

fn test_state_machine_illegal_transitions(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(
        &mut c,
        "org.test.sm",
        "SM",
        &["visualization", "live_transcript", "end_intent", "context"]
    ));
    let pf = try_fail!(provider_hello(
        &mut p,
        "SM Provider",
        &["visualization", "live_transcript", "end_intent", "context"]
    ));
    try_outcome!(env.focus_app(&app));

    // Phase 1: Starting
    let start_id = try_fail!(c.send_cmd(json!({ "op": "start" })));
    let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    if has_feature(&pf, "visualization") {
        try_fail!(p.call_err(
            json!({ "op": "visualization", "session": sid, "frame": { "level": 0.1 } }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
    }
    if has_feature(&pf, "live_transcript") {
        try_fail!(p.call_err(
            json!({ "op": "live_transcript", "session": sid, "transcript": { "revision": 1, "stable": "a", "tentative": "" } }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
    }
    try_fail!(p.call_err(
        json!({ "op": "status", "session": sid, "status": { "phase": "capturing", "state": "ok" } }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "heartbeat", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    // §7.4: resolve_end in Starting fails invalid_state (phase checked before request_id)
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": sid, "request_id": 1, "accepted": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": sid, "request_id": 1, "accepted": false }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "x" } }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "cancel", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));

    // Transition Starting -> Capturing
    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (rep, _) = try_fail!(c.read_reply(start_id, SHORT_TIMEOUT));
    check!(rep.get("ok").is_some(), "start failed: {rep}");

    // Phase 2: Capturing
    try_fail!(p.call_err(
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    // §6.2: accept / decline on an already-owned session -> invalid_state
    try_fail!(c.call_err(
        json!({ "op": "accept", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(c.call_err(
        json!({ "op": "decline", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(c.call_err(
        json!({ "op": "ack", "session": sid, "applied": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));

    // Transition Capturing -> Processing
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("status", SHORT_TIMEOUT));

    // Phase 3: Processing
    // Backward phase ("processing" -> "capturing") MUST be invalid_argument (§5.4.3 & §8.1)
    try_fail!(p.call_err(
        json!({ "op": "status", "session": sid, "status": { "phase": "capturing", "state": "ok" } }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    if has_feature(&pf, "visualization") {
        try_fail!(p.call_err(
            json!({ "op": "visualization", "session": sid, "frame": { "level": 0.2 } }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
    }
    if has_feature(&cf, "end_intent") && has_feature(&pf, "end_intent") {
        try_fail!(c.call_err(
            json!({ "op": "end", "session": sid }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
    }
    try_fail!(c.call_err(
        json!({ "op": "decline", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(c.call_err(
        json!({ "op": "ack", "session": sid, "applied": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));

    // Transition Processing -> Delivering
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "hello" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));

    // Phase 4: Delivering
    try_fail!(c.call_err(
        json!({ "op": "decline", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    if has_feature(&cf, "context") {
        try_fail!(c.call_err(
            json!({ "op": "context", "session": sid, "context": null }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
    }
    if has_feature(&cf, "end_intent") && has_feature(&pf, "end_intent") {
        try_fail!(c.call_err(
            json!({ "op": "end", "session": sid }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
    }
    try_fail!(c.call_err(
        json!({ "op": "cancel", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    if has_feature(&pf, "visualization") {
        try_fail!(p.call_err(
            json!({ "op": "visualization", "session": sid, "frame": { "level": 0.2 } }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
    }
    if has_feature(&pf, "live_transcript") {
        try_fail!(p.call_err(
            json!({ "op": "live_transcript", "session": sid, "transcript": { "revision": 1, "stable": "a", "tentative": "" } }),
            "invalid_state",
            SHORT_TIMEOUT,
        ));
    }
    try_fail!(p.call_err(
        json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "heartbeat", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "dup" } }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "cancel", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));

    // Transition Delivering -> Terminated
    try_fail!(c.call_ok(
        json!({ "op": "ack", "session": sid, "applied": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p.expect_event("finished", SHORT_TIMEOUT));

    // Phase 5: Terminated -> unknown_session
    try_fail!(c.call_err(
        json!({ "op": "decline", "session": sid }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));
    try_fail!(c.call_err(
        json!({ "op": "ack", "session": sid, "applied": true }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "heartbeat", "session": sid }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_disconnect_matrix_starting(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    try_outcome!(env.focus_app(&app));

    // (a) Owning Consumer disconnects during Starting -> Provider gets ended(consumer_disconnected)
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dm1", "DM1", &[]));
        try_fail!(provider_hello(&mut p, "DM1 Provider", &[]));

        try_fail!(c.send_cmd(json!({ "op": "start" })));
        let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
        let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

        drop(c);
        let (ended, _) = try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
        check!(
            ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && ended.get("code").and_then(Value::as_str) == Some("consumer_disconnected"),
            "expected ended(consumer_disconnected), got {ended}"
        );
    }

    // (b) Provider disconnects during Starting -> Consumer `start` gets provider_unavailable
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dm2", "DM2", &[]));
        try_fail!(provider_hello(&mut p, "DM2 Provider", &[]));

        let start_id = try_fail!(c.send_cmd(json!({ "op": "start" })));
        try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
        drop(p);

        let (reply, _) = try_fail!(c.read_reply(start_id, SHORT_TIMEOUT));
        check!(
            reply.pointer("/error/code").and_then(Value::as_str) == Some("provider_unavailable"),
            "expected provider_unavailable when Provider drops during Starting, got {reply}"
        );
    }
    TestOutcome::Pass
}

fn test_disconnect_matrix_capturing_processing(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    try_outcome!(env.focus_app(&app));

    // (a) Consumer disconnects in Capturing -> Provider gets ended(consumer_disconnected)
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dc", "DC", &[]));
        try_fail!(provider_hello(&mut p, "DC Provider", &[]));
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
        drop(c);
        let (ended, _) = try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
        check!(
            ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && ended.get("code").and_then(Value::as_str) == Some("consumer_disconnected"),
            "expected ended(consumer_disconnected) in Capturing, got {ended}"
        );
    }

    // (b) Consumer disconnects in Processing -> Provider gets ended(consumer_disconnected)
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dc", "DC", &[]));
        try_fail!(provider_hello(&mut p, "DC Provider", &[]));
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
        try_fail!(p.call_ok(
            json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("status", SHORT_TIMEOUT));
        drop(c);
        let (ended, _) = try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
        check!(
            ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && ended.get("code").and_then(Value::as_str) == Some("consumer_disconnected"),
            "expected ended(consumer_disconnected) in Processing, got {ended}"
        );
    }

    // (c) Provider disconnects in Capturing with pending_end -> pending_end gets invalid_state + Consumer gets ended(provider_disconnected)
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        let cf = try_fail!(consumer_hello(&mut c, "org.test.dc", "DC", &["end_intent"]));
        let pf = try_fail!(provider_hello(&mut p, "DC Provider", &["end_intent"]));
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

        let end_id = if has_feature(&cf, "end_intent") && has_feature(&pf, "end_intent") {
            let id = try_fail!(c.send_cmd(json!({ "op": "end", "session": sid })));
            try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
            Some(id)
        } else {
            None
        };
        drop(p);

        let mut saw_ended = false;
        if let Some(eid) = end_id {
            let (rep, evs) = try_fail!(c.read_reply(eid, SHORT_TIMEOUT));
            check!(
                rep.pointer("/error/code").and_then(Value::as_str) == Some("invalid_state"),
                "expected invalid_state on pending_end when Provider drops, got {rep}"
            );
            saw_ended = evs.iter().any(|e| {
                e.get("event").and_then(Value::as_str) == Some("ended")
                    && e.get("code").and_then(Value::as_str) == Some("provider_disconnected")
            });
        }
        if !saw_ended {
            let (ended, _) = try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
            check!(
                ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
                    && ended.get("code").and_then(Value::as_str) == Some("provider_disconnected"),
                "expected ended(provider_disconnected) in Capturing, got {ended}"
            );
        }
    }

    // (d) Provider disconnects in Processing -> Consumer gets ended(provider_disconnected)
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dc", "DC", &[]));
        try_fail!(provider_hello(&mut p, "DC Provider", &[]));
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
        try_fail!(p.call_ok(
            json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("status", SHORT_TIMEOUT));
        drop(p);
        let (ended, _) = try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
        check!(
            ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && ended.get("code").and_then(Value::as_str) == Some("provider_disconnected"),
            "expected ended(provider_disconnected) in Processing, got {ended}"
        );
    }
    TestOutcome::Pass
}

fn test_disconnect_matrix_uncaptured_offers(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    try_outcome!(env.focus_app(&app));

    // (a) Single offered Consumer disconnects -> Provider gets target_updated(captured=false, features=[])
    // and session remains alive!
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.uo", "UO", &[]));
        try_fail!(provider_hello(&mut p, "UO Provider", &[]));

        let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(c.expect_event("offer", SHORT_TIMEOUT));

        drop(c);
        let (tu, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
        try_fail!(validate_target_binding(&tu));
        check!(
            tu.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && tu.get("captured").and_then(Value::as_bool) == Some(false),
            "expected target_updated(captured=false) after offered Consumer drop, got {tu}"
        );
        // Session stays alive -> heartbeat succeeds, then cancel
        try_fail!(p.call_ok(json!({ "op": "heartbeat", "session": sid }), SHORT_TIMEOUT));
        try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    }

    // (b) Provider disconnects while offer is pending -> offered Consumer gets ended(provider_disconnected)
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.uo", "UO", &[]));
        try_fail!(provider_hello(&mut p, "UO Provider", &[]));

        let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(c.expect_event("offer", SHORT_TIMEOUT));

        drop(p);
        let (ended, _) = try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
        check!(
            ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && ended.get("code").and_then(Value::as_str) == Some("provider_disconnected"),
            "expected ended(provider_disconnected) on pending offer, got {ended}"
        );
    }
    TestOutcome::Pass
}

fn test_disconnect_matrix_delivering(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    try_outcome!(env.focus_app(&app));

    // (a) Owning Consumer disconnects in Delivering -> Provider gets finished(applied: false)
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dd", "DD", &[]));
        try_fail!(provider_hello(&mut p, "DD Provider", &[]));
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
        try_fail!(p.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "drop me" } }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        drop(c);
        let (fin, _) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
        check!(
            fin.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && fin.get("applied").and_then(Value::as_bool) == Some(false),
            "expected finished(applied=false) on Consumer drop in Delivering, got {fin}"
        );
    }

    // (b) Last offered Consumer disconnects while complete is buffered in Delivering -> finished(applied: false)
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dd", "DD", &[]));
        try_fail!(provider_hello(&mut p, "DD Provider", &[]));
        let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(c.expect_event("offer", SHORT_TIMEOUT));
        try_fail!(p.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "buffered" } }),
            SHORT_TIMEOUT,
        ));
        drop(c);
        let (fin, _) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
        check!(
            fin.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && fin.get("applied").and_then(Value::as_bool) == Some(false),
            "expected finished(applied=false) when offered Consumer drops in buffered Delivering, got {fin}"
        );
    }

    // (c) Provider disconnects in Delivering (captured) -> session SURVIVES and ack succeeds!
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dd", "DD", &[]));
        try_fail!(provider_hello(&mut p, "DD Provider", &[]));
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
        try_fail!(p.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "survives drop" } }),
            SHORT_TIMEOUT,
        ));
        drop(p);
        thread::sleep(Duration::from_millis(80));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("survives drop"),
            "unexpected transcript after Provider drop: {tr}"
        );
        try_fail!(c.call_ok(
            json!({ "op": "ack", "session": sid, "applied": true }),
            SHORT_TIMEOUT,
        ));
    }

    // (d) Provider disconnects while complete buffered in pending_offers -> accept & ack STILL survive!
    {
        let mut c = try_fail!(app.connect());
        let mut p = try_fail!(env.connect_provider());
        try_fail!(consumer_hello(&mut c, "org.test.dd", "DD", &[]));
        try_fail!(provider_hello(&mut p, "DD Provider", &[]));
        let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(c.expect_event("offer", SHORT_TIMEOUT));
        try_fail!(p.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "buffered survives" } }),
            SHORT_TIMEOUT,
        ));
        drop(p);
        thread::sleep(Duration::from_millis(80));
        let (snap, _) = try_fail!(c.call_ok(
            json!({ "op": "accept", "session": sid }),
            SHORT_TIMEOUT,
        ));
        try_fail!(validate_session_snapshot(&snap));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("buffered survives"),
            "unexpected buffered transcript after Provider drop: {tr}"
        );
        try_fail!(c.call_ok(
            json!({ "op": "ack", "session": sid, "applied": true }),
            SHORT_TIMEOUT,
        ));
    }
    TestOutcome::Pass
}

fn test_visualization_bounds_and_throttle(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.vis", "Vis", &["visualization"]));
    let pf = try_fail!(provider_hello(&mut p, "Vis Provider", &["visualization"]));
    if !has_feature(&cf, "visualization") || !has_feature(&pf, "visualization") {
        return TestOutcome::Skip("Broker did not negotiate visualization".into());
    }
    try_outcome!(env.focus_app(&app));
    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // Invalid frames -> invalid_argument
    let bad_frames = [
        json!({ "level": -0.01 }),
        json!({ "level": 1.01 }),
        json!({ "level": 0.5, "bands": [] }),
        json!({ "level": 0.5, "bands": vec![0.1; 17] }),
        json!({ "level": 0.5, "bands": [0.5, -0.1] }),
        json!({ "level": 0.5, "bands": [0.5, 1.1] }),
    ];
    for (i, frame) in bad_frames.iter().enumerate() {
        try_fail!(p.call_err(
            json!({ "op": "visualization", "session": sid, "frame": frame }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ).map_err(|e| format!("bad visualization frame #{i} not rejected: {e}")));
    }

    // Valid boundary frames: 0.0, 1.0, 1 band, 16 bands
    let good_frames = [
        json!({ "level": 0.0 }),
        json!({ "level": 1.0, "bands": null }),
        json!({ "level": 0.5, "bands": [0.0] }),
        json!({ "level": 0.5, "bands": vec![1.0; 16] }),
    ];
    for frame in good_frames {
        try_fail!(p.call_ok(
            json!({ "op": "visualization", "session": sid, "frame": frame }),
            SHORT_TIMEOUT,
        ));
    }
    // Drain initial frames
    let _ = c.drain_for(Duration::from_millis(120));

    // Outbound <= 30 Hz check: blast 80 frames over ~400 ms (200 Hz input)
    let blast_start = Instant::now();
    for i in 0..80 {
        let lvl = ((i % 10) as f64) / 10.0;
        try_fail!(p.call_ok(
            json!({ "op": "visualization", "session": sid, "frame": { "level": lvl } }),
            SHORT_TIMEOUT,
        ));
        thread::sleep(Duration::from_millis(5));
    }
    let elapsed = blast_start.elapsed();
    let received = try_fail!(c.drain_for(Duration::from_millis(100)));
    let vis_count = received
        .iter()
        .filter(|e| e.get("event").and_then(Value::as_str) == Some("visualization"))
        .count();
    // 30 Hz * (elapsed + 0.1s) + small burst slack (4 frames)
    let max_allowed = ((elapsed.as_secs_f64() + 0.15) * 30.0).ceil() as usize + 4;
    check!(vis_count >= 1, "expected at least one visualization event delivered");
    check!(
        vis_count <= max_allowed,
        "outbound visualization rate exceeded 30 Hz: got {vis_count} frames in {:?} (max allowed {max_allowed})",
        elapsed
    );

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_live_transcript_monotonic_and_rewrite(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.lt", "LT", &["live_transcript"]));
    let pf = try_fail!(provider_hello(&mut p, "LT Provider", &["live_transcript"]));
    if !has_feature(&cf, "live_transcript") || !has_feature(&pf, "live_transcript") {
        return TestOutcome::Skip("Broker did not negotiate live_transcript".into());
    }
    try_outcome!(env.focus_app(&app));
    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // revision: 0 -> invalid_argument
    try_fail!(p.call_err(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 0, "stable": "", "tentative": "" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // rev 1 -> initial preview
    try_fail!(p.call_ok(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 1, "stable": "We should ship the draft ", "tentative": "tonight" }
        }),
        SHORT_TIMEOUT,
    ));
    let (e1, _) = try_fail!(c.expect_event("live_transcript", SHORT_TIMEOUT));
    check!(e1.pointer("/transcript/revision").and_then(Value::as_u64) == Some(1), "rev 1: {e1}");

    // Duplicate revision 1 -> invalid_argument
    try_fail!(p.call_err(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 1, "stable": "dup", "tentative": "" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // rev 5 -> retroactive rewrite of previously `stable` text!
    try_fail!(p.call_ok(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 5, "stable": "We should ship the RFC-Draft tonight.", "tentative": "" }
        }),
        SHORT_TIMEOUT,
    ));
    let (e5, _) = try_fail!(c.expect_event("live_transcript", SHORT_TIMEOUT));
    check!(
        e5.pointer("/transcript/stable").and_then(Value::as_str)
            == Some("We should ship the RFC-Draft tonight."),
        "retroactive rewrite failed: {e5}"
    );

    // Decreasing revision 4 -> invalid_argument
    try_fail!(p.call_err(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 4, "stable": "back", "tentative": "" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // Move to Processing -> live_transcript remains valid, shorten and then clear preview
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("status", SHORT_TIMEOUT));

    try_fail!(p.call_ok(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 6, "stable": "Ship.", "tentative": "" }
        }),
        SHORT_TIMEOUT,
    ));
    let (e6, _) = try_fail!(c.expect_event("live_transcript", SHORT_TIMEOUT));
    check!(e6.pointer("/transcript/stable").and_then(Value::as_str) == Some("Ship."), "shorten: {e6}");

    // Clear preview with empty strings
    try_fail!(p.call_ok(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 7, "stable": "", "tentative": "" }
        }),
        SHORT_TIMEOUT,
    ));
    let (e7, _) = try_fail!(c.expect_event("live_transcript", SHORT_TIMEOUT));
    check!(
        e7.pointer("/transcript/stable").and_then(Value::as_str) == Some("")
            && e7.pointer("/transcript/tentative").and_then(Value::as_str) == Some(""),
        "clear preview: {e7}"
    );

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_status_initial_and_atomic_replacement(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.st", "ST", &[]));
    try_fail!(provider_hello(&mut p, "ST Provider", &[]));
    try_outcome!(env.focus_app(&app));

    let (sid, snap, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    let init_st = &snap["status"];
    try_fail!(validate_session_status(init_st));
    check!(
        init_st.get("phase").and_then(Value::as_str) == Some("capturing")
            && init_st.get("state").and_then(Value::as_str) == Some("ok")
            && init_st.get("stalled").and_then(Value::as_bool) == Some(false),
        "unexpected initial status in SessionSnapshot: {init_st}"
    );

    // ProviderStatus MUST forbid `stalled` (both false and true)
    for stalled_val in [false, true] {
        try_fail!(p.call_err(
            json!({
                "op": "status", "session": sid,
                "status": { "phase": "capturing", "state": "ok", "stalled": stalled_val }
            }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ));
    }

    // Set retrying with code, retry_after_ms, message
    try_fail!(p.call_ok(
        json!({
            "op": "status", "session": sid,
            "status": {
                "phase": "capturing", "state": "retrying",
                "code": "offline", "retry_after_ms": 2000, "message": "Offline"
            }
        }),
        SHORT_TIMEOUT,
    ));
    let (ev1, _) = try_fail!(c.expect_event("status", SHORT_TIMEOUT));
    check!(
        ev1.pointer("/status/state").and_then(Value::as_str) == Some("retrying")
            && ev1.pointer("/status/code").and_then(Value::as_str) == Some("offline")
            && ev1.pointer("/status/retry_after_ms").and_then(Value::as_u64) == Some(2000)
            && ev1.pointer("/status/stalled").and_then(Value::as_bool) == Some(false),
        "unexpected retrying status: {ev1}"
    );

    // Atomically replace with bare ok -> code, retry_after_ms, message MUST be cleared!
    try_fail!(p.call_ok(
        json!({
            "op": "status", "session": sid,
            "status": { "phase": "capturing", "state": "ok" }
        }),
        SHORT_TIMEOUT,
    ));
    let (ev2, _) = try_fail!(c.expect_event("status", SHORT_TIMEOUT));
    let st2 = &ev2["status"];
    check!(
        st2.get("state").and_then(Value::as_str) == Some("ok")
            && st2.get("stalled").and_then(Value::as_bool) == Some(false)
            && is_absent_or_null(st2, "code")
            && is_absent_or_null(st2, "retry_after_ms")
            && is_absent_or_null(st2, "message"),
        "atomic status replacement failed to clear old optional fields: {st2}"
    );

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_stall_timeout_and_recovery(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(
        &mut c,
        "org.test.stall",
        "Stall",
        &["live_transcript", "context"]
    ));
    let pf = try_fail!(provider_hello(
        &mut p,
        "Stall Provider",
        &["live_transcript", "context"]
    ));
    try_outcome!(env.focus_app(&app));

    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // Set a non-trivial state to confirm stall preserves phase/state/code
    try_fail!(p.call_ok(
        json!({
            "op": "status", "session": sid,
            "status": { "phase": "capturing", "state": "degraded", "code": "mic_silent" }
        }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("status", SHORT_TIMEOUT));

    // Healthy heartbeat MUST NOT emit a status event while stalled == false
    try_fail!(p.call_ok(json!({ "op": "heartbeat", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_silence(Duration::from_millis(200)));

    // Consumer `context` MUST NOT reset Provider STALL_TIMEOUT (§6.4)
    if has_feature(&cf, "context") {
        thread::sleep(Duration::from_millis(400));
        try_fail!(c.call_ok(
            json!({ "op": "context", "session": sid, "context": { "field_kind": "plain_text" } }),
            SHORT_TIMEOUT,
        ));
    }

    // Wait for STALL_TIMEOUT (1 s)
    let (stalled_ev, _) = try_fail!(c.expect_event("status", Duration::from_secs(3)));
    check!(
        stalled_ev.pointer("/status/stalled").and_then(Value::as_bool) == Some(true)
            && stalled_ev.pointer("/status/state").and_then(Value::as_str) == Some("degraded")
            && stalled_ev.pointer("/status/code").and_then(Value::as_str) == Some("mic_silent"),
        "expected stalled=true preserving state/code, got {stalled_ev}"
    );

    // Recovery 1: heartbeat clears stalled -> status(stalled: false)
    try_fail!(p.call_ok(json!({ "op": "heartbeat", "session": sid }), SHORT_TIMEOUT));
    let (rec1, _) = try_fail!(c.expect_event("status", SHORT_TIMEOUT));
    check!(
        rec1.pointer("/status/stalled").and_then(Value::as_bool) == Some(false)
            && rec1.pointer("/status/state").and_then(Value::as_str) == Some("degraded"),
        "heartbeat recovery failed: {rec1}"
    );

    // Stall again, then Recovery 2: status emits ONE combined status(stalled: false)
    let (stalled2, _) = try_fail!(c.expect_event("status", Duration::from_secs(3)));
    check!(
        stalled2.pointer("/status/stalled").and_then(Value::as_bool) == Some(true),
        "expected second stall: {stalled2}"
    );
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    let (rec2, _) = try_fail!(c.expect_event("status", SHORT_TIMEOUT));
    check!(
        rec2.pointer("/status/phase").and_then(Value::as_str) == Some("processing")
            && rec2.pointer("/status/state").and_then(Value::as_str) == Some("ok")
            && rec2.pointer("/status/stalled").and_then(Value::as_bool) == Some(false),
        "status recovery must emit one combined status(processing, ok, stalled=false), got {rec2}"
    );
    try_fail!(c.expect_silence(Duration::from_millis(150)));

    // Recovery 3 (in Processing): stall again, then live_transcript emits status(stalled=false) BEFORE live_transcript
    if has_feature(&cf, "live_transcript") && has_feature(&pf, "live_transcript") {
        let (stalled3, _) = try_fail!(c.expect_event("status", Duration::from_secs(3)));
        check!(
            stalled3.pointer("/status/stalled").and_then(Value::as_bool) == Some(true),
            "expected stall in Processing: {stalled3}"
        );
        try_fail!(p.call_ok(
            json!({
                "op": "live_transcript", "session": sid,
                "transcript": { "revision": 1, "stable": "recovered", "tentative": "" }
            }),
            SHORT_TIMEOUT,
        ));
        let f1 = try_fail!(c.expect_frame(SHORT_TIMEOUT));
        let f2 = try_fail!(c.expect_frame(SHORT_TIMEOUT));
        check!(
            f1.get("event").and_then(Value::as_str) == Some("status")
                && f1.pointer("/status/stalled").and_then(Value::as_bool) == Some(false)
                && f2.get("event").and_then(Value::as_str) == Some("live_transcript"),
            "expected status(stalled=false) BEFORE live_transcript on stall recovery, got {f1} then {f2}"
        );
    }

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_provider_timeout_and_heartbeat_independence(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.pto", "PTO", &[]));
    try_fail!(provider_hello(&mut p, "PTO Provider", &[]));
    try_outcome!(env.focus_app(&app));

    // S1 in Processing (will go silent and time out at 30 s)
    let (s1, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": s1, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("status", SHORT_TIMEOUT));

    // S2 on the SAME Provider in Capturing (will receive heartbeat every ~400 ms past 31.5 s)
    let (s2, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    let start = Instant::now();
    let mut s1_stalled = false;
    let mut s1_consumer_timeout = false;
    let mut s1_provider_timeout = false;
    let mut s2_stalled = false;

    while start.elapsed() < Duration::from_secs(34) {
        try_fail!(p.call_ok(json!({ "op": "heartbeat", "session": s2 }), SHORT_TIMEOUT));

        for ev in try_fail!(c.drain_for(Duration::from_millis(200))) {
            let sid = ev.get("session").and_then(Value::as_str).unwrap_or("");
            match ev.get("event").and_then(Value::as_str) {
                Some("status") if sid == s1 => {
                    if ev.pointer("/status/stalled").and_then(Value::as_bool) == Some(true) {
                        s1_stalled = true;
                    }
                }
                Some("status") if sid == s2 => {
                    if ev.pointer("/status/stalled").and_then(Value::as_bool) == Some(true) {
                        s2_stalled = true;
                    }
                }
                Some("ended") if sid == s1 => {
                    check!(
                        ev.get("code").and_then(Value::as_str) == Some("timeout"),
                        "S1 Consumer ended with wrong code: {ev}"
                    );
                    s1_consumer_timeout = true;
                }
                Some("ended") if sid == s2 => {
                    return TestOutcome::Fail(format!(
                        "heartbeated S2 terminated unexpectedly at {:?}: {ev}",
                        start.elapsed()
                    ));
                }
                _ => {}
            }
        }
        for ev in try_fail!(p.drain_for(Duration::from_millis(150))) {
            let sid = ev.get("session").and_then(Value::as_str).unwrap_or("");
            if ev.get("event").and_then(Value::as_str) == Some("ended") && sid == s1 {
                check!(
                    ev.get("code").and_then(Value::as_str) == Some("timeout"),
                    "S1 Provider ended with wrong code: {ev}"
                );
                s1_provider_timeout = true;
            }
        }
        if s1_consumer_timeout && s1_provider_timeout && start.elapsed() >= Duration::from_secs(31)
        {
            break;
        }
    }

    check!(s1_stalled, "silent S1 never stamped stalled=true");
    check!(
        s1_consumer_timeout && s1_provider_timeout,
        "silent S1 did not time out on both sides (consumer={s1_consumer_timeout}, provider={s1_provider_timeout})"
    );
    check!(!s2_stalled, "heartbeated S2 unexpectedly stalled!");

    // Prove S2 is still alive past PROVIDER_TIMEOUT by completing & acking it!
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": s2, "transcript": { "text": "alive past 30s" } }),
        SHORT_TIMEOUT,
    ));
    let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr.get("session").and_then(Value::as_str) == Some(s2.as_str()),
        "unexpected transcript for S2: {tr}"
    );
    try_fail!(c.call_ok(
        json!({ "op": "ack", "session": s2, "applied": true }),
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_transcript_empty_rules(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.tr", "TR", &[]));
    try_fail!(provider_hello(&mut p, "TR Provider", &[]));
    try_outcome!(env.focus_app(&app));

    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // Empty text without submit -> invalid_argument
    try_fail!(p.call_err(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "" } }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    // Empty text with submit: false -> invalid_argument
    try_fail!(p.call_err(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "", "submit": false } }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    // Empty text with submit: true -> VALID!
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "", "submit": true } }),
        SHORT_TIMEOUT,
    ));
    let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr.pointer("/transcript/text").and_then(Value::as_str) == Some("")
            && tr.pointer("/transcript/submit").and_then(Value::as_bool) == Some(true),
        "empty submit=true transcript corrupted: {tr}"
    );
    try_fail!(c.call_ok(
        json!({ "op": "ack", "session": sid, "applied": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p.expect_event("finished", SHORT_TIMEOUT));

    // Silent capture uses cancel(no_speech)
    let (sid2, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    try_fail!(p.call_ok(
        json!({ "op": "cancel", "session": sid2, "code": "no_speech" }),
        SHORT_TIMEOUT,
    ));
    let (ended, _) = try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    check!(
        ended.get("code").and_then(Value::as_str) == Some("no_speech"),
        "expected ended(no_speech), got {ended}"
    );
    TestOutcome::Pass
}

fn test_dictation_context_bounds_and_replacement(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.ctx", "Ctx", &["context"]));
    let pf = try_fail!(provider_hello(&mut p, "Ctx Provider", &["context"]));
    if !has_feature(&cf, "context") || !has_feature(&pf, "context") {
        return TestOutcome::Skip("Broker did not negotiate context".into());
    }
    try_outcome!(env.focus_app(&app));

    // Exact 4096 UTF-8 octets via 1024 4-byte emoji + HT/LF/CR + 128 unique vocab + explicit "" vs null
    let emoji_4096 = "\u{1F980}".repeat(1024);
    check!(emoji_4096.len() == 4096, "emoji 4096");
    let vocab_128: Vec<String> = (0..128).map(|i| format!("Term{i}")).collect();
    let rich_ctx = json!({
        "field_kind": "prompt",
        "location": "Thread: conformance",
        "before_cursor": "line1\tcol2\r\nline2",
        "selected": "",
        "after_cursor": null,
        "surrounding": emoji_4096,
        "vocabulary": vocab_128
    });

    let (sid, _, start_ev) = try_fail!(start_captured_session(&mut c, &mut p, Some(rich_ctx)));
    check!(
        start_ev.pointer("/context/selected").and_then(Value::as_str) == Some("")
            && is_absent_or_null(&start_ev["context"], "after_cursor")
            && start_ev.pointer("/context/before_cursor").and_then(Value::as_str)
                == Some("line1\tcol2\r\nline2"),
        "rich DictationContext not preserved faithfully: {start_ev}"
    );

    // Invalid ContextText & vocabulary bounds -> invalid_argument
    let emoji_4100 = "\u{1F980}".repeat(1025); // 1025 chars, 4100 UTF-8 octets!
    let ascii_4097 = "x".repeat(4097);
    let vocab_129: Vec<String> = (0..129).map(|i| format!("V{i}")).collect();
    let bad_ctxs = [
        ("emoji_4100B", json!({ "before_cursor": emoji_4100 })),
        ("ascii_4097B", json!({ "surrounding": ascii_4097 })),
        ("nul_ctrl", json!({ "before_cursor": "a\u{0000}b" })),
        ("vt_ctrl", json!({ "selected": "a\u{000B}b" })),
        ("ff_ctrl", json!({ "after_cursor": "a\u{000C}b" })),
        ("esc_ctrl", json!({ "surrounding": "a\u{001B}[31m" })),
        ("del_ctrl", json!({ "before_cursor": "a\u{007F}b" })),
        ("empty_loc", json!({ "location": "" })),
        ("tab_loc", json!({ "location": "a\tb" })),
        ("vocab_129", json!({ "vocabulary": vocab_129 })),
        ("vocab_dup", json!({ "vocabulary": ["Dup", "Dup"] })),
        ("vocab_empty", json!({ "vocabulary": [""] })),
        ("bad_field_kind", json!({ "field_kind": "UPPER" })),
    ];
    for (label, ctx) in bad_ctxs {
        try_fail!(c.call_err(
            json!({ "op": "context", "session": sid, "context": ctx }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ).map_err(|e| format!("invalid DictationContext ({label}) not rejected: {e}")));
    }

    // Mid-session replacement -> Provider receives `context` event
    try_fail!(c.call_ok(
        json!({ "op": "context", "session": sid, "context": { "field_kind": "code" } }),
        SHORT_TIMEOUT,
    ));
    let (ce1, _) = try_fail!(p.expect_event("context", SHORT_TIMEOUT));
    check!(
        ce1.pointer("/context/field_kind").and_then(Value::as_str) == Some("code")
            && is_absent_or_null(&ce1["context"], "location"),
        "context atomic replacement failed: {ce1}"
    );

    // Clear context with null -> Provider receives `context: null`
    try_fail!(c.call_ok(
        json!({ "op": "context", "session": sid, "context": null }),
        SHORT_TIMEOUT,
    ));
    let (ce2, _) = try_fail!(p.expect_event("context", SHORT_TIMEOUT));
    check!(
        ce2.get("context").is_some_and(Value::is_null),
        "context clear with null failed: {ce2}"
    );

    // Also valid in Processing
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("status", SHORT_TIMEOUT));
    try_fail!(c.call_ok(
        json!({ "op": "context", "session": sid, "context": { "field_kind": "email" } }),
        SHORT_TIMEOUT,
    ));
    let (ce3, _) = try_fail!(p.expect_event("context", SHORT_TIMEOUT));
    check!(
        ce3.pointer("/context/field_kind").and_then(Value::as_str) == Some("email"),
        "context in Processing not relayed: {ce3}"
    );

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    // Ensure no stale frames left
    let _ = matches!(try_fail!(c.read_frame(Duration::from_millis(20))), ReadEvent::Timeout);
    TestOutcome::Pass
}
