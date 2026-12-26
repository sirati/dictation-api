//! RFC-Draft §5 conformance tests: concurrency invariant, state machine transitions,
//! disconnect matrix, visualization (+30 Hz), live_transcript, status/stall/heartbeat/timeout,
//! transcript, and DictationContext.

use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, has_feature, provider_hello, provider_hello_with_role, start_captured_session,
    TestCase, TestEnv, TestOutcome, TestRequirements, SHORT_TIMEOUT,
};
use crate::validate::{
    is_absent_or_null, validate_live_transcript_edit, validate_process_session,
    validate_session_snapshot, validate_session_status, validate_target_binding, MAX_CONTEXT_ITEMS,
    MAX_CONTEXT_TEXT_BYTES, MAX_CONTEXT_TOTAL_BYTES,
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
            title: "Validate structured DictationContext (editor & agentic items, 32 items, 65536 total bytes, 4096 item text, control chars, replacement)",
            rfc_ref: "RFC §5.4.5 & §8.3: Structured DictationContext fields, <= 32 items, <= 4096 UTF-8 octets/text, <= 65536 combined bytes, <= 128 unique vocabulary.",
            req: TestRequirements::both_focus(),
            run: test_dictation_context_bounds_and_replacement,
        },
        TestCase {
            id: "s05_dictation_context_asymmetric_storage_for_processor",
            section: "§5.4.6",
            title: "Store Consumer context when Capture Provider lacks context and deliver it to downstream Processor",
            rfc_ref: "RFC §5.1, §5.4.6 & §7.5: Broker stores latest_context whenever Consumer negotiated context and delivers it on process_session.",
            req: TestRequirements::both_focus(),
            run: test_dictation_context_asymmetric_processor,
        },
        TestCase {
            id: "s05_live_transcript_edit_flow_and_validation",
            section: "§5.4.2",
            title: "Validate live_transcript_edit feature guard, revision/base_revision monotonicity, phase guards, relay, and acked_edit_revision",
            rfc_ref: "RFC §5.4.2, §5.4.4, §5.4.6 & §6.4: live_transcript_edit validation, relay, and acked_edit_revision bounds on LiveTranscript and Transcript.",
            req: TestRequirements::both_focus(),
            run: test_live_transcript_edit_flow_and_validation,
        },
        TestCase {
            id: "s05_live_transcript_edit_does_not_reset_stall_timer",
            section: "§6.4",
            title: "Consumer live_transcript_edit MUST NOT reset Provider STALL_TIMEOUT (1 s)",
            rfc_ref: "RFC §5.4.3 & §6.4: live_transcript_edit does not reset Provider liveness timers.",
            req: TestRequirements::both_focus().with_timeout(),
            run: test_live_transcript_edit_no_timer_reset,
        },
        TestCase {
            id: "s05_live_transcript_edit_claim_and_asymmetric_processor",
            section: "§6.3",
            title: "On claim drop queued live_transcript_edit & expose last_edit_revision; store Capturing edits for downstream Processor",
            rfc_ref: "RFC §3.5, §5.4.6, §6.3, §6.4 & §7.5: Claim drops queued edit, exposes last_edit_revision, clears latest_live_edit; asymmetric storage delivers latest_edit to Processor.",
            req: TestRequirements::both_focus(),
            run: test_live_transcript_edit_claim_and_asymmetric_processor,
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

    // 1) Rich editor context: language + title + surrounding_before/surrounding_after + 4096-byte emoji + 128 vocab
    let emoji_4096 = "\u{1F980}".repeat(1024);
    check!(emoji_4096.len() == MAX_CONTEXT_TEXT_BYTES, "emoji 4096");
    let vocab_128: Vec<String> = (0..128).map(|i| format!("Term{i}")).collect();
    let editor_ctx = json!({
        "field_kind": "code",
        "language": "rust",
        "location": "src/broker.rs",
        "title": "broker.rs",
        "summary": "Implementing structured context validation.",
        "before_cursor": "fn validate() {\t// tab\r\n    ",
        "selected": "",
        "after_cursor": null,
        "items": [
            {
                "kind": "surrounding_before",
                "label": "Lines 10-40",
                "language": "rust",
                "text": emoji_4096
            },
            {
                "kind": "surrounding_after",
                "label": "Lines 42-60",
                "language": "rust",
                "text": "    Ok(())\n}\n"
            }
        ],
        "vocabulary": vocab_128
    });

    let (sid, _, start_ev) = try_fail!(start_captured_session(&mut c, &mut p, Some(editor_ctx)));
    check!(
        start_ev.pointer("/context/field_kind").and_then(Value::as_str) == Some("code")
            && start_ev.pointer("/context/language").and_then(Value::as_str) == Some("rust")
            && start_ev.pointer("/context/title").and_then(Value::as_str) == Some("broker.rs")
            && start_ev.pointer("/context/selected").and_then(Value::as_str) == Some("")
            && is_absent_or_null(&start_ev["context"], "after_cursor")
            && start_ev.pointer("/context/before_cursor").and_then(Value::as_str)
                == Some("fn validate() {\t// tab\r\n    ")
            && start_ev.pointer("/context/items/0/kind").and_then(Value::as_str)
                == Some("surrounding_before")
            && start_ev.pointer("/context/items/1/kind").and_then(Value::as_str)
                == Some("surrounding_after"),
        "rich editor DictationContext not preserved faithfully: {start_ev}"
    );

    // 2) Rich T3 agentic coding context (field_kind: "comment", title, summary, conversation_turn,
    // quoted_excerpt, and open-enum unknown ContextItem.kind)
    let agentic_ctx = json!({
        "field_kind": "comment",
        "location": "Thread: dictation",
        "title": "DDP 0.1 Protocol Revision",
        "summary": "Adding typed context entries and post-processor chaining.",
        "before_cursor": "Please clarify that ",
        "selected": "",
        "after_cursor": "",
        "items": [
            {
                "kind": "conversation_turn",
                "role": "assistant",
                "text": "The Broker enforces at most one capturing session at a time."
            },
            {
                "kind": "quoted_excerpt",
                "role": "assistant",
                "label": "Quoted passage being commented on",
                "text": "at most one capturing session at a time"
            },
            {
                "kind": "custom_tool_trace",
                "label": "Unknown open-enum kind",
                "text": "cargo test ok"
            }
        ],
        "vocabulary": ["RFC-Draft", "LiveTranscript", "DictationContext"]
    });
    try_fail!(c.call_ok(
        json!({ "op": "context", "session": sid, "context": agentic_ctx }),
        SHORT_TIMEOUT,
    ));
    let (ce_agentic, _) = try_fail!(p.expect_event("context", SHORT_TIMEOUT));
    check!(
        ce_agentic.pointer("/context/field_kind").and_then(Value::as_str) == Some("comment")
            && ce_agentic.pointer("/context/title").and_then(Value::as_str)
                == Some("DDP 0.1 Protocol Revision")
            && ce_agentic.pointer("/context/summary").and_then(Value::as_str)
                == Some("Adding typed context entries and post-processor chaining.")
            && ce_agentic.pointer("/context/items/0/kind").and_then(Value::as_str)
                == Some("conversation_turn")
            && ce_agentic.pointer("/context/items/1/kind").and_then(Value::as_str)
                == Some("quoted_excerpt")
            && ce_agentic.pointer("/context/items/2/kind").and_then(Value::as_str)
                == Some("custom_tool_trace"),
        "agentic DictationContext with open-enum item kind not relayed cleanly: {ce_agentic}"
    );

    // 3) Boundary acceptance: exact 32 items accepted; exact 65536 combined UTF-8 bytes accepted
    let items_32: Vec<Value> = (0..MAX_CONTEXT_ITEMS)
        .map(|i| json!({ "kind": "reference", "text": format!("entry {i}") }))
        .collect();
    try_fail!(c.call_ok(
        json!({ "op": "context", "session": sid, "context": { "items": items_32 } }),
        SHORT_TIMEOUT,
    ));
    let (ce_32, _) = try_fail!(p.expect_event("context", SHORT_TIMEOUT));
    check!(
        ce_32
            .pointer("/context/items")
            .and_then(Value::as_array)
            .map(Vec::len)
            == Some(MAX_CONTEXT_ITEMS),
        "expected 32 items relayed: {ce_32}"
    );

    // Exact 65536 combined UTF-8 bytes across top-level + items[].text:
    // summary (2048) + before_cursor (2048) + 15 items * 4096 = 65536
    let chunk_2048 = "s".repeat(2048);
    let chunk_4096 = "x".repeat(MAX_CONTEXT_TEXT_BYTES);
    let items_15_full: Vec<Value> = (0..15)
        .map(|_| json!({ "kind": "reference", "text": chunk_4096 }))
        .collect();
    check!(
        2048 + 2048 + 15 * MAX_CONTEXT_TEXT_BYTES == MAX_CONTEXT_TOTAL_BYTES,
        "total bytes math"
    );
    try_fail!(c.call_ok(
        json!({
            "op": "context",
            "session": sid,
            "context": {
                "summary": chunk_2048,
                "before_cursor": chunk_2048,
                "items": items_15_full
            }
        }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p.expect_event("context", SHORT_TIMEOUT));

    // 4) Boundary & control-char rejections -> invalid_argument
    let mut items_33 = items_32;
    items_33.push(json!({ "kind": "reference", "text": "overflow" }));
    let emoji_4100 = "\u{1F980}".repeat(1025); // 1025 chars, 4100 UTF-8 octets
    let ascii_4097 = "x".repeat(MAX_CONTEXT_TEXT_BYTES + 1);
    let vocab_129: Vec<String> = (0..129).map(|i| format!("V{i}")).collect();
    let bad_ctxs = [
        ("items_33", json!({ "items": items_33 })),
        (
            "total_65537B",
            json!({
                "summary": chunk_2048,
                "before_cursor": chunk_2048,
                "after_cursor": "!",
                "items": items_15_full
            }),
        ),
        (
            "item_text_4097B",
            json!({ "items": [{ "kind": "reference", "text": ascii_4097 }] }),
        ),
        (
            "item_text_emoji_4100B",
            json!({ "items": [{ "kind": "reference", "text": emoji_4100 }] }),
        ),
        ("before_cursor_emoji_4100B", json!({ "before_cursor": emoji_4100 })),
        ("summary_4097B", json!({ "summary": ascii_4097 })),
        ("title_tab_ctrl", json!({ "title": "bad\ttitle" })),
        ("title_nl_ctrl", json!({ "title": "bad\ntitle" })),
        ("title_nul_ctrl", json!({ "title": "bad\u{0000}title" })),
        ("title_del_ctrl", json!({ "title": "bad\u{007F}title" })),
        ("title_empty", json!({ "title": "" })),
        ("summary_nul_ctrl", json!({ "summary": "a\u{0000}b" })),
        ("summary_esc_ctrl", json!({ "summary": "a\u{001B}[31m" })),
        ("summary_del_ctrl", json!({ "summary": "a\u{007F}b" })),
        ("before_nul_ctrl", json!({ "before_cursor": "a\u{0000}b" })),
        ("selected_vt_ctrl", json!({ "selected": "a\u{000B}b" })),
        ("after_ff_ctrl", json!({ "after_cursor": "a\u{000C}b" })),
        (
            "item_text_nul_ctrl",
            json!({ "items": [{ "kind": "reference", "text": "a\u{0000}b" }] }),
        ),
        (
            "item_text_esc_ctrl",
            json!({ "items": [{ "kind": "reference", "text": "a\u{001B}[31m" }] }),
        ),
        (
            "item_text_del_ctrl",
            json!({ "items": [{ "kind": "reference", "text": "a\u{007F}b" }] }),
        ),
        (
            "item_label_tab_ctrl",
            json!({ "items": [{ "kind": "reference", "label": "a\tb", "text": "ok" }] }),
        ),
        (
            "item_label_nl_ctrl",
            json!({ "items": [{ "kind": "reference", "label": "a\nb", "text": "ok" }] }),
        ),
        (
            "item_label_empty",
            json!({ "items": [{ "kind": "reference", "label": "", "text": "ok" }] }),
        ),
        (
            "item_role_ctrl",
            json!({ "items": [{ "kind": "conversation_turn", "role": "user\n", "text": "ok" }] }),
        ),
        (
            "item_bad_kind",
            json!({ "items": [{ "kind": "UPPER", "text": "ok" }] }),
        ),
        (
            "item_bad_lang",
            json!({ "items": [{ "kind": "reference", "language": "Rust", "text": "ok" }] }),
        ),
        ("bad_language", json!({ "language": "Rust" })),
        ("empty_loc", json!({ "location": "" })),
        ("tab_loc", json!({ "location": "a\tb" })),
        ("vocab_129", json!({ "vocabulary": vocab_129 })),
        ("vocab_dup", json!({ "vocabulary": ["Dup", "Dup"] })),
        ("vocab_empty", json!({ "vocabulary": [""] })),
        ("bad_field_kind", json!({ "field_kind": "UPPER" })),
    ];
    for (label, ctx) in bad_ctxs {
        try_fail!(c
            .call_err(
                json!({ "op": "context", "session": sid, "context": ctx }),
                "invalid_argument",
                SHORT_TIMEOUT,
            )
            .map_err(|e| format!("invalid DictationContext ({label}) not rejected: {e}")));
    }

    // 5) Mid-session atomic replacement -> clears prior fields
    try_fail!(c.call_ok(
        json!({ "op": "context", "session": sid, "context": { "field_kind": "code" } }),
        SHORT_TIMEOUT,
    ));
    let (ce1, _) = try_fail!(p.expect_event("context", SHORT_TIMEOUT));
    check!(
        ce1.pointer("/context/field_kind").and_then(Value::as_str) == Some("code")
            && is_absent_or_null(&ce1["context"], "location")
            && is_absent_or_null(&ce1["context"], "title")
            && is_absent_or_null(&ce1["context"], "items"),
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
    let _ = matches!(try_fail!(c.read_frame(Duration::from_millis(20))), ReadEvent::Timeout);
    TestOutcome::Pass
}

fn test_dictation_context_asymmetric_processor(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p0 = try_fail!(env.connect_provider());
    let mut p1 = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.asymctx", "AsymCtx", &["context"]));
    // Capture Provider deliberately does NOT negotiate "context"
    try_fail!(provider_hello_with_role(&mut p0, "NoCtx Capture", Some("capture"), &[]));
    // Downstream Processor DOES negotiate "context"
    let p1f = try_fail!(provider_hello_with_role(
        &mut p1,
        "HasCtx Processor",
        Some("processor"),
        &["context"]
    ));
    if !has_feature(&cf, "context") || !has_feature(&p1f, "context") {
        return TestOutcome::Skip("Broker did not negotiate context on Consumer + Processor".into());
    }
    try_outcome!(env.focus_app(&app));

    let init_ctx = json!({
        "field_kind": "comment",
        "title": "PR #101",
        "items": [{ "kind": "quoted_excerpt", "text": "initial quote" }]
    });
    let (sid, _, start_ev) = try_fail!(start_captured_session(&mut c, &mut p0, Some(init_ctx)));
    check!(
        is_absent_or_null(&start_ev, "context"),
        "Capture Provider without context must NOT receive start_session.context: {start_ev}"
    );

    // Mid-session context update while P0 is active -> stored on session, NOT sent to P0
    let updated_ctx = json!({
        "field_kind": "comment",
        "language": "rust",
        "title": "PR #101 Updated",
        "summary": "Refined task summary",
        "items": [
            { "kind": "conversation_turn", "role": "assistant", "text": "Checked invariants." },
            { "kind": "quoted_excerpt", "label": "Target", "text": "invariants" }
        ]
    });
    try_fail!(c.call_ok(
        json!({ "op": "context", "session": sid, "context": updated_ctx }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p0.expect_silence(Duration::from_millis(120)));

    // P0 completes -> P1 MUST receive the stored updated context on process_session!
    try_fail!(p0.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "raw dictation" } }),
        SHORT_TIMEOUT,
    ));
    let (proc_ev, _) = try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));
    try_fail!(validate_process_session(&proc_ev));
    check!(
        proc_ev.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && proc_ev.pointer("/context/title").and_then(Value::as_str) == Some("PR #101 Updated")
            && proc_ev.pointer("/context/summary").and_then(Value::as_str)
                == Some("Refined task summary")
            && proc_ev
                .pointer("/context/items/1/kind")
                .and_then(Value::as_str)
                == Some("quoted_excerpt"),
        "Processor did not receive asymmetrically stored Consumer context: {proc_ev}"
    );

    try_fail!(p1.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "Refined dictation." } }),
        SHORT_TIMEOUT,
    ));
    let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr.pointer("/transcript/text").and_then(Value::as_str) == Some("Refined dictation."),
        "unexpected final transcript: {tr}"
    );
    try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_live_transcript_edit_flow_and_validation(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut ca_no_edit = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(
        &mut ca,
        "org.test.lte.a",
        "LTE A",
        &["live_transcript", "live_transcript_edit"]
    ));
    try_fail!(consumer_hello(
        &mut ca_no_edit,
        "org.test.lte.noedit",
        "LTE NoEdit",
        &["live_transcript"]
    ));
    try_fail!(consumer_hello(
        &mut cb,
        "org.test.lte.b",
        "LTE B",
        &["live_transcript", "live_transcript_edit"]
    ));
    let pf = try_fail!(provider_hello(
        &mut p,
        "LTE Provider",
        &["live_transcript", "live_transcript_edit"]
    ));
    if !has_feature(&cf, "live_transcript_edit") || !has_feature(&pf, "live_transcript_edit") {
        return TestOutcome::Skip("Broker did not negotiate live_transcript_edit".into());
    }

    try_outcome!(env.focus_app(&app_a));

    // 1) Consumer WITHOUT live_transcript_edit -> unsupported_feature
    let (sid_no, _, _) = try_fail!(start_captured_session(&mut ca_no_edit, &mut p, None));
    try_fail!(ca_no_edit.call_err(
        json!({
            "op": "live_transcript_edit",
            "session": sid_no,
            "edit": { "edit_revision": 1, "base_revision": 0, "text": "nope" }
        }),
        "unsupported_feature",
        SHORT_TIMEOUT,
    ));
    try_fail!(ca_no_edit.call_ok(json!({ "op": "cancel", "session": sid_no }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));

    // 2) Full validation & relay on negotiated session
    let (sid, snap, _) = try_fail!(start_captured_session(&mut ca, &mut p, None));
    let snap_feats = snap["features"].as_array().unwrap();
    check!(
        snap_feats.iter().any(|v| v == "live_transcript_edit"),
        "SessionSnapshot missing live_transcript_edit: {snap}"
    );

    // Before any edits (last_edit_revision == 0): acked_edit_revision > 0 MUST fail invalid_argument!
    try_fail!(p.call_err(
        json!({
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 1, "stable": "x", "tentative": "", "acked_edit_revision": 1 }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({
            "op": "complete",
            "session": sid,
            "transcript": { "text": "x", "acked_edit_revision": 1 }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // Non-owner Consumer B -> unknown_session
    try_fail!(cb.call_err(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 0, "text": "hijack" }
        }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));

    // edit_revision: 0 -> invalid_argument; base_revision > last_revision (0) -> invalid_argument
    try_fail!(ca.call_err(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 0, "base_revision": 0, "text": "zero" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.call_err(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 1, "text": "future base" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // edit_revision: 1, base_revision: 0 before any live_transcript -> valid and relayed!
    try_fail!(ca.call_ok(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 0, "text": "pre-preview edit" }
        }),
        SHORT_TIMEOUT,
    ));
    let (ev1, _) = try_fail!(p.expect_event("live_transcript_edit", SHORT_TIMEOUT));
    try_fail!(validate_live_transcript_edit(&ev1["edit"]));
    check!(
        ev1.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && ev1.pointer("/edit/edit_revision").and_then(Value::as_u64) == Some(1)
            && ev1.pointer("/edit/base_revision").and_then(Value::as_u64) == Some(0)
            && ev1.pointer("/edit/text").and_then(Value::as_str) == Some("pre-preview edit"),
        "unexpected live_transcript_edit event: {ev1}"
    );

    // Duplicate edit_revision 1 -> invalid_argument
    try_fail!(ca.call_err(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 0, "text": "dup" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // Provider sends live_transcript rev 2 acknowledging edit 1 (acked_edit_revision: 2 rejected!)
    try_fail!(p.call_err(
        json!({
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 2, "stable": "x", "tentative": "", "acked_edit_revision": 2 }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(
        json!({
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 2, "stable": "pre-preview edit ", "tentative": "more", "acked_edit_revision": 1 }
        }),
        SHORT_TIMEOUT,
    ));
    let (lt2, _) = try_fail!(ca.expect_event("live_transcript", SHORT_TIMEOUT));
    check!(
        lt2.pointer("/transcript/revision").and_then(Value::as_u64) == Some(2)
            && lt2.pointer("/transcript/acked_edit_revision").and_then(Value::as_u64) == Some(1),
        "acked_edit_revision not relayed on live_transcript: {lt2}"
    );

    // base_revision: 3 > last_revision: 2 -> invalid_argument
    try_fail!(ca.call_err(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 3, "base_revision": 3, "text": "bad base" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // Gap in edit_revision (3 > 1) with base_revision 2 -> valid; decreasing edit_revision 2 -> invalid_argument
    try_fail!(ca.call_ok(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 3, "base_revision": 2, "text": "RFC-Draft edit" }
        }),
        SHORT_TIMEOUT,
    ));
    let (ev3, _) = try_fail!(p.expect_event("live_transcript_edit", SHORT_TIMEOUT));
    check!(
        ev3.pointer("/edit/edit_revision").and_then(Value::as_u64) == Some(3)
            && ev3.pointer("/edit/base_revision").and_then(Value::as_u64) == Some(2),
        "unexpected edit 3 event: {ev3}"
    );
    try_fail!(ca.call_err(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 2, "base_revision": 2, "text": "regressed" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));

    // Valid in Processing!
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.expect_event("status", SHORT_TIMEOUT));
    try_fail!(ca.call_ok(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 4, "base_revision": 2, "text": "processing edit" }
        }),
        SHORT_TIMEOUT,
    ));
    let (ev4, _) = try_fail!(p.expect_event("live_transcript_edit", SHORT_TIMEOUT));
    check!(
        ev4.pointer("/edit/edit_revision").and_then(Value::as_u64) == Some(4),
        "live_transcript_edit in Processing not relayed: {ev4}"
    );

    // Final complete: acked_edit_revision: 5 (> 4) -> invalid_argument; acked_edit_revision: 4 -> ok & relayed!
    try_fail!(p.call_err(
        json!({
            "op": "complete",
            "session": sid,
            "transcript": { "text": "bad ack", "acked_edit_revision": 5 }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(
        json!({
            "op": "complete",
            "session": sid,
            "transcript": { "text": "processing edit.", "acked_edit_revision": 4 }
        }),
        SHORT_TIMEOUT,
    ));
    let (tr, _) = try_fail!(ca.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr.pointer("/transcript/text").and_then(Value::as_str) == Some("processing edit.")
            && tr.pointer("/transcript/acked_edit_revision").and_then(Value::as_u64) == Some(4),
        "acked_edit_revision not relayed on final transcript: {tr}"
    );

    // Delivering phase -> live_transcript_edit MUST fail invalid_state!
    try_fail!(ca.call_err(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 5, "base_revision": 2, "text": "too late" }
        }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));

    try_fail!(ca.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_live_transcript_edit_no_timer_reset(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(
        &mut c,
        "org.test.ltestall",
        "LTEStall",
        &["live_transcript", "live_transcript_edit"]
    ));
    let pf = try_fail!(provider_hello(
        &mut p,
        "LTEStall Provider",
        &["live_transcript", "live_transcript_edit"]
    ));
    if !has_feature(&cf, "live_transcript_edit") || !has_feature(&pf, "live_transcript_edit") {
        return TestOutcome::Skip("Broker did not negotiate live_transcript_edit".into());
    }
    try_outcome!(env.focus_app(&app));
    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // Send live_transcript_edit halfway through STALL_TIMEOUT (1 s) — MUST NOT reset Provider timer!
    let t0 = Instant::now();
    thread::sleep(Duration::from_millis(450));
    try_fail!(c.call_ok(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 0, "text": "typing" }
        }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p.expect_event("live_transcript_edit", SHORT_TIMEOUT));
    thread::sleep(Duration::from_millis(350));
    try_fail!(c.call_ok(
        json!({
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 2, "base_revision": 0, "text": "still typing" }
        }),
        SHORT_TIMEOUT,
    ));

    let (st, _) = try_fail!(c.expect_event("status", Duration::from_millis(1200)));
    check!(
        st.pointer("/status/stalled").and_then(Value::as_bool) == Some(true),
        "expected stalled=true despite live_transcript_edit traffic, got {st}"
    );
    check!(
        t0.elapsed() < Duration::from_millis(1800),
        "STALL_TIMEOUT was delayed/reset by live_transcript_edit ({:?})",
        t0.elapsed()
    );

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_live_transcript_edit_claim_and_asymmetric_processor(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));

    // Part 1: Claim transfer drops prior owner's queued edit, exposes last_edit_revision,
    // clears latest_live_edit, and enforces monotonic edit_revision > last_edit_revision!
    {
        let mut ca = try_fail!(app_a.connect());
        let mut cb = try_fail!(app_b.connect());
        let mut p = try_fail!(env.connect_provider());

        let cfa = try_fail!(consumer_hello(
            &mut ca,
            "org.test.ltec.a",
            "LTEC A",
            &["live_transcript", "live_transcript_edit"]
        ));
        let cfb = try_fail!(consumer_hello(
            &mut cb,
            "org.test.ltec.b",
            "LTEC B",
            &["live_transcript", "live_transcript_edit"]
        ));
        let pf = try_fail!(provider_hello(
            &mut p,
            "LTEC Provider",
            &["live_transcript", "live_transcript_edit"]
        ));
        if !has_feature(&cfa, "live_transcript_edit")
            || !has_feature(&cfb, "live_transcript_edit")
            || !has_feature(&pf, "live_transcript_edit")
        {
            return TestOutcome::Skip("Broker did not negotiate live_transcript_edit".into());
        }

        try_outcome!(env.focus_app(&app_a));
        let (sid, _, _) = try_fail!(start_captured_session(&mut ca, &mut p, None));
        try_fail!(p.call_ok(
            json!({
                "op": "live_transcript",
                "session": sid,
                "transcript": { "revision": 1, "stable": "draft ", "tentative": "one" }
            }),
            SHORT_TIMEOUT,
        ));
        try_fail!(ca.expect_event("live_transcript", SHORT_TIMEOUT));

        // App A sends edit_revision=2, then queues edit_revision=5 right before App B claims
        try_fail!(ca.call_ok(
            json!({
                "op": "live_transcript_edit",
                "session": sid,
                "edit": { "edit_revision": 2, "base_revision": 1, "text": "edit two" }
            }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p.expect_event("live_transcript_edit", SHORT_TIMEOUT));
        try_fail!(ca.call_ok(
            json!({
                "op": "live_transcript_edit",
                "session": sid,
                "edit": { "edit_revision": 5, "base_revision": 1, "text": "CONFIDENTIAL_EDIT_A" }
            }),
            SHORT_TIMEOUT,
        ));

        // App B claims!
        try_outcome!(env.focus_app(&app_b));
        let (snap_b, _) = try_fail!(cb.call_ok(json!({ "op": "claim" }), SHORT_TIMEOUT));
        try_fail!(validate_session_snapshot(&snap_b));
        check!(
            snap_b.get("last_edit_revision").and_then(Value::as_u64) == Some(5),
            "claim SessionSnapshot must expose last_edit_revision=5, got {snap_b}"
        );
        try_fail!(ca.expect_event("ended", SHORT_TIMEOUT));

        // Provider receives target_updated and MUST NOT receive A's queued edit AFTER target_updated!
        let (tu, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
        try_fail!(validate_target_binding(&tu));
        let after = try_fail!(p.drain_for(Duration::from_millis(150)));
        check!(
            !after
                .iter()
                .any(|e| e.get("event").and_then(Value::as_str) == Some("live_transcript_edit")),
            "stale live_transcript_edit from prior owner arrived AFTER target_updated: {after:?}"
        );

        // App B's next edit_revision MUST be strictly greater than 5!
        for bad_rev in [1u64, 5u64] {
            try_fail!(cb.call_err(
                json!({
                    "op": "live_transcript_edit",
                    "session": sid,
                    "edit": { "edit_revision": bad_rev, "base_revision": 1, "text": "bad rev" }
                }),
                "invalid_argument",
                SHORT_TIMEOUT,
            ));
        }
        try_fail!(cb.call_ok(
            json!({
                "op": "live_transcript_edit",
                "session": sid,
                "edit": { "edit_revision": 6, "base_revision": 1, "text": "app B edit 6" }
            }),
            SHORT_TIMEOUT,
        ));
        let (ev6, _) = try_fail!(p.expect_event("live_transcript_edit", SHORT_TIMEOUT));
        check!(
            ev6.pointer("/edit/edit_revision").and_then(Value::as_u64) == Some(6)
                && ev6.pointer("/edit/text").and_then(Value::as_str) == Some("app B edit 6"),
            "unexpected post-claim edit event: {ev6}"
        );
        try_fail!(cb.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
        try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
    }

    // Part 2: Asymmetric storage — Capture Provider does NOT negotiate live_transcript_edit,
    // Consumer sends edit during Capturing, and downstream Processor DOES negotiate it ->
    // Processor receives latest_edit on process_session!
    {
        let mut c = try_fail!(app_a.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p1 = try_fail!(env.connect_provider());

        let cf = try_fail!(consumer_hello(
            &mut c,
            "org.test.asymedit",
            "AsymEdit",
            &["live_transcript", "live_transcript_edit"]
        ));
        try_fail!(provider_hello_with_role(
            &mut p0,
            "NoEdit Capture",
            Some("capture"),
            &["live_transcript"]
        ));
        let p1f = try_fail!(provider_hello_with_role(
            &mut p1,
            "HasEdit Processor",
            Some("processor"),
            &["live_transcript", "live_transcript_edit"]
        ));
        if !has_feature(&cf, "live_transcript_edit") || !has_feature(&p1f, "live_transcript_edit") {
            return TestOutcome::Skip(
                "Broker did not negotiate live_transcript_edit on Consumer + Processor".into(),
            );
        }

        try_outcome!(env.focus_app(&app_a));
        let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
        try_fail!(p0.call_ok(
            json!({
                "op": "live_transcript",
                "session": sid,
                "transcript": { "revision": 1, "stable": "ship the ", "tentative": "draft" }
            }),
            SHORT_TIMEOUT,
        ));
        try_fail!(c.expect_event("live_transcript", SHORT_TIMEOUT));

        // Consumer sends live_transcript_edit while P0 (without live_transcript_edit) is active
        try_fail!(c.call_ok(
            json!({
                "op": "live_transcript_edit",
                "session": sid,
                "edit": { "edit_revision": 1, "base_revision": 1, "text": "ship the RFC-Draft" }
            }),
            SHORT_TIMEOUT,
        ));
        // P0 must NOT receive live_transcript_edit event
        try_fail!(p0.expect_silence(Duration::from_millis(120)));

        // P0 completes -> P1 MUST receive latest_edit and last_revision=1 on process_session!
        try_fail!(p0.call_ok(
            json!({ "op": "complete", "session": sid, "transcript": { "text": "ship the draft" } }),
            SHORT_TIMEOUT,
        ));
        let (proc_ev, _) = try_fail!(p1.expect_event("process_session", SHORT_TIMEOUT));
        try_fail!(validate_process_session(&proc_ev));
        check!(
            proc_ev.get("last_revision").and_then(Value::as_u64) == Some(1)
                && proc_ev
                    .pointer("/latest_edit/edit_revision")
                    .and_then(Value::as_u64)
                    == Some(1)
                && proc_ev
                    .pointer("/latest_edit/base_revision")
                    .and_then(Value::as_u64)
                    == Some(1)
                && proc_ev.pointer("/latest_edit/text").and_then(Value::as_str)
                    == Some("ship the RFC-Draft"),
            "Processor did not receive asymmetrically stored latest_edit: {proc_ev}"
        );

        // P1 completes incorporating edit 1 -> Consumer gets transcript with acked_edit_revision=1
        try_fail!(p1.call_ok(
            json!({
                "op": "complete",
                "session": sid,
                "transcript": { "text": "Ship the RFC-Draft.", "acked_edit_revision": 1 }
            }),
            SHORT_TIMEOUT,
        ));
        let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
        check!(
            tr.pointer("/transcript/text").and_then(Value::as_str) == Some("Ship the RFC-Draft.")
                && tr
                    .pointer("/transcript/acked_edit_revision")
                    .and_then(Value::as_u64)
                    == Some(1),
            "final transcript missing acked_edit_revision from processor: {tr}"
        );
        try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
        try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
    }

    // Part 3: Processor WITHOUT live_transcript_edit MUST NOT receive latest_edit
    {
        let mut c = try_fail!(app_a.connect());
        let mut p0 = try_fail!(env.connect_provider());
        let mut p_no = try_fail!(env.connect_provider());

        let cf = try_fail!(consumer_hello(
            &mut c,
            "org.test.noeditproc",
            "NoEditProc",
            &["live_transcript", "live_transcript_edit"]
        ));
        try_fail!(provider_hello_with_role(&mut p0, "Cap", Some("capture"), &[]));
        try_fail!(provider_hello_with_role(
            &mut p_no,
            "NoEdit Processor",
            Some("processor"),
            &["live_transcript"]
        ));
        if has_feature(&cf, "live_transcript_edit") {
            try_outcome!(env.focus_app(&app_a));
            let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p0, None));
            try_fail!(c.call_ok(
                json!({
                    "op": "live_transcript_edit",
                    "session": sid,
                    "edit": { "edit_revision": 1, "base_revision": 0, "text": "hidden from proc" }
                }),
                SHORT_TIMEOUT,
            ));
            try_fail!(p0.call_ok(
                json!({ "op": "complete", "session": sid, "transcript": { "text": "raw" } }),
                SHORT_TIMEOUT,
            ));
            let (proc_ev, _) = try_fail!(p_no.expect_event("process_session", SHORT_TIMEOUT));
            try_fail!(validate_process_session(&proc_ev));
            check!(
                is_absent_or_null(&proc_ev, "latest_edit"),
                "Processor without live_transcript_edit must not receive latest_edit: {proc_ev}"
            );
            try_fail!(p_no.call_ok(
                json!({ "op": "complete", "session": sid, "transcript": { "text": "done" } }),
                SHORT_TIMEOUT,
            ));
            try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
            try_fail!(c.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
            try_fail!(p0.expect_event("finished", SHORT_TIMEOUT));
        }
    }
    TestOutcome::Pass
}
