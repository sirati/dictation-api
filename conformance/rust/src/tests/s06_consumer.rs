//! RFC-Draft §6 conformance tests: Consumer protocol (start, offer/accept/decline,
//! query_active/active_cleared/claim, anti-probing, context, end, ack, cancel, policy).

use std::thread;
use std::time::Duration;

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
            id: "s06_start_focus_before_session_state_and_no_provider",
            section: "§6.2",
            title: "Check OS focus before session state (not_focused never leaks other_dictation_active); no provider -> provider_unavailable",
            rfc_ref: "RFC §6.2 & §9.2: Focus checked before session state; no connected Provider -> provider_unavailable.",
            req: TestRequirements::both_focus(),
            run: test_start_focus_before_state,
        },
        TestCase {
            id: "s06_start_conflicts_other_vs_own_app_and_uncaptured",
            section: "§6.2",
            title: "Reject start with other_dictation_active (other app or uncaptured) vs invalid_state (own app)",
            rfc_ref: "RFC §6.2: Other app or uncaptured capturing -> other_dictation_active (never transfers); own app -> invalid_state.",
            req: TestRequirements::both_focus(),
            run: test_start_conflicts,
        },
        TestCase {
            id: "s06_start_target_retention_across_focus_shift",
            section: "§6.2",
            title: "Retain target Consumer when focus shifts while session is in Starting",
            rfc_ref: "RFC §2.2 & §6.2: Target retention applies once start passes checks even if focus shifts during Starting.",
            req: TestRequirements::both_focus(),
            run: test_start_target_retention,
        },
        TestCase {
            id: "s06_start_provider_rejection",
            section: "§6.2",
            title: "Provider start_result(accepted: false) terminates session and replies provider_unavailable",
            rfc_ref: "RFC §6.2: If Provider rejects start_session, Broker terminates session and replies provider_unavailable.",
            req: TestRequirements::both_focus(),
            run: test_start_provider_rejection,
        },
        TestCase {
            id: "s06_start_timeout",
            section: "§6.2",
            title: "START_TIMEOUT (5 s) sends ended(timeout) to Provider and provider_unavailable to Consumer",
            rfc_ref: "RFC §6.2 & §8.3: START_TIMEOUT=5s aborts Starting, sends ended(timeout) to Provider and provider_unavailable to Consumer.",
            req: TestRequirements::both_focus().with_timeout(),
            run: test_start_timeout,
        },
        TestCase {
            id: "s06_offer_accept_decline_focus_shift_and_no_retroactive_offer",
            section: "§6.2",
            title: "Single offer at start, no retroactive offer, focus shift does not expire offer, cached latest_transcript, decline -> uncaptured",
            rfc_ref: "RFC §6.2 & §5.4.6: Single initial offer; focus shift does not expire; no preview push before accept; accept returns latest_transcript.",
            req: TestRequirements::both_focus(),
            run: test_offer_accept_decline_semantics,
        },
        TestCase {
            id: "s06_offer_multi_connection_sibling_expiry",
            section: "§6.2",
            title: "Multi-connection sibling offer fan-out expires sibling on accept and waits for all declines",
            rfc_ref: "RFC §6.2: On accept, emit ended(offer_expired) to sibling pending_offers; on decline, emit target_updated(false) only when empty.",
            req: TestRequirements::both_focus(),
            run: test_offer_multi_connection_sibling,
        },
        TestCase {
            id: "s06_offer_timeout",
            section: "§6.2",
            title: "OFFER_TIMEOUT (5 s) sends ended(offer_expired) to Consumer and target_updated(false) to Provider",
            rfc_ref: "RFC §6.2 & §8.3: OFFER_TIMEOUT=5s expires unanswered offers and emits target_updated(captured:false, features:[]).",
            req: TestRequirements::both_focus().with_timeout(),
            run: test_offer_timeout,
        },
        TestCase {
            id: "s06_offer_buffered_complete_accept_and_decline",
            section: "§6.2",
            title: "Fast complete during pending_offers buffers transcript, omits context on accept in Delivering, and finishes(false) on decline",
            rfc_ref: "RFC §6.2 & §7.4: Buffered complete moves to Delivering (status.phase=processing), omits context on accept, emits transcript after snapshot.",
            req: TestRequirements::both_focus(),
            run: test_offer_buffered_complete,
        },
        TestCase {
            id: "s06_query_active_scoping_and_focus_privacy",
            section: "§6.3",
            title: "Scope query_active strictly to external Capturing session with target!=null and empty pending_offers",
            rfc_ref: "RFC §6.3 & §9.2: Unfocused -> not_focused (budget untouched); active=true ONLY for external captured Capturing session.",
            req: TestRequirements::both_focus(),
            run: test_query_active_scoping,
        },
        TestCase {
            id: "s06_query_active_antiprobing_budget_and_shared_instance",
            section: "§6.3",
            title: "Enforce single query_active per focus stay shared across Application Instance; refocus resets budget",
            rfc_ref: "RFC §3.4 & §6.3: At most one query_active per focus stay shared across App Instance; internal refocus does not reset.",
            req: TestRequirements::both_focus(),
            run: test_query_active_budget,
        },
        TestCase {
            id: "s06_query_active_focus_window_timeout",
            section: "§6.3",
            title: "Reject query_active with query_unavailable after FOCUS_QUERY_WINDOW (2 s) elapses",
            rfc_ref: "RFC §6.3 & §8.3: query_active permitted only within FOCUS_QUERY_WINDOW (2 s) of focus acquisition.",
            req: TestRequirements::both_focus().with_timeout(),
            run: test_query_active_window_timeout,
        },
        TestCase {
            id: "s06_active_cleared_lifecycle_and_focus_loss",
            section: "§6.3",
            title: "Emit active_cleared once on phase exit/cancel; suppress on focus loss and winning claim",
            rfc_ref: "RFC §6.3: One-shot active_cleared on leaving Capturing/cancel; cancelled silently on focus loss; never sent to winning claimer.",
            req: TestRequirements::both_focus(),
            run: test_active_cleared_lifecycle,
        },
        TestCase {
            id: "s06_claim_transfer_atomic_semantics",
            section: "§6.3",
            title: "Atomic claim rejects prior pending_end (invalid_state), emits anonymous ended(transferred), updates/clears context, and returns snapshot",
            rfc_ref: "RFC §6.3 & §5.4.5: Atomic transfer on claim including pending_end failure, context clearing/replacement, and routing switch.",
            req: TestRequirements::both_focus(),
            run: test_claim_transfer_semantics,
        },
        TestCase {
            id: "s06_claim_antiprobing_and_prechecks",
            section: "§6.3",
            title: "Enforce single failed claim probe per focus stay (shared across App Instance) without spending on focus/feature pre-checks",
            rfc_ref: "RFC §6.3: Single failed claim probe per focus stay; not_focused and unsupported_feature do not spend probe.",
            req: TestRequirements::both_focus(),
            run: test_claim_antiprobing,
        },
        TestCase {
            id: "s06_end_intent_direct_reply_auto_accept_and_cancel",
            section: "§6.4",
            title: "Non-optimistic end replies accepted/rejected, auto-accepts on status(processing)/complete before event, and fails invalid_state on cancel",
            rfc_ref: "RFC §6.4: Direct EndReply, concurrent end -> invalid_state, auto-accept before status/transcript, cancel -> invalid_state.",
            req: TestRequirements::both_focus(),
            run: test_end_intent_semantics,
        },
        TestCase {
            id: "s06_end_intent_timeout_and_stalled_allowed",
            section: "§6.4",
            title: "Permit end while stalled=true (status(stalled=false) before accepted=true on resolve_end) and reply timeout after END_INTENT_TIMEOUT (5 s)",
            rfc_ref: "RFC §5.4.3, §6.4 & §8.3: end allowed while stalled=true; resolve_end(true) while stalled emits status(stalled=false) before {accepted:true}; END_INTENT_TIMEOUT=5s replies {accepted:false, code:timeout}.",
            req: TestRequirements::both_focus().with_timeout(),
            run: test_end_intent_timeout_and_stalled,
        },
        TestCase {
            id: "s06_ack_and_cancel_semantics",
            section: "§6.4",
            title: "Verify ack(applied=true/false with message) -> finished and cancel default code user_cancelled",
            rfc_ref: "RFC §6.4: ack emits finished(applied, message?); cancel defaults code to user_cancelled.",
            req: TestRequirements::both_focus(),
            run: test_ack_and_cancel,
        },
        TestCase {
            id: "s06_delivery_timeout",
            section: "§6.4",
            title: "DELIVERY_TIMEOUT (10 s) sends ended(timeout) to Consumer and finished(applied: false) to Provider",
            rfc_ref: "RFC §5.2, §7.4 & §8.3: DELIVERY_TIMEOUT=10s terminates Delivering with ended(timeout) and finished(applied:false).",
            req: TestRequirements::both_focus().with_timeout(),
            run: test_delivery_timeout,
        },
        TestCase {
            id: "s06_policy_enforcement",
            section: "§1.2",
            title: "Verify policy not_authorized on start/query_active/claim and policy rejection on end",
            rfc_ref: "RFC §1.2, §6.2, §6.3 & §6.4: Local policy rejections via not_authorized and EndReply(accepted:false, code:policy).",
            req: TestRequirements::both_focus().with_policy(),
            run: test_policy_enforcement,
        },
    ]
}

fn test_start_focus_before_state(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &[]));
    try_fail!(consumer_hello(&mut cb, "org.test.b", "AppB", &[]));

    // 1) Unfocused start with no session -> not_focused
    try_outcome!(env.unfocus());
    try_fail!(ca.call_err(json!({ "op": "start" }), "not_focused", SHORT_TIMEOUT));

    // 2) Focused start with NO Provider connected -> provider_unavailable
    try_outcome!(env.focus_app(&app_a));
    try_fail!(ca.call_err(
        json!({ "op": "start" }),
        "provider_unavailable",
        SHORT_TIMEOUT,
    ));

    // 3) App A starts Capturing; unfocused App B calls start -> MUST be not_focused, NEVER other_dictation_active!
    let mut p = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p, "Focus Provider", &[]));
    let (sid, _, _) = try_fail!(start_captured_session(&mut ca, &mut p, None));

    try_fail!(cb.call_err(json!({ "op": "start" }), "not_focused", SHORT_TIMEOUT));

    try_fail!(ca.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_start_conflicts(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca1 = try_fail!(app_a.connect());
    let mut ca2 = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca1, "org.test.a", "AppA", &[]));
    try_fail!(consumer_hello(&mut ca2, "org.test.a", "AppA", &[]));
    try_fail!(consumer_hello(&mut cb, "org.test.b", "AppB", &[]));
    try_fail!(provider_hello(&mut p, "Conflict Provider", &[]));

    try_outcome!(env.focus_app(&app_a));
    // First test conflict during `Starting` (before start_result):
    let start_id = try_fail!(ca1.send_cmd(json!({ "op": "start" })));
    let (start_ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(start_ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(ca2.call_err(json!({ "op": "start" }), "invalid_state", SHORT_TIMEOUT));
    try_outcome!(env.focus_app(&app_b));
    try_fail!(cb.call_err(
        json!({ "op": "start" }),
        "other_dictation_active",
        SHORT_TIMEOUT,
    ));

    // Finish Starting -> Capturing and re-verify conflicts in Capturing
    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(ca1.read_reply(start_id, SHORT_TIMEOUT));
    try_outcome!(env.focus_app(&app_a));

    // Own app (same connection and sibling connection) -> invalid_state
    try_fail!(ca1.call_err(json!({ "op": "start" }), "invalid_state", SHORT_TIMEOUT));
    try_fail!(ca2.call_err(json!({ "op": "start" }), "invalid_state", SHORT_TIMEOUT));

    // Another focused App Instance -> other_dictation_active (MUST NOT transfer!)
    try_outcome!(env.focus_app(&app_b));
    try_fail!(cb.call_err(
        json!({ "op": "start" }),
        "other_dictation_active",
        SHORT_TIMEOUT,
    ));
    // Verify App A still owns session
    try_fail!(ca1.expect_silence(Duration::from_millis(120)));
    try_fail!(ca1.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));

    // Uncaptured Capturing session -> focused Consumer `start` gets other_dictation_active
    try_outcome!(env.unfocus());
    let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid_u = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));

    try_outcome!(env.focus_app(&app_b));
    try_fail!(cb.call_err(
        json!({ "op": "start" }),
        "other_dictation_active",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid_u }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_start_target_retention(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &[]));
    try_fail!(consumer_hello(&mut cb, "org.test.b", "AppB", &[]));
    try_fail!(provider_hello(&mut p, "Retain Provider", &[]));

    try_outcome!(env.focus_app(&app_a));
    let start_id = try_fail!(ca.send_cmd(json!({ "op": "start" })));
    let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    // Shift focus away to App B while session is in Starting!
    try_outcome!(env.focus_app(&app_b));

    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (rep, _) = try_fail!(ca.read_reply(start_id, SHORT_TIMEOUT));
    let snap = try_fail!(rep.get("ok").ok_or("App A start did not succeed after focus shift"));
    try_fail!(validate_session_snapshot(snap));
    check!(
        snap.get("session").and_then(Value::as_str) == Some(sid.as_str()),
        "wrong session id: {snap}"
    );
    try_fail!(cb.expect_silence(Duration::from_millis(120)));

    try_fail!(ca.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_start_provider_rejection(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let mut ca = try_fail!(app_a.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &[]));
    try_fail!(provider_hello(&mut p, "Reject Provider", &[]));
    try_outcome!(env.focus_app(&app_a));

    let start_id = try_fail!(ca.send_cmd(json!({ "op": "start" })));
    let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": false, "message": "mic busy" }),
        SHORT_TIMEOUT,
    ));
    let (rep, _) = try_fail!(ca.read_reply(start_id, SHORT_TIMEOUT));
    check!(
        rep.pointer("/error/code").and_then(Value::as_str) == Some("provider_unavailable"),
        "expected provider_unavailable on start_result(false), got {rep}"
    );
    TestOutcome::Pass
}

fn test_start_timeout(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let mut ca = try_fail!(app_a.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &[]));
    try_fail!(provider_hello(&mut p, "Slow Provider", &[]));
    try_outcome!(env.focus_app(&app_a));

    let start_id = try_fail!(ca.send_cmd(json!({ "op": "start" })));
    let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    // Provider stays silent past START_TIMEOUT (5 s)
    let (rep, _) = try_fail!(ca.read_reply(start_id, Duration::from_millis(7500)));
    check!(
        rep.pointer("/error/code").and_then(Value::as_str) == Some("provider_unavailable"),
        "expected provider_unavailable on START_TIMEOUT, got {rep}"
    );
    let (ended, _) = try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
    check!(
        ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && ended.get("code").and_then(Value::as_str) == Some("timeout"),
        "expected Provider ended(timeout) on START_TIMEOUT, got {ended}"
    );
    TestOutcome::Pass
}

fn test_offer_accept_decline_semantics(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    let cfa = try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &["live_transcript"]));
    try_fail!(consumer_hello(&mut cb, "org.test.b", "AppB", &[]));
    let pf = try_fail!(provider_hello(
        &mut p,
        "Offer Provider",
        &["visualization", "live_transcript"]
    ));

    // 1) No focused Consumer at begin -> immediate target_updated(false); later focus gets NO retroactive offer
    try_outcome!(env.unfocus());
    let (ok0, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid0 = try_fail!(ok0.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    let (tu0, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu0));
    check!(tu0.get("captured").and_then(Value::as_bool) == Some(false), "expected uncaptured: {tu0}");

    try_outcome!(env.focus_app(&app_a));
    try_fail!(ca.expect_silence(Duration::from_millis(150)));
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid0 }), SHORT_TIMEOUT));

    // 2) Focused App A gets offer with intersection features; focus shifts to B -> offer does NOT expire;
    // visualization/live_transcript NOT pushed before accept, but latest_transcript IS in accept snapshot!
    let (ok1, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid1 = try_fail!(ok1.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    let (offer1, _) = try_fail!(ca.expect_event("offer", SHORT_TIMEOUT));
    check!(
        offer1.get("session").and_then(Value::as_str) == Some(sid1.as_str())
            && offer1.get("provider").and_then(Value::as_str) == Some("Offer Provider"),
        "unexpected offer: {offer1}"
    );
    if has_feature(&cfa, "live_transcript") && has_feature(&pf, "live_transcript") {
        let ofeats = offer1["features"].as_array().unwrap();
        check!(
            ofeats.len() == 1 && ofeats[0] == "live_transcript",
            "offer.features must be intersection ['live_transcript'], got {ofeats:?}"
        );
    }

    // Focus moves to B while offer is pending -> offer MUST survive!
    try_outcome!(env.focus_app(&app_b));
    if has_feature(&pf, "visualization") {
        try_fail!(p.call_ok(
            json!({ "op": "visualization", "session": sid1, "frame": { "level": 0.6 } }),
            SHORT_TIMEOUT,
        ));
    }
    if has_feature(&pf, "live_transcript") {
        try_fail!(p.call_ok(
            json!({
                "op": "live_transcript", "session": sid1,
                "transcript": { "revision": 1, "stable": "cached preview", "tentative": "" }
            }),
            SHORT_TIMEOUT,
        ));
    }
    // Consumer A must NOT have received live_transcript/visualization before accept
    try_fail!(ca.expect_silence(Duration::from_millis(150)));
    // Non-offered Consumer B calling accept/decline -> unknown_session
    try_fail!(cb.call_err(
        json!({ "op": "accept", "session": sid1 }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));
    try_fail!(cb.call_err(
        json!({ "op": "decline", "session": sid1 }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));

    // Consumer A tries accept with unnegotiated context -> unsupported_feature, offer stays alive!
    try_fail!(ca.call_err(
        json!({ "op": "accept", "session": sid1, "context": { "field_kind": "chat" } }),
        "unsupported_feature",
        SHORT_TIMEOUT,
    ));

    // Consumer A accepts -> gets SessionSnapshot with cached latest_transcript!
    let (snap, _) = try_fail!(ca.call_ok(
        json!({ "op": "accept", "session": sid1 }),
        SHORT_TIMEOUT,
    ));
    try_fail!(validate_session_snapshot(&snap));
    if has_feature(&cfa, "live_transcript") && has_feature(&pf, "live_transcript") {
        check!(
            snap.pointer("/latest_transcript/stable").and_then(Value::as_str)
                == Some("cached preview"),
            "accept snapshot missing cached latest_transcript: {snap}"
        );
    }
    let (tu1, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu1));
    check!(tu1.get("captured").and_then(Value::as_bool) == Some(true), "expected captured: {tu1}");

    // Already-owning Consumer calling accept or decline -> invalid_state (§6.2)
    try_fail!(ca.call_err(
        json!({ "op": "accept", "session": sid1 }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.call_err(
        json!({ "op": "decline", "session": sid1 }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.call_ok(json!({ "op": "cancel", "session": sid1 }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));

    // 3) Single offered Consumer declines -> replies {} and Provider gets target_updated(false, [])
    try_outcome!(env.focus_app(&app_a));
    let (ok2, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid2 = try_fail!(ok2.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(ca.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(ca.call_ok(json!({ "op": "decline", "session": sid2 }), SHORT_TIMEOUT));
    let (tu2, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu2));
    check!(
        tu2.get("captured").and_then(Value::as_bool) == Some(false),
        "expected target_updated(captured=false) after decline, got {tu2}"
    );
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid2 }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_offer_multi_connection_sibling(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let mut ca1 = try_fail!(app_a.connect());
    let mut ca2 = try_fail!(app_a.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca1, "org.test.sib", "Sib", &[]));
    try_fail!(consumer_hello(&mut ca2, "org.test.sib", "Sib", &[]));
    try_fail!(provider_hello(&mut p, "Sib Provider", &[]));
    try_outcome!(env.focus_app(&app_a));

    let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    let o1 = matches!(
        try_fail!(ca1.read_frame(Duration::from_millis(300))),
        ReadEvent::Frame(ref f) if f.get("event").and_then(Value::as_str) == Some("offer")
    );
    let o2 = matches!(
        try_fail!(ca2.read_frame(Duration::from_millis(300))),
        ReadEvent::Frame(ref f) if f.get("event").and_then(Value::as_str) == Some("offer")
    );
    check!(o1 || o2, "neither connection in focused App Instance received offer");

    if o1 && o2 {
        // Fan-out occurred: ca1 accepts -> ca2 MUST get ended(offer_expired)
        try_fail!(ca1.call_ok(json!({ "op": "accept", "session": sid }), SHORT_TIMEOUT));
        let (exp, _) = try_fail!(ca2.expect_event("ended", SHORT_TIMEOUT));
        check!(
            exp.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && exp.get("code").and_then(Value::as_str) == Some("offer_expired"),
            "sibling did not receive ended(offer_expired): {exp}"
        );
        try_fail!(ca2.call_err(
            json!({ "op": "accept", "session": sid }),
            "unknown_session",
            SHORT_TIMEOUT,
        ));
        try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
        try_fail!(ca1.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
        try_fail!(p.expect_event("ended", SHORT_TIMEOUT));

        // Second session: decline one sibling -> NO target_updated yet; decline second -> target_updated(false)
        let (ok2, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
        let sid2 = try_fail!(ok2.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
        try_fail!(ca1.expect_event("offer", SHORT_TIMEOUT));
        try_fail!(ca2.expect_event("offer", SHORT_TIMEOUT));

        try_fail!(ca1.call_ok(json!({ "op": "decline", "session": sid2 }), SHORT_TIMEOUT));
        try_fail!(p.expect_silence(Duration::from_millis(150)));
        try_fail!(ca2.call_ok(json!({ "op": "decline", "session": sid2 }), SHORT_TIMEOUT));
        let (tu, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
        check!(tu.get("captured").and_then(Value::as_bool) == Some(false), "expected uncaptured: {tu}");
        try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid2 }), SHORT_TIMEOUT));
    } else {
        // Broker narrowed offer to one connection (also compliant with MAY fan out)
        let winner = if o1 { &mut ca1 } else { &mut ca2 };
        try_fail!(winner.call_ok(json!({ "op": "decline", "session": sid }), SHORT_TIMEOUT));
        try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
        try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    }
    TestOutcome::Pass
}

fn test_offer_timeout(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let mut ca = try_fail!(app_a.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca, "org.test.oto", "OTO", &[]));
    try_fail!(provider_hello(&mut p, "OTO Provider", &[]));
    try_outcome!(env.focus_app(&app_a));

    let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(ca.expect_event("offer", SHORT_TIMEOUT));

    // Wait past OFFER_TIMEOUT (5 s)
    let (exp, _) = try_fail!(ca.expect_event("ended", Duration::from_millis(7500)));
    check!(
        exp.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && exp.get("code").and_then(Value::as_str) == Some("offer_expired"),
        "expected ended(offer_expired), got {exp}"
    );
    let (tu, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu));
    check!(tu.get("captured").and_then(Value::as_bool) == Some(false), "expected uncaptured: {tu}");
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));

    // Second check: OFFER_TIMEOUT while complete is buffered in Delivering -> ended(offer_expired) + finished(applied=false)
    let (ok2, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid2 = try_fail!(ok2.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(ca.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid2, "transcript": { "text": "expires" } }),
        SHORT_TIMEOUT,
    ));
    let (exp2, _) = try_fail!(ca.expect_event("ended", Duration::from_millis(7500)));
    check!(
        exp2.get("session").and_then(Value::as_str) == Some(sid2.as_str())
            && exp2.get("code").and_then(Value::as_str) == Some("offer_expired"),
        "expected ended(offer_expired) in buffered Delivering, got {exp2}"
    );
    let (fin2, _) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    check!(
        fin2.get("session").and_then(Value::as_str) == Some(sid2.as_str())
            && fin2.get("applied").and_then(Value::as_bool) == Some(false),
        "expected finished(applied=false) on OFFER_TIMEOUT in buffered Delivering, got {fin2}"
    );
    TestOutcome::Pass
}

fn test_offer_buffered_complete(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let mut ca = try_fail!(app_a.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut ca, "org.test.buf", "Buf", &["context"]));
    let pf = try_fail!(provider_hello(&mut p, "Buf Provider", &["context"]));
    try_outcome!(env.focus_app(&app_a));

    // Case 1: complete during pending_offers, then accept (with context!)
    let (ok1, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid1 = try_fail!(ok1.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(ca.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid1, "transcript": { "text": "quick note" } }),
        SHORT_TIMEOUT,
    ));

    let mut accept_cmd = json!({ "op": "accept", "session": sid1 });
    if has_feature(&cf, "context") {
        accept_cmd["context"] = json!({ "field_kind": "chat", "location": "#general" });
    }
    let accept_id = try_fail!(ca.send_cmd(accept_cmd));
    // Response (SessionSnapshot) MUST arrive strictly BEFORE `transcript` event (§3.5 & §6.2)!
    let f1 = try_fail!(ca.expect_frame(SHORT_TIMEOUT));
    let f2 = try_fail!(ca.expect_frame(SHORT_TIMEOUT));
    check!(
        f1.get("id").and_then(Value::as_u64) == Some(accept_id as u64) && f1.get("ok").is_some(),
        "accept reply MUST precede buffered transcript, got {f1}"
    );
    let snap = &f1["ok"];
    try_fail!(validate_session_snapshot(snap));
    check!(
        snap.pointer("/status/phase").and_then(Value::as_str) == Some("processing"),
        "buffered Delivering snapshot must report status.phase='processing', got {snap}"
    );
    check!(
        f2.get("event").and_then(Value::as_str) == Some("transcript")
            && f2.pointer("/transcript/text").and_then(Value::as_str) == Some("quick note"),
        "expected immediate transcript after accept snapshot, got {f2}"
    );

    // Provider target_updated MUST omit/null context because session is already in Delivering (§6.2)!
    let (tu1, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu1));
    if has_feature(&cf, "context") && has_feature(&pf, "context") {
        check!(
            is_absent_or_null(&tu1, "context"),
            "target_updated MUST omit context when accept occurs in Delivering, got {tu1}"
        );
    }
    try_fail!(ca.call_ok(
        json!({ "op": "ack", "session": sid1, "applied": true }),
        SHORT_TIMEOUT,
    ));
    let (fin1, _) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    check!(fin1.get("applied").and_then(Value::as_bool) == Some(true), "expected applied=true: {fin1}");

    // Case 2: complete during pending_offers, then decline -> terminates with finished(applied: false)
    let (ok2, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid2 = try_fail!(ok2.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(ca.expect_event("offer", SHORT_TIMEOUT));
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid2, "transcript": { "text": "declined note" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.call_ok(json!({ "op": "decline", "session": sid2 }), SHORT_TIMEOUT));
    let (fin2, skipped) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    check!(
        fin2.get("session").and_then(Value::as_str) == Some(sid2.as_str())
            && fin2.get("applied").and_then(Value::as_bool) == Some(false),
        "expected finished(applied=false) on decline in Delivering, got {fin2} (skipped: {skipped:?})"
    );
    TestOutcome::Pass
}

fn test_query_active_scoping(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &[]));
    try_fail!(consumer_hello(&mut cb, "org.test.b", "AppB", &[]));
    try_fail!(provider_hello(&mut p, "Query Provider", &[]));

    // 1) Unfocused -> not_focused (and does NOT spend budget)
    try_outcome!(env.unfocus());
    try_fail!(cb.call_err(json!({ "op": "query_active" }), "not_focused", SHORT_TIMEOUT));

    // 2) No session -> active: false
    try_outcome!(env.focus_app(&app_b));
    let (r, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(r.get("active").and_then(Value::as_bool) == Some(false), "no session -> false: {r}");

    // 3) External session in Starting -> active: false
    try_outcome!(env.focus_app(&app_a));
    let start_id = try_fail!(ca.send_cmd(json!({ "op": "start" })));
    let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    try_outcome!(env.focus_app(&app_b));
    let (r, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(r.get("active").and_then(Value::as_bool) == Some(false), "Starting -> false: {r}");

    // Complete Starting -> Capturing
    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.read_reply(start_id, SHORT_TIMEOUT));

    // 4) Own App Instance capturing -> active: false
    try_outcome!(env.focus_app(&app_a));
    let (r, _) = try_fail!(ca.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(r.get("active").and_then(Value::as_bool) == Some(false), "own app -> false: {r}");

    // 5) External App Instance capturing (target!=null, pending_offers empty) -> active: true!
    try_outcome!(env.focus_app(&app_b));
    let (r, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(r.get("active").and_then(Value::as_bool) == Some(true), "external Capturing -> true: {r}");

    // 6) Move to Processing -> active: false
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": sid, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.expect_event("status", SHORT_TIMEOUT));
    let _ = cb.expect_event("active_cleared", SHORT_TIMEOUT);
    try_outcome!(env.unfocus());
    try_outcome!(env.focus_app(&app_b));
    let (r, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(r.get("active").and_then(Value::as_bool) == Some(false), "Processing -> false: {r}");

    // 7) Move to Delivering -> active: false
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "done" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.expect_event("transcript", SHORT_TIMEOUT));
    try_outcome!(env.unfocus());
    try_outcome!(env.focus_app(&app_b));
    let (r, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(r.get("active").and_then(Value::as_bool) == Some(false), "Delivering -> false: {r}");
    try_fail!(ca.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("finished", SHORT_TIMEOUT));

    // 8) Pending offers non-empty -> active: false; then declined (uncaptured) -> active: false
    try_outcome!(env.focus_app(&app_a));
    let (ok, _) = try_fail!(p.call_ok(json!({ "op": "begin" }), SHORT_TIMEOUT));
    let sid2 = try_fail!(ok.get("session").and_then(Value::as_str).ok_or("no session")).to_string();
    try_fail!(ca.expect_event("offer", SHORT_TIMEOUT));
    try_outcome!(env.focus_app(&app_b));
    let (r, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(r.get("active").and_then(Value::as_bool) == Some(false), "pending_offers -> false: {r}");

    try_fail!(ca.call_ok(json!({ "op": "decline", "session": sid2 }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_outcome!(env.unfocus());
    try_outcome!(env.focus_app(&app_b));
    let (r, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(r.get("active").and_then(Value::as_bool) == Some(false), "uncaptured -> false: {r}");

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid2 }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_query_active_budget(env: &mut TestEnv) -> TestOutcome {
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut cb1 = try_fail!(app_b.connect());
    let mut cb2 = try_fail!(app_b.connect());
    try_fail!(consumer_hello(&mut cb1, "org.test.b", "AppB", &[]));
    try_fail!(consumer_hello(&mut cb2, "org.test.b", "AppB", &[]));

    try_outcome!(env.focus_app(&app_b));
    // 1st query succeeds
    try_fail!(cb1.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    // 2nd query on same conn -> query_unavailable
    try_fail!(cb1.call_err(json!({ "op": "query_active" }), "query_unavailable", SHORT_TIMEOUT));
    // Sibling conn in same App Instance -> ALSO query_unavailable (shared budget!)
    try_fail!(cb2.call_err(json!({ "op": "query_active" }), "query_unavailable", SHORT_TIMEOUT));

    // Internal window switch (if hook supports it) MUST NOT reset budget
    if let Ok(()) = env.refocus_internal(&app_b) {
        try_fail!(cb1.call_err(
            json!({ "op": "query_active" }),
            "query_unavailable",
            SHORT_TIMEOUT,
        ));
    }

    // Genuine focus loss and re-acquisition resets budget
    try_outcome!(env.unfocus());
    try_outcome!(env.focus_app(&app_b));
    try_fail!(cb2.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_query_active_window_timeout(env: &mut TestEnv) -> TestOutcome {
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut cb = try_fail!(app_b.connect());
    try_fail!(consumer_hello(&mut cb, "org.test.b", "AppB", &[]));

    try_outcome!(env.focus_app(&app_b));
    // Wait past FOCUS_QUERY_WINDOW (2 s)
    thread::sleep(Duration::from_millis(2400));
    try_fail!(cb.call_err(
        json!({ "op": "query_active" }),
        "query_unavailable",
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_active_cleared_lifecycle(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &[]));
    try_fail!(consumer_hello(&mut cb, "org.test.b", "AppB", &[]));
    try_fail!(provider_hello(&mut p, "Cleared Provider", &[]));

    // 1) Leaves Capturing via status(processing) -> active_cleared once
    try_outcome!(env.focus_app(&app_a));
    let (s1, _, _) = try_fail!(start_captured_session(&mut ca, &mut p, None));
    try_outcome!(env.focus_app(&app_b));
    let (q1, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(
        q1.get("active").and_then(Value::as_bool) == Some(true)
            && q1.as_object().is_some_and(|m| m.len() == 1),
        "query_active reply must contain only 'active': true (RFC §4.3), got {q1}"
    );

    try_fail!(p.call_ok(
        json!({ "op": "status", "session": s1, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    let (ac1, _) = try_fail!(cb.expect_event("active_cleared", SHORT_TIMEOUT));
    check!(ac1.as_object().is_some_and(|m| m.len() == 1), "active_cleared must be parameterless: {ac1}");
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": s1 }), SHORT_TIMEOUT));
    try_fail!(ca.expect_event("ended", SHORT_TIMEOUT));
    // Must not fire a second time on cancel!
    try_fail!(cb.expect_silence(Duration::from_millis(120)));

    // 2) Focus loss cancels active_cleared silently
    try_outcome!(env.focus_app(&app_a));
    let (s2, _, _) = try_fail!(start_captured_session(&mut ca, &mut p, None));
    try_outcome!(env.focus_app(&app_b));
    let (q2, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(q2.get("active").and_then(Value::as_bool) == Some(true), "expected true: {q2}");

    try_outcome!(env.unfocus());
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": s2 }), SHORT_TIMEOUT));
    try_fail!(ca.expect_event("ended", SHORT_TIMEOUT));
    try_fail!(cb.expect_silence(Duration::from_millis(150)));

    // 3) Winning claimer NEVER receives active_cleared
    try_outcome!(env.focus_app(&app_a));
    let (s3, _, _) = try_fail!(start_captured_session(&mut ca, &mut p, None));
    try_outcome!(env.focus_app(&app_b));
    let (q3, _) = try_fail!(cb.call_ok(json!({ "op": "query_active" }), SHORT_TIMEOUT));
    check!(q3.get("active").and_then(Value::as_bool) == Some(true), "expected true: {q3}");

    let (_, evs) = try_fail!(cb.call_ok(json!({ "op": "claim" }), SHORT_TIMEOUT));
    check!(
        !evs.iter().any(|e| e.get("event").and_then(Value::as_str) == Some("active_cleared")),
        "winning claimer must NOT receive active_cleared: {evs:?}"
    );
    try_fail!(cb.expect_silence(Duration::from_millis(150)));
    try_fail!(ca.expect_event("ended", SHORT_TIMEOUT));
    try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(cb.call_ok(json!({ "op": "cancel", "session": s3 }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_claim_transfer_semantics(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    let cfa = try_fail!(consumer_hello(
        &mut ca,
        "org.test.a",
        "AppA",
        &["live_transcript", "end_intent", "context"]
    ));
    let cfb = try_fail!(consumer_hello(
        &mut cb,
        "org.test.secret_claimer",
        "Secret Claimer Name",
        &["live_transcript", "context"]
    ));
    let pf = try_fail!(provider_hello(
        &mut p,
        "Claim Provider",
        &["live_transcript", "end_intent", "context"]
    ));

    try_outcome!(env.focus_app(&app_a));
    let ctx_a = if has_feature(&cfa, "context") {
        Some(json!({ "field_kind": "email", "before_cursor": "Dear Alice," }))
    } else {
        None
    };
    let (sid, _, _) = try_fail!(start_captured_session(&mut ca, &mut p, ctx_a));

    if has_feature(&pf, "live_transcript") {
        try_fail!(p.call_ok(
            json!({
                "op": "live_transcript", "session": sid,
                "transcript": { "revision": 1, "stable": "in progress ", "tentative": "text" }
            }),
            SHORT_TIMEOUT,
        ));
        if has_feature(&cfa, "live_transcript") {
            try_fail!(ca.expect_event("live_transcript", SHORT_TIMEOUT));
        }
    }

    // Put a pending_end on App A
    let pending_end_id = if has_feature(&cfa, "end_intent") && has_feature(&pf, "end_intent") {
        let eid = try_fail!(ca.send_cmd(json!({ "op": "end", "session": sid })));
        try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
        Some(eid)
    } else {
        None
    };

    // Focus App B and claim WITHOUT context -> must clear prior ctx_a in target_updated!
    try_outcome!(env.focus_app(&app_b));
    let (snap, _) = try_fail!(cb.call_ok(json!({ "op": "claim" }), SHORT_TIMEOUT));
    try_fail!(validate_session_snapshot(&snap));
    check!(snap.get("session").and_then(Value::as_str) == Some(sid.as_str()), "wrong session: {snap}");
    if has_feature(&cfb, "live_transcript") && has_feature(&pf, "live_transcript") {
        check!(
            snap.pointer("/latest_transcript/stable").and_then(Value::as_str)
                == Some("in progress "),
            "claim snapshot missing latest_transcript: {snap}"
        );
    }

    // Verify App A's pending_end gets invalid_state and App A gets anonymous ended(transferred)
    let mut ended_a = None;
    if let Some(eid) = pending_end_id {
        let (rep, evs) = try_fail!(ca.read_reply(eid, SHORT_TIMEOUT));
        check!(
            rep.pointer("/error/code").and_then(Value::as_str) == Some("invalid_state"),
            "claim MUST reject prior pending_end with invalid_state, got {rep}"
        );
        ended_a = evs
            .into_iter()
            .find(|e| e.get("event").and_then(Value::as_str) == Some("ended"));
    }
    let ended_a = match ended_a {
        Some(e) => e,
        None => try_fail!(ca.expect_event("ended", SHORT_TIMEOUT)).0,
    };
    check!(
        ended_a.get("code").and_then(Value::as_str) == Some("transferred"),
        "prior owner must get ended(transferred), got {ended_a}"
    );
    let ended_str = ended_a.to_string();
    check!(
        !ended_str.contains("secret_claimer") && !ended_str.contains("Secret Claimer"),
        "ended(transferred) leaked claimer identity: {ended_a}"
    );

    // Provider target_updated has captured: true and context omitted/null
    let (tu, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(validate_target_binding(&tu));
    check!(
        tu.get("captured").and_then(Value::as_bool) == Some(true)
            && is_absent_or_null(&tu, "context"),
        "claim without context must clear prior context on target_updated: {tu}"
    );

    // Prior owner A now gets unknown_session
    try_fail!(ca.call_err(
        json!({ "op": "cancel", "session": sid }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));

    // Complete routes to B only
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "for B" } }),
        SHORT_TIMEOUT,
    ));
    let (tr, _) = try_fail!(cb.expect_event("transcript", SHORT_TIMEOUT));
    check!(tr.pointer("/transcript/text").and_then(Value::as_str) == Some("for B"), "wrong tr: {tr}");
    try_fail!(ca.expect_silence(Duration::from_millis(100)));
    try_fail!(cb.call_ok(json!({ "op": "ack", "session": sid, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("finished", SHORT_TIMEOUT));

    // Also verify claim WITH context forwards new context to Provider
    if has_feature(&cfb, "context") && has_feature(&pf, "context") {
        try_outcome!(env.focus_app(&app_a));
        let (sid2, _, _) = try_fail!(start_captured_session(&mut ca, &mut p, None));
        try_outcome!(env.focus_app(&app_b));
        try_fail!(cb.call_ok(
            json!({ "op": "claim", "context": { "field_kind": "terminal", "location": "zsh" } }),
            SHORT_TIMEOUT,
        ));
        let (tu2, _) = try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
        check!(
            tu2.pointer("/context/field_kind").and_then(Value::as_str) == Some("terminal")
                && tu2.pointer("/context/location").and_then(Value::as_str) == Some("zsh"),
            "claim with context did not forward new context: {tu2}"
        );
        try_fail!(ca.expect_event("ended", SHORT_TIMEOUT));
        try_fail!(cb.call_ok(json!({ "op": "cancel", "session": sid2 }), SHORT_TIMEOUT));
    }
    TestOutcome::Pass
}

fn test_claim_antiprobing(env: &mut TestEnv) -> TestOutcome {
    let app_a = try_fail!(env.spawn_consumer_app("app_a"));
    let app_b = try_fail!(env.spawn_consumer_app("app_b"));
    let mut ca = try_fail!(app_a.connect());
    let mut cb1 = try_fail!(app_b.connect());
    let mut cb2 = try_fail!(app_b.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut ca, "org.test.a", "AppA", &[]));
    // cb1 deliberately lacks "context" feature to test unsupported_feature pre-check
    try_fail!(consumer_hello(&mut cb1, "org.test.b", "AppB", &[]));
    try_fail!(consumer_hello(&mut cb2, "org.test.b", "AppB", &[]));
    try_fail!(provider_hello(&mut p, "Probe Provider", &[]));

    // 1) Unfocused claim -> not_focused (probe untouched)
    try_outcome!(env.unfocus());
    try_fail!(cb1.call_err(json!({ "op": "claim" }), "not_focused", SHORT_TIMEOUT));

    // Put App A into Starting (not yet claimable!)
    try_outcome!(env.focus_app(&app_a));
    let start_id = try_fail!(ca.send_cmd(json!({ "op": "start" })));
    let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("no session")).to_string();

    // Focus App B while A is in Starting
    try_outcome!(env.focus_app(&app_b));

    // 2) Pre-check failure (unsupported_feature) MUST NOT spend failed-claim probe
    try_fail!(cb1.call_err(
        json!({ "op": "claim", "context": { "field_kind": "chat" } }),
        "unsupported_feature",
        SHORT_TIMEOUT,
    ));

    // 3) Genuine failed claim probe while A is in Starting -> claim_unavailable (SPENDS probe!)
    try_fail!(cb1.call_err(json!({ "op": "claim" }), "claim_unavailable", SHORT_TIMEOUT));

    // Now A finishes Starting and enters Capturing (genuinely claimable!)
    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    try_fail!(ca.read_reply(start_id, SHORT_TIMEOUT));

    // 4) Because B already spent its 1 failed-claim probe in this focus stay, BOTH cb1 and sibling cb2
    // MUST STILL fail unconditionally with claim_unavailable!
    try_fail!(cb1.call_err(json!({ "op": "claim" }), "claim_unavailable", SHORT_TIMEOUT));
    try_fail!(cb2.call_err(json!({ "op": "claim" }), "claim_unavailable", SHORT_TIMEOUT));

    // 5) Genuine refocus resets probe budget -> claim now succeeds!
    try_outcome!(env.unfocus());
    try_outcome!(env.focus_app(&app_b));
    try_fail!(cb1.call_ok(json!({ "op": "claim" }), SHORT_TIMEOUT));
    try_fail!(ca.expect_event("ended", SHORT_TIMEOUT));
    try_fail!(p.expect_event("target_updated", SHORT_TIMEOUT));
    try_fail!(cb1.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_end_intent_semantics(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.end", "End", &["end_intent"]));
    let pf = try_fail!(provider_hello(&mut p, "End Provider", &["end_intent"]));
    if !has_feature(&cf, "end_intent") || !has_feature(&pf, "end_intent") {
        return TestOutcome::Skip("Broker did not negotiate end_intent".into());
    }
    try_outcome!(env.focus_app(&app));

    // 1) Rejection + concurrent end error + retry accepted
    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    let end1 = try_fail!(c.send_cmd(json!({ "op": "end", "session": sid })));
    let (er1, _) = try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    let rid1 = try_fail!(er1.get("request_id").and_then(Value::as_u64).ok_or("no request_id"));
    check!(rid1 == 1, "first request_id should be 1, got {rid1}");

    // Second concurrent end while pending -> invalid_state
    try_fail!(c.call_err(
        json!({ "op": "end", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));

    // Provider rejects with user_continuing
    try_fail!(p.call_ok(
        json!({
            "op": "resolve_end", "session": sid, "request_id": rid1,
            "accepted": false, "code": "user_continuing", "message": "PTT held"
        }),
        SHORT_TIMEOUT,
    ));
    let (rep1, _) = try_fail!(c.read_reply(end1, SHORT_TIMEOUT));
    check!(
        rep1.pointer("/ok/accepted").and_then(Value::as_bool) == Some(false)
            && rep1.pointer("/ok/code").and_then(Value::as_str) == Some("user_continuing")
            && rep1.pointer("/ok/message").and_then(Value::as_str) == Some("PTT held"),
        "unexpected rejected EndReply: {rep1}"
    );

    // Still Capturing (and NOT stalled) -> second end gets request_id 2 -> resolve_end(accepted: true)
    // §6.4: transitions phase and status.phase to "processing" and replies {accepted: true}
    // WITHOUT emitting a separate status event when stalled was already false.
    let end2 = try_fail!(c.send_cmd(json!({ "op": "end", "session": sid })));
    let (er2, _) = try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    let rid2 = try_fail!(er2.get("request_id").and_then(Value::as_u64).ok_or("no request_id"));
    check!(rid2 == 2, "second request_id should be 2, got {rid2}");
    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": sid, "request_id": rid2, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (rep2, evs2) = try_fail!(c.read_reply(end2, SHORT_TIMEOUT));
    check!(
        evs2.is_empty(),
        "resolve_end(accepted:true) while not stalled must NOT emit status before reply, got {evs2:?}"
    );
    check!(
        rep2.pointer("/ok/accepted").and_then(Value::as_bool) == Some(true),
        "expected accepted:true, got {rep2}"
    );
    try_fail!(c.expect_silence(Duration::from_millis(150)));
    // Confirm transition to Processing: further end -> invalid_state; backward phase -> invalid_argument
    try_fail!(c.call_err(
        json!({ "op": "end", "session": sid }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "status", "session": sid, "status": { "phase": "capturing", "state": "ok" } }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(c.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));

    // 2) Auto-accept on status(phase: "processing") BEFORE forwarding status!
    let (s2, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    let end_s2 = try_fail!(c.send_cmd(json!({ "op": "end", "session": s2 })));
    try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    try_fail!(p.call_ok(
        json!({ "op": "status", "session": s2, "status": { "phase": "processing", "state": "ok" } }),
        SHORT_TIMEOUT,
    ));
    let f1 = try_fail!(c.expect_frame(SHORT_TIMEOUT));
    let f2 = try_fail!(c.expect_frame(SHORT_TIMEOUT));
    check!(
        f1.get("id").and_then(Value::as_u64) == Some(end_s2 as u64)
            && f1.pointer("/ok/accepted").and_then(Value::as_bool) == Some(true)
            && f2.get("event").and_then(Value::as_str) == Some("status"),
        "EndReply(accepted=true) MUST precede status(processing), got {f1} then {f2}"
    );
    try_fail!(c.call_ok(json!({ "op": "cancel", "session": s2 }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));

    // 3) Auto-accept on complete BEFORE forwarding transcript!
    let (s3, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    let end_s3 = try_fail!(c.send_cmd(json!({ "op": "end", "session": s3 })));
    try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": s3, "transcript": { "text": "auto" } }),
        SHORT_TIMEOUT,
    ));
    let first = try_fail!(c.expect_frame(SHORT_TIMEOUT));
    check!(
        first.get("id").and_then(Value::as_u64) == Some(end_s3 as u64)
            && first.pointer("/ok/accepted").and_then(Value::as_bool) == Some(true),
        "EndReply(accepted=true) MUST precede transcript on complete auto-accept, got {first}"
    );
    try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    try_fail!(c.call_ok(json!({ "op": "ack", "session": s3, "applied": true }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("finished", SHORT_TIMEOUT));

    // 4) Cancel while end pending -> pending end gets invalid_state
    let (s4, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    let end_s4 = try_fail!(c.send_cmd(json!({ "op": "end", "session": s4 })));
    try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": s4 }), SHORT_TIMEOUT));
    let (rep4, evs4) = try_fail!(c.read_reply(end_s4, SHORT_TIMEOUT));
    check!(
        rep4.pointer("/error/code").and_then(Value::as_str) == Some("invalid_state"),
        "expected invalid_state on pending end when cancelled, got {rep4}"
    );
    if !evs4.iter().any(|e| e.get("event").and_then(Value::as_str) == Some("ended")) {
        try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    }
    TestOutcome::Pass
}

fn test_end_intent_timeout_and_stalled(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.eto", "ETO", &["end_intent"]));
    let pf = try_fail!(provider_hello(&mut p, "ETO Provider", &["end_intent"]));
    if !has_feature(&cf, "end_intent") || !has_feature(&pf, "end_intent") {
        return TestOutcome::Skip("Broker did not negotiate end_intent".into());
    }
    try_outcome!(env.focus_app(&app));
    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // Let session become stalled (1 s) — RFC §6.4 says `end` is permitted while stalled == true!
    let (st, _) = try_fail!(c.expect_event("status", Duration::from_secs(3)));
    check!(
        st.pointer("/status/stalled").and_then(Value::as_bool) == Some(true),
        "expected stalled=true: {st}"
    );

    let end_id = try_fail!(c.send_cmd(json!({ "op": "end", "session": sid })));
    let (er, _) = try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    let rid = try_fail!(er.get("request_id").and_then(Value::as_u64).ok_or("no request_id"));

    // Provider ignores end_requested past END_INTENT_TIMEOUT (5 s)
    let (rep, _) = try_fail!(c.read_reply(end_id, Duration::from_millis(7500)));
    check!(
        rep.pointer("/ok/accepted").and_then(Value::as_bool) == Some(false)
            && rep.pointer("/ok/code").and_then(Value::as_str) == Some("timeout"),
        "expected EndReply(accepted=false, code=timeout), got {rep}"
    );

    // Session stays in Capturing -> stale resolve_end(accepted: true) MUST fail invalid_state (§7.4)!
    try_fail!(p.call_err(
        json!({ "op": "resolve_end", "session": sid, "request_id": rid, "accepted": true }),
        "invalid_state",
        SHORT_TIMEOUT,
    ));
    // Stale resolve_end(accepted: false) -> no-op {}
    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": sid, "request_id": rid, "accepted": false }),
        SHORT_TIMEOUT,
    ));

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));

    // Second check (§5.4.3 & §6.4): resolve_end(accepted: true) while stalled == true MUST emit
    // status(stalled: false) BEFORE { "accepted": true }, emit no second status event after it,
    // and transition both phase and status.phase to "processing".
    let (sid2, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    let (st2, _) = try_fail!(c.expect_event("status", Duration::from_secs(3)));
    check!(
        st2.pointer("/status/stalled").and_then(Value::as_bool) == Some(true),
        "expected stalled=true on sid2: {st2}"
    );
    let end_id2 = try_fail!(c.send_cmd(json!({ "op": "end", "session": sid2 })));
    let (er2, _) = try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    let rid2 = try_fail!(er2.get("request_id").and_then(Value::as_u64).ok_or("no request_id"));

    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": sid2, "request_id": rid2, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let f1 = try_fail!(c.expect_frame(SHORT_TIMEOUT));
    let f2 = try_fail!(c.expect_frame(SHORT_TIMEOUT));
    check!(
        f1.get("event").and_then(Value::as_str) == Some("status")
            && f1.pointer("/status/stalled").and_then(Value::as_bool) == Some(false),
        "resolve_end(accepted:true) while stalled MUST emit status(stalled:false) BEFORE reply, got {f1} then {f2}"
    );
    try_fail!(validate_session_status(&f1["status"]));
    check!(
        f2.get("id").and_then(Value::as_u64) == Some(end_id2 as u64)
            && f2.pointer("/ok/accepted").and_then(Value::as_bool) == Some(true),
        "expected EndReply(accepted:true) immediately after stall-clearing status, got {f2}"
    );
    try_fail!(c.expect_silence(Duration::from_millis(150)));
    // Wait for next STALL_TIMEOUT (1 s) in Processing to verify status.phase == "processing".
    let (st_proc, _) = try_fail!(c.expect_event("status", Duration::from_secs(3)));
    check!(
        st_proc.pointer("/status/phase").and_then(Value::as_str) == Some("processing")
            && st_proc.pointer("/status/stalled").and_then(Value::as_bool) == Some(true),
        "resolve_end(accepted:true) must update status.phase to 'processing', got {st_proc}"
    );
    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid2 }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_ack_and_cancel(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.ack", "Ack", &[]));
    try_fail!(provider_hello(&mut p, "Ack Provider", &[]));
    try_outcome!(env.focus_app(&app));

    // ack(applied: false, message)
    let (s1, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": s1, "transcript": { "text": "hello" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    try_fail!(c.call_ok(
        json!({ "op": "ack", "session": s1, "applied": false, "message": "read-only field" }),
        SHORT_TIMEOUT,
    ));
    let (fin, _) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    check!(
        fin.get("applied").and_then(Value::as_bool) == Some(false)
            && fin.get("message").and_then(Value::as_str) == Some("read-only field"),
        "finished did not propagate applied=false/message: {fin}"
    );

    // cancel without code -> defaults to "user_cancelled"
    let (s2, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    try_fail!(c.call_ok(json!({ "op": "cancel", "session": s2 }), SHORT_TIMEOUT));
    let (ended, _) = try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
    check!(
        ended.get("code").and_then(Value::as_str) == Some("user_cancelled"),
        "default cancel code must be 'user_cancelled', got {ended}"
    );
    TestOutcome::Pass
}

fn test_delivery_timeout(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    try_fail!(consumer_hello(&mut c, "org.test.dt", "DT", &[]));
    try_fail!(provider_hello(&mut p, "DT Provider", &[]));
    try_outcome!(env.focus_app(&app));

    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "no ack" } }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));

    // Wait past DELIVERY_TIMEOUT (10 s)
    let (ended, _) = try_fail!(c.expect_event("ended", Duration::from_secs(13)));
    check!(
        ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && ended.get("code").and_then(Value::as_str) == Some("timeout"),
        "expected Consumer ended(timeout) on DELIVERY_TIMEOUT, got {ended}"
    );
    let (fin, _) = try_fail!(p.expect_event("finished", SHORT_TIMEOUT));
    check!(
        fin.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && fin.get("applied").and_then(Value::as_bool) == Some(false),
        "expected Provider finished(applied=false) on DELIVERY_TIMEOUT, got {fin}"
    );
    TestOutcome::Pass
}

fn test_policy_enforcement(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.pol", "Pol", &["end_intent"]));
    let pf = try_fail!(provider_hello(&mut p, "Pol Provider", &["end_intent"]));
    try_outcome!(env.focus_app(&app));

    try_outcome!(env.policy(&["deny_op", "consumer", "start"]));
    try_fail!(c.call_err(json!({ "op": "start" }), "not_authorized", SHORT_TIMEOUT));

    try_outcome!(env.policy(&["reset"]));
    try_outcome!(env.policy(&["deny_op", "consumer", "query_active"]));
    try_fail!(c.call_err(
        json!({ "op": "query_active" }),
        "not_authorized",
        SHORT_TIMEOUT,
    ));

    try_outcome!(env.policy(&["reset"]));
    try_outcome!(env.policy(&["deny_op", "consumer", "claim"]));
    try_fail!(c.call_err(json!({ "op": "claim" }), "not_authorized", SHORT_TIMEOUT));

    try_outcome!(env.policy(&["reset"]));
    if has_feature(&cf, "end_intent") && has_feature(&pf, "end_intent") {
        if let Ok(()) = env.policy(&["deny_end_policy"]) {
            let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));
            let (ok, _) = try_fail!(c.call_ok(json!({ "op": "end", "session": sid }), SHORT_TIMEOUT));
            check!(
                ok.get("accepted").and_then(Value::as_bool) == Some(false)
                    && ok.get("code").and_then(Value::as_str) == Some("policy"),
                "expected policy rejection on end, got {ok}"
            );
            try_fail!(c.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
        }
    }
    TestOutcome::Pass
}
