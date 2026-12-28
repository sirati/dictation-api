use dictation_broker::core::{
    AppInstanceId, AppSecurityRule, BrokerPolicy, Core, CoreAction, PeerIdentity,
    ProviderSecurityRule,
};
use dictation_protocol::{
    constants::{
        CORE_FEATURES, DELIVERY_TIMEOUT, END_INTENT_TIMEOUT, FEATURE_CONTEXT, FEATURE_END_INTENT,
        FEATURE_LIVE_TRANSCRIPT, FEATURE_LIVE_TRANSCRIPT_EDIT, FEATURE_VISUALIZATION,
        FOCUS_QUERY_WINDOW, HELLO_TIMEOUT, MAX_CONTEXT_ITEMS, MAX_CONTEXT_TOTAL_BYTES,
        OFFER_TIMEOUT, PROVIDER_TIMEOUT, STALL_TIMEOUT, START_TIMEOUT, end_reject_codes,
        ended_codes, error_codes, start_reasons, status_codes, status_states,
    },
    consumer::{ConsumerEvent, SessionSnapshot},
    provider::{ProviderEvent, ProviderRole},
    types::{Role, SessionPhase},
    wire::{RawCommand, parse_raw_command},
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

fn raw(val: Value) -> RawCommand {
    let bytes = serde_json::to_vec(&val).unwrap();
    parse_raw_command(&bytes).unwrap()
}

fn all_features() -> Vec<&'static str> {
    CORE_FEATURES.to_vec()
}

fn connect_consumer(core: &mut Core, conn: &str, pid: u32, features: &[&str], now: Instant) {
    core.connect(conn.into(), Role::Consumer, PeerIdentity::from_pid(pid), now);
    core.handle_raw_command(
        conn,
        raw(json!({
            "id": 1,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "application": { "id": format!("org.test.{conn}"), "name": format!("App {conn}") },
            "features": features,
        })),
        now,
    );
    let actions = core.drain_actions();
    assert!(
        matches!(actions.as_slice(), [CoreAction::ReplyOk { conn: c, id: 1, .. }] if c == conn),
        "consumer hello failed: {actions:?}"
    );
}

fn connect_provider(core: &mut Core, conn: &str, pid: u32, features: &[&str], now: Instant) {
    core.connect(conn.into(), Role::Provider, PeerIdentity::from_pid(pid), now);
    core.handle_raw_command(
        conn,
        raw(json!({
            "id": 1,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "name": format!("Provider {conn}"),
            "features": features,
        })),
        now,
    );
    let actions = core.drain_actions();
    assert!(
        matches!(actions.as_slice(), [CoreAction::ReplyOk { conn: c, id: 1, .. }] if c == conn),
        "provider hello failed: {actions:?}"
    );
}

fn connect_processor(
    core: &mut Core,
    conn: &str,
    pid: u32,
    features: &[&str],
    now: Instant,
) -> Value {
    core.connect(conn.into(), Role::Provider, PeerIdentity::from_pid(pid), now);
    core.handle_raw_command(
        conn,
        raw(json!({
            "id": 1,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "name": format!("Processor {conn}"),
            "role": "processor",
            "features": features,
        })),
        now,
    );
    let actions = core.drain_actions();
    match actions.as_slice() {
        [CoreAction::ReplyOk { conn: c, id: 1, ok }] if c == conn => ok.clone(),
        other => panic!("processor hello failed: {other:?}"),
    }
}

fn start_captured(
    core: &mut Core,
    consumer: &str,
    consumer_pid: u32,
    provider: &str,
    cmd_id: u32,
    now: Instant,
) -> (String, SessionSnapshot) {
    core.observe_activation(
        core.instance_for_pid(consumer_pid),
        format!("win-{consumer_pid}"),
        now,
    );
    core.handle_raw_command(consumer, raw(json!({ "id": cmd_id, "op": "start" })), now);
    let actions = core.drain_actions();
    let sid = match actions.as_slice() {
        [
            CoreAction::ProviderEvent {
                conn,
                event: ProviderEvent::StartSession { session, captured: true, .. },
            },
        ] if conn == provider => session.clone(),
        other => panic!("expected start_session, got {other:?}"),
    };
    core.handle_raw_command(
        provider,
        raw(json!({ "id": cmd_id + 100, "op": "start_result", "session": sid, "accepted": true })),
        now,
    );
    let actions = core.drain_actions();
    let snap = actions
        .iter()
        .find_map(|a| match a {
            CoreAction::ReplyOk { conn, id, ok } if conn == consumer && *id == cmd_id => {
                Some(serde_json::from_value::<SessionSnapshot>(ok.clone()).unwrap())
            }
            _ => None,
        })
        .expect("consumer start SessionSnapshot");
    (sid, snap)
}

#[test]
fn hello_handshake_versioning_limits_and_timeout() {
    let t0 = Instant::now();
    let mut core = Core::new();

    // 1. Pre-hello non-hello command -> not_authorized; HELLO_TIMEOUT closes connection.
    core.connect("c1".into(), Role::Consumer, PeerIdentity::from_pid(10), t0);
    assert_eq!(core.next_deadline(), Some(t0 + HELLO_TIMEOUT));

    core.handle_raw_command("c1", raw(json!({ "id": 1, "op": "query_active" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 1, error, .. }] if error.code == error_codes::NOT_AUTHORIZED
    ));

    // Missing / non-UInt32 major -> invalid_argument, stays open.
    core.handle_raw_command(
        "c1",
        raw(json!({ "id": 2, "op": "hello", "major": "0", "minor": 1 })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 2, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // features: null -> invalid_argument, stays open.
    core.handle_raw_command(
        "c1",
        raw(json!({
            "id": 3,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "application": { "id": "a", "name": "A" },
            "features": null
        })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 3, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // Expire HELLO_TIMEOUT -> closes connection and clears deadline.
    core.expire_at(t0 + HELLO_TIMEOUT);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::CloseConnection { conn, reason: None }] if conn == "c1"
    ));
    assert_eq!(core.next_deadline(), None);

    // 2. major != 0 inspected BEFORE 0.1 schema -> unsupported_version + close.
    core.connect("c2".into(), Role::Consumer, PeerIdentity::from_pid(11), t0);
    core.handle_raw_command(
        "c2",
        raw(json!({ "id": 1, "op": "hello", "major": 1, "minor": 0 })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [
            CoreAction::ReplyError { id: 1, error, .. },
            CoreAction::CloseConnection { conn, reason: None },
        ] if conn == "c2" && error.code == error_codes::UNSUPPORTED_VERSION
    ));

    // 3. Valid hello negotiates min(1, peer_minor), filters unknown extensions,
    // rejects duplicate hello BEFORE inspecting major, and returns unsupported_operation on unknown op.
    core.policy_set_max_conns(1);
    core.connect("c3".into(), Role::Consumer, PeerIdentity::from_pid(12), t0);
    core.handle_raw_command(
        "c3",
        raw(json!({
            "id": 1,
            "op": "hello",
            "major": 0,
            "minor": 99,
            "application": { "id": "a", "name": "A" },
            "features": ["context", "org.example.unknown@1"]
        })),
        t0,
    );
    let actions = core.drain_actions();
    match actions.as_slice() {
        [CoreAction::ReplyOk { ok, .. }] => {
            assert_eq!(ok["major"], 0);
            assert_eq!(ok["minor"], 1);
            assert_eq!(ok["features"], json!(["context"]));
        }
        other => panic!("unexpected hello reply: {other:?}"),
    }
    assert_eq!(core.next_deadline(), None);

    // Duplicate hello with major=2 MUST return invalid_state (NOT unsupported_version) and stay open.
    core.handle_raw_command(
        "c3",
        raw(json!({ "id": 2, "op": "hello", "major": 2 })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 2, error, .. }] if error.code == error_codes::INVALID_STATE
    ));

    // Unknown op after hello -> unsupported_operation.
    core.handle_raw_command("c3", raw(json!({ "id": 3, "op": "future_op" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 3, error, .. }] if error.code == error_codes::UNSUPPORTED_OPERATION
    ));

    // 4. Connection limit exceeded on hello -> limit_exceeded + close.
    core.connect("c4".into(), Role::Consumer, PeerIdentity::from_pid(13), t0);
    core.handle_raw_command(
        "c4",
        raw(json!({
            "id": 1,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "application": { "id": "b", "name": "B" }
        })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [
            CoreAction::ReplyError { id: 1, error, .. },
            CoreAction::CloseConnection { conn, reason: None },
        ] if conn == "c4" && error.code == error_codes::LIMIT_EXCEEDED
    ));
}

#[test]
fn focus_budgets_query_active_claim_and_context_purge() {
    let t0 = Instant::now();
    let mut core = Core::new();
    connect_provider(&mut core, "p", 100, &all_features(), t0);
    connect_consumer(&mut core, "ca", 200, &all_features(), t0);
    connect_consumer(&mut core, "cb1", 300, &all_features(), t0);
    connect_consumer(&mut core, "cb2", 301, &all_features(), t0);
    core.group_pids("app-b".into(), &[300, 301]);

    // Unfocused query_active -> not_focused without spending budget.
    core.handle_raw_command("cb1", raw(json!({ "id": 2, "op": "query_active" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { error, .. }] if error.code == error_codes::NOT_FOCUSED
    ));

    // Start session in App A and add live transcript + pending_end.
    let (sid, _) = start_captured(&mut core, "ca", 200, "p", 2, t0);
    core.handle_raw_command(
        "p",
        raw(json!({
            "id": 10,
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 1, "stable": "hello ", "tentative": "world" }
        })),
        t0,
    );
    core.drain_actions();

    core.handle_raw_command("ca", raw(json!({ "id": 3, "op": "end", "session": sid })), t0);
    core.drain_actions();

    // Focus App B (grouped PIDs 300 & 301).
    core.observe_activation(core.instance_for_pid(300), "b-win-1".into(), t0);
    core.handle_raw_command("cb1", raw(json!({ "id": 4, "op": "query_active" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { ok, .. }] if ok == &json!({ "active": true })
    ));

    // Internal window switch does NOT reset shared AppInstance budget.
    core.observe_internal_switch(core.instance_for_pid(301), "b-win-2".into(), t0);
    core.handle_raw_command("cb2", raw(json!({ "id": 5, "op": "query_active" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { error, .. }] if error.code == error_codes::QUERY_UNAVAILABLE
    ));

    // cb1 claims -> fails A's pending_end (invalid_state), emits ended(transferred),
    // purges prior Provider context BEFORE target_updated, returns snapshot with latest_transcript,
    // and NEVER sends active_cleared to winning claimer cb1!
    core.handle_raw_command("cb1", raw(json!({ "id": 6, "op": "claim" })), t0);
    let actions = core.drain_actions();
    assert!(!actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::ActiveCleared } if conn == "cb1"
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ReplyError { conn, id: 3, error } if conn == "ca" && error.code == error_codes::INVALID_STATE
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Ended { code, .. } }
            if conn == "ca" && code == ended_codes::TRANSFERRED
    )));

    let purge_pos = actions
        .iter()
        .position(|a| matches!(a, CoreAction::PurgeProviderContext { conn, session } if conn == "p" && session == &sid))
        .expect("PurgeProviderContext");
    let tu_pos = actions
        .iter()
        .position(|a| matches!(a, CoreAction::ProviderEvent { conn, event: ProviderEvent::TargetUpdated { captured: true, context: None, .. } } if conn == "p"))
        .expect("TargetUpdated");
    assert!(purge_pos < tu_pos, "context purge must precede target_updated");

    let snap = actions
        .iter()
        .find_map(|a| match a {
            CoreAction::ReplyOk { conn, id: 6, ok } if conn == "cb1" => {
                Some(serde_json::from_value::<SessionSnapshot>(ok.clone()).unwrap())
            }
            _ => None,
        })
        .expect("claim snapshot");
    assert_eq!(snap.latest_transcript.as_ref().unwrap().stable, "hello ");

    // Focus App A past FOCUS_QUERY_WINDOW -> query_unavailable.
    core.observe_activation(AppInstanceId::Pid(200), "a-win".into(), t0);
    core.handle_raw_command(
        "ca",
        raw(json!({ "id": 7, "op": "query_active" })),
        t0 + FOCUS_QUERY_WINDOW + Duration::from_millis(1),
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { error, .. }] if error.code == error_codes::QUERY_UNAVAILABLE
    ));
}

#[test]
fn offer_siblings_fast_complete_buffering_and_delivery_timeout() {
    let t0 = Instant::now();
    let mut core = Core::new();
    connect_provider(&mut core, "p", 100, &all_features(), t0);
    connect_consumer(&mut core, "c1", 200, &all_features(), t0);
    connect_consumer(&mut core, "c2", 200, &[FEATURE_LIVE_TRANSCRIPT], t0);
    core.observe_activation(AppInstanceId::Pid(200), "win".into(), t0);

    // begin replies ok BEFORE issuing offers to both sibling connections.
    core.handle_raw_command("p", raw(json!({ "id": 2, "op": "begin" })), t0);
    let actions = core.drain_actions();
    let sid = match &actions[0] {
        CoreAction::ReplyOk { conn, id: 2, ok } if conn == "p" => {
            ok["session"].as_str().unwrap().to_string()
        }
        other => panic!("expected begin ok first, got {other:?}"),
    };
    assert!(actions.iter().any(|a| matches!(a, CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Offer { .. } } if conn == "c1")));
    assert!(actions.iter().any(|a| matches!(a, CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Offer { .. } } if conn == "c2")));

    // Provider calls complete BEFORE either Consumer accepts -> buffered in Delivering.
    core.handle_raw_command(
        "p",
        raw(json!({ "id": 3, "op": "complete", "session": sid, "transcript": { "text": "fast" } })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { conn, id: 3, .. }] if conn == "p"
    ));

    // c1 accepts with context -> target_updated omits context (Delivering!), sibling c2 gets offer_expired,
    // c1 gets ReplyOk(SessionSnapshot(phase=processing)) BEFORE Transcript event!
    core.handle_raw_command(
        "c1",
        raw(json!({
            "id": 4,
            "op": "accept",
            "session": sid,
            "context": { "field_kind": "chat" }
        })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Ended { code, .. } }
            if conn == "c2" && code == ended_codes::OFFER_EXPIRED
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::TargetUpdated { captured: true, context: None, .. } }
            if conn == "p"
    )));
    let ok_pos = actions
        .iter()
        .position(|a| matches!(a, CoreAction::ReplyOk { conn, id: 4, ok } if conn == "c1" && ok["status"]["phase"] == "processing"))
        .expect("accept ok");
    let tx_pos = actions
        .iter()
        .position(|a| matches!(a, CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Transcript { .. } } if conn == "c1"))
        .expect("buffered transcript");
    assert!(ok_pos < tx_pos, "accept ok must precede buffered transcript");

    // Duplicate decline by owner fails invalid_state (RFC §6.2).
    core.handle_raw_command("c1", raw(json!({ "id": 5, "op": "decline", "session": sid })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { error, .. }] if error.code == error_codes::INVALID_STATE
    ));

    // Expire DELIVERY_TIMEOUT (10 s) -> Consumer ended(timeout), Provider finished(applied: false).
    core.expire_at(t0 + DELIVERY_TIMEOUT);
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Ended { code, .. } }
            if conn == "c1" && code == ended_codes::TIMEOUT
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::Finished { applied: false, .. } }
            if conn == "p"
    )));
    assert_eq!(core.next_deadline(), None);
}

#[test]
fn resolve_end_edge_cases_and_watchdog_keepalive_past_30s() {
    let t0 = Instant::now();
    let mut core = Core::new();
    connect_provider(&mut core, "p", 100, &all_features(), t0);
    connect_consumer(&mut core, "c", 200, &all_features(), t0);
    core.observe_activation(AppInstanceId::Pid(200), "win".into(), t0);

    // 1. resolve_end in Starting fails invalid_state BEFORE checking request_id.
    core.handle_raw_command("c", raw(json!({ "id": 2, "op": "start" })), t0);
    let sid = match core.drain_actions().as_slice() {
        [CoreAction::ProviderEvent { event: ProviderEvent::StartSession { session, .. }, .. }] => {
            session.clone()
        }
        other => panic!("expected start_session, got {other:?}"),
    };
    core.handle_raw_command(
        "p",
        raw(json!({ "id": 3, "op": "resolve_end", "session": sid, "request_id": 99, "accepted": true })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { error, .. }] if error.code == error_codes::INVALID_STATE
    ));
    core.handle_raw_command(
        "p",
        raw(json!({ "id": 4, "op": "start_result", "session": sid, "accepted": true })),
        t0,
    );
    core.drain_actions();

    // 2. Unissued request_id -> invalid_argument.
    core.handle_raw_command(
        "p",
        raw(json!({ "id": 5, "op": "resolve_end", "session": sid, "request_id": 1, "accepted": true })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // 3. Let session stall at STALL_TIMEOUT (1 s), send `end` while stalled, resolve_end(accepted: true):
    // MUST enqueue status(phase=processing, stalled=false) BEFORE { accepted: true }.
    let t_stall = t0 + STALL_TIMEOUT;
    core.expire_at(t_stall);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ConsumerEvent { event: ConsumerEvent::Status { status, .. }, .. }]
            if status.stalled && status.phase == SessionPhase::Capturing
    ));

    core.handle_raw_command("c", raw(json!({ "id": 6, "op": "end", "session": sid })), t_stall);
    let rid = match core.drain_actions().as_slice() {
        [CoreAction::ProviderEvent { event: ProviderEvent::EndRequested { request_id, .. }, .. }] => {
            *request_id
        }
        other => panic!("expected end_requested, got {other:?}"),
    };

    core.handle_raw_command(
        "p",
        raw(json!({ "id": 7, "op": "resolve_end", "session": sid, "request_id": rid, "accepted": true })),
        t_stall + Duration::from_millis(50),
    );
    let actions = core.drain_actions();
    let status_pos = actions
        .iter()
        .position(|a| matches!(
            a,
            CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Status { status, .. } }
                if conn == "c" && !status.stalled && status.phase == SessionPhase::Processing
        ))
        .expect("stall-clearing status");
    let reply_pos = actions
        .iter()
        .position(|a| matches!(
            a,
            CoreAction::ReplyOk { conn, id: 6, ok } if conn == "c" && ok["accepted"] == true
        ))
        .expect("end accepted reply");
    assert!(status_pos < reply_pos);

    // 4. Keep session alive past PROVIDER_TIMEOUT (30 s) using heartbeats (no wall-clock lifetime cap!).
    let mut t = t_stall + Duration::from_millis(50);
    for i in 0..70u32 {
        t += Duration::from_millis(500);
        core.expire_at(t);
        assert!(core.drain_actions().is_empty(), "should not stall/timeout while heartbeating");
        core.handle_raw_command("p", raw(json!({ "id": 100 + i, "op": "heartbeat", "session": sid })), t);
        assert!(matches!(
            core.drain_actions().as_slice(),
            [CoreAction::ReplyOk { conn, .. }] if conn == "p"
        ));
    }

    // 5. Going silent for PROVIDER_TIMEOUT terminates with ended(timeout) on both sides.
    core.expire_at(t + PROVIDER_TIMEOUT);
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Ended { code, .. } }
            if conn == "c" && code == ended_codes::TIMEOUT
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::Ended { code, .. } }
            if conn == "p" && code == ended_codes::TIMEOUT
    )));
    assert_eq!(core.next_deadline(), None);
}

#[test]
fn visualization_throttle_policy_end_and_disconnect_matrix() {
    let t0 = Instant::now();
    let mut core = Core::new();
    connect_provider(&mut core, "p", 100, &all_features(), t0);
    connect_consumer(&mut core, "c", 200, &all_features(), t0);

    // Policy reject end returns { accepted: false, code: "policy" } directly.
    core.policy_reject_end(true);
    let (sid, _) = start_captured(&mut core, "c", 200, "p", 2, t0);
    core.handle_raw_command("c", raw(json!({ "id": 3, "op": "end", "session": sid })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { conn, id: 3, ok }]
            if conn == "c" && ok["accepted"] == false && ok["code"] == end_reject_codes::POLICY
    ));
    core.policy_reject_end(false);

    // Visualization burst throttles to <= 30 Hz and flushes coalesced latest frame on deadline.
    let mut sent_events = 0usize;
    for i in 0..10u32 {
        let ts = t0 + Duration::from_millis(u64::from(i) * 5);
        core.handle_raw_command(
            "p",
            raw(json!({
                "id": 20 + i,
                "op": "visualization",
                "session": sid,
                "frame": { "level": f64::from(i) / 10.0 }
            })),
            ts,
        );
        for a in core.drain_actions() {
            if matches!(a, CoreAction::ConsumerEvent { event: ConsumerEvent::Visualization { .. }, .. }) {
                sent_events += 1;
            }
        }
    }
    assert!(sent_events <= 2, "expected throttled burst <= 2 frames in 45 ms, got {sent_events}");
    core.expire_at(t0 + Duration::from_millis(100));
    let flushed = core
        .drain_actions()
        .into_iter()
        .any(|a| matches!(a, CoreAction::ConsumerEvent { event: ConsumerEvent::Visualization { frame, .. }, .. } if frame.level > 0.8));
    assert!(flushed, "expected coalesced trailing visualization frame flushed");

    // Provider disconnect in Delivering preserves session so Consumer can still ack!
    core.handle_raw_command(
        "p",
        raw(json!({ "id": 50, "op": "complete", "session": sid, "transcript": { "text": "keep" } })),
        t0 + Duration::from_millis(100),
    );
    core.drain_actions();
    core.disconnect("p", t0 + Duration::from_millis(100));
    assert!(core.drain_actions().is_empty(), "Delivering session survives Provider disconnect");
    core.handle_raw_command(
        "c",
        raw(json!({ "id": 51, "op": "ack", "session": sid, "applied": true })),
        t0 + Duration::from_millis(100),
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { conn, id: 51, .. }] if conn == "c"
    ));
    assert_eq!(core.next_deadline(), None);

    // Duplicate in-flight command id triggers protocol_error close + disconnect cleanup.
    connect_provider(&mut core, "p2", 101, &all_features(), t0);
    core.observe_activation(AppInstanceId::Pid(200), "win".into(), t0);
    core.handle_raw_command("c", raw(json!({ "id": 77, "op": "start" })), t0);
    core.drain_actions();
    core.handle_raw_command("c", raw(json!({ "id": 77, "op": "query_active" })), t0);
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::CloseConnection { conn, reason: Some(r) } if conn == "c" && r.code == "protocol_error"
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::Ended { code, .. } }
            if conn == "p2" && code == ended_codes::CONSUMER_DISCONNECTED
    )));

    // Unused constants sanity check (START_TIMEOUT / OFFER_TIMEOUT / END_INTENT_TIMEOUT).
    assert_eq!(START_TIMEOUT, Duration::from_secs(5));
    assert_eq!(OFFER_TIMEOUT, Duration::from_secs(5));
    assert_eq!(END_INTENT_TIMEOUT, Duration::from_secs(5));
    assert_eq!(FEATURE_VISUALIZATION, "visualization");
    assert_eq!(FEATURE_END_INTENT, "end_intent");
    assert_eq!(FEATURE_CONTEXT, "context");
}

#[test]
fn hello_feature_filtering_and_role_isolation() {
    let t0 = Instant::now();
    let mut core = Core::new();

    // 1. live_transcript_edit omitted unless live_transcript is also negotiated (Consumer & Provider).
    core.connect("c1".into(), Role::Consumer, PeerIdentity::from_pid(10), t0);
    core.handle_raw_command(
        "c1",
        raw(json!({
            "id": 1,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "application": { "id": "org.test.c1", "name": "C1" },
            "features": [FEATURE_LIVE_TRANSCRIPT_EDIT, FEATURE_CONTEXT]
        })),
        t0,
    );
    match core.drain_actions().as_slice() {
        [CoreAction::ReplyOk { ok, .. }] => {
            assert_eq!(ok["features"], json!([FEATURE_CONTEXT]));
        }
        other => panic!("unexpected c1 hello reply: {other:?}"),
    }

    // Policy denying live_transcript also strips live_transcript_edit.
    core.policy_deny_feature(FEATURE_LIVE_TRANSCRIPT.into());
    core.connect("c2".into(), Role::Consumer, PeerIdentity::from_pid(11), t0);
    core.handle_raw_command(
        "c2",
        raw(json!({
            "id": 1,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "application": { "id": "org.test.c2", "name": "C2" },
            "features": [FEATURE_LIVE_TRANSCRIPT, FEATURE_LIVE_TRANSCRIPT_EDIT, FEATURE_CONTEXT]
        })),
        t0,
    );
    match core.drain_actions().as_slice() {
        [CoreAction::ReplyOk { ok, .. }] => {
            assert_eq!(ok["features"], json!([FEATURE_CONTEXT]));
        }
        other => panic!("unexpected c2 hello reply: {other:?}"),
    }

    core.connect("p_cap_denied".into(), Role::Provider, PeerIdentity::from_pid(12), t0);
    core.handle_raw_command(
        "p_cap_denied",
        raw(json!({
            "id": 1,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "name": "CapDenied",
            "features": [FEATURE_LIVE_TRANSCRIPT, FEATURE_LIVE_TRANSCRIPT_EDIT]
        })),
        t0,
    );
    match core.drain_actions().as_slice() {
        [CoreAction::ReplyOk { ok, .. }] => {
            assert_eq!(ok["features"], json!([]));
        }
        other => panic!("unexpected p_cap_denied hello reply: {other:?}"),
    }
    core.disconnect("p_cap_denied", t0);
    core.drain_actions();
    core.policy_reset();

    // 2. Processor hello strips capture-only features ("visualization", "end_intent")
    //    and enforces live_transcript dependency for live_transcript_edit.
    let proc1_ok = connect_processor(&mut core, "proc1", 20, &all_features(), t0);
    assert_eq!(
        proc1_ok["features"],
        json!([FEATURE_LIVE_TRANSCRIPT, FEATURE_LIVE_TRANSCRIPT_EDIT, FEATURE_CONTEXT])
    );

    let proc2_ok = connect_processor(
        &mut core,
        "proc2",
        21,
        &[
            FEATURE_VISUALIZATION,
            FEATURE_LIVE_TRANSCRIPT_EDIT,
            FEATURE_END_INTENT,
            FEATURE_CONTEXT,
        ],
        t0,
    );
    assert_eq!(proc2_ok["features"], json!([FEATURE_CONTEXT]));

    // 3. Processor cannot call begin -> invalid_state.
    core.handle_raw_command("proc1", raw(json!({ "id": 2, "op": "begin" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 2, error, .. }] if error.code == error_codes::INVALID_STATE
    ));

    // 4. Consumer start and Broker trigger_start ignore processor-only peers -> provider_unavailable.
    core.observe_activation(AppInstanceId::Pid(10), "win".into(), t0);
    core.handle_raw_command("c1", raw(json!({ "id": 2, "op": "start" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 2, error, .. }] if error.code == error_codes::PROVIDER_UNAVAILABLE
    ));
    let trig_err = core.trigger_start(t0).unwrap_err();
    assert_eq!(trig_err.code, error_codes::PROVIDER_UNAVAILABLE);

    // 5. Once a capture provider connects AFTER processors, start selects the capture provider.
    connect_provider(&mut core, "cap", 30, &all_features(), t0);
    let (sid, _) = start_captured(&mut core, "c1", 10, "cap", 3, t0);
    assert!(!sid.is_empty());
}

#[test]
fn structured_context_bounds_and_asymmetric_storage_for_processors() {
    let t0 = Instant::now();
    let mut core = Core::new();
    // Capture provider does NOT negotiate "context", while Consumer and Processor DO.
    connect_provider(&mut core, "cap", 100, &[FEATURE_LIVE_TRANSCRIPT], t0);
    connect_processor(&mut core, "proc", 101, &[FEATURE_CONTEXT], t0);
    connect_consumer(&mut core, "c", 200, &all_features(), t0);
    core.observe_activation(AppInstanceId::Pid(200), "win".into(), t0);

    // Structured DictationContext with title, summary, language, items[] exceeding MAX_CONTEXT_ITEMS -> invalid_argument.
    let too_many_items: Vec<Value> = (0..=MAX_CONTEXT_ITEMS)
        .map(|i| json!({ "kind": "reference", "text": format!("item {i}") }))
        .collect();
    core.handle_raw_command(
        "c",
        raw(json!({
            "id": 2,
            "op": "start",
            "context": { "items": too_many_items }
        })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 2, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // Combined context text exceeding MAX_CONTEXT_TOTAL_BYTES (65536) -> invalid_argument.
    let chunk = "a".repeat(4096);
    let oversized_items: Vec<Value> = (0..17)
        .map(|_| json!({ "kind": "reference", "text": chunk }))
        .collect();
    assert!(17 * 4096 > MAX_CONTEXT_TOTAL_BYTES);
    core.handle_raw_command(
        "c",
        raw(json!({
            "id": 3,
            "op": "start",
            "context": { "items": oversized_items }
        })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 3, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // Valid structured context on start: withheld from capture provider (no "context"),
    // stored on session for downstream processor!
    core.handle_raw_command(
        "c",
        raw(json!({
            "id": 4,
            "op": "start",
            "context": {
                "field_kind": "code",
                "language": "rust",
                "title": "Broker Rev2",
                "summary": "Implementing structured context.",
                "before_cursor": "let x = ",
                "items": [
                    {
                        "kind": "conversation_turn",
                        "role": "assistant",
                        "text": "Keep context asymmetric."
                    },
                    {
                        "kind": "quoted_excerpt",
                        "label": "RFC §5.4.6",
                        "language": "markdown",
                        "text": "Store latest_context on the session."
                    }
                ],
                "vocabulary": ["DictationContext", "ProcessSession"]
            }
        })),
        t0,
    );
    let sid = match core.drain_actions().as_slice() {
        [
            CoreAction::ProviderEvent {
                conn,
                event:
                    ProviderEvent::StartSession {
                        session,
                        captured: true,
                        context: None,
                        ..
                    },
            },
        ] if conn == "cap" => session.clone(),
        other => panic!("expected start_session without context on cap, got {other:?}"),
    };
    core.handle_raw_command(
        "cap",
        raw(json!({ "id": 5, "op": "start_result", "session": sid, "accepted": true })),
        t0,
    );
    core.drain_actions();

    // Mid-session context update replaces latest_context without forwarding to cap.
    core.handle_raw_command(
        "c",
        raw(json!({
            "id": 6,
            "op": "context",
            "session": sid,
            "context": {
                "title": "Updated Title",
                "summary": "Updated summary",
                "language": "rust",
                "items": [{ "kind": "surrounding_before", "text": "fn main() {" }]
            }
        })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { conn, id: 6, .. }] if conn == "c"
    ));

    // Capture completes -> processor receives the updated structured context!
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 7,
            "op": "complete",
            "session": sid,
            "transcript": { "text": "raw speech" }
        })),
        t0,
    );
    let actions = core.drain_actions();
    let proc_ev = actions.iter().find_map(|a| match a {
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::ProcessSession { context, features, .. },
        } if conn == "proc" => Some((context.clone(), features.clone())),
        _ => None,
    });
    let (proc_ctx, proc_feats) = proc_ev.expect("process_session for proc");
    assert_eq!(proc_feats, vec![FEATURE_CONTEXT.to_string()]);
    let ctx = proc_ctx.expect("asymmetric latest_context delivered to processor");
    assert_eq!(ctx.title.as_deref(), Some("Updated Title"));
    assert_eq!(ctx.summary.as_deref(), Some("Updated summary"));
    assert_eq!(ctx.language.as_deref(), Some("rust"));
    assert_eq!(ctx.items.as_ref().unwrap().len(), 1);

    // Mid-session context(null) during post-processing clears latest_context and relays to active processor.
    core.handle_raw_command(
        "c",
        raw(json!({ "id": 8, "op": "context", "session": sid, "context": null })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Context { session, context: None }
        } if conn == "proc" && session == &sid
    )));
}

#[test]
fn live_transcript_edit_validation_watchdog_and_claim_transfer() {
    let t0 = Instant::now();
    let mut core = Core::new();
    // Capture provider does NOT negotiate live_transcript_edit, Consumer A & B and Processor DO.
    connect_provider(
        &mut core,
        "cap",
        100,
        &[FEATURE_LIVE_TRANSCRIPT, FEATURE_CONTEXT],
        t0,
    );
    connect_processor(&mut core, "proc", 101, &all_features(), t0);
    connect_consumer(&mut core, "ca", 200, &all_features(), t0);
    connect_consumer(&mut core, "cb", 201, &all_features(), t0);
    connect_consumer(&mut core, "c_no_edit", 202, &[FEATURE_LIVE_TRANSCRIPT], t0);

    let (sid, snap) = start_captured(&mut core, "ca", 200, "cap", 2, t0);
    assert_eq!(snap.last_edit_revision, Some(0));

    // base_revision > last_revision (currently 0) -> invalid_argument.
    core.handle_raw_command(
        "ca",
        raw(json!({
            "id": 3,
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 1, "text": "too early" }
        })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 3, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // Capture emits LiveTranscript revision 1.
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 10,
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 1, "stable": "ship ", "tentative": "draft" }
        })),
        t0,
    );
    core.drain_actions();

    // Consumer A sends valid live_transcript_edit at t0 + 500ms; does NOT forward to cap (unnegotiated),
    // does NOT reset cap's STALL_TIMEOUT!
    let t_edit = t0 + Duration::from_millis(500);
    core.handle_raw_command(
        "ca",
        raw(json!({
            "id": 4,
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 1, "text": "ship RFC-Draft" }
        })),
        t_edit,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { conn, id: 4, .. }] if conn == "ca"
    ));

    // Duplicate edit_revision -> invalid_argument.
    core.handle_raw_command(
        "ca",
        raw(json!({
            "id": 5,
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 1, "text": "dup" }
        })),
        t_edit,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 5, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // Provider watchdog was NOT reset by live_transcript_edit -> stalls at t0 + STALL_TIMEOUT!
    core.expire_at(t0 + STALL_TIMEOUT);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Status { status, .. } }]
            if conn == "ca" && status.stalled
    ));

    // Provider acked_edit_revision > last_edit_revision (1) fails invalid_argument on LiveTranscript & Complete.
    let t1 = t0 + STALL_TIMEOUT + Duration::from_millis(10);
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 11,
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 2, "stable": "x", "tentative": "", "acked_edit_revision": 2 }
        })),
        t1,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 11, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 12,
            "op": "complete",
            "session": sid,
            "transcript": { "text": "x", "acked_edit_revision": 2 }
        })),
        t1,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 12, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // Valid acked_edit_revision == 1 succeeds on LiveTranscript.
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 13,
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 2, "stable": "ship RFC-Draft", "tentative": "", "acked_edit_revision": 1 }
        })),
        t1,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent {
            conn,
            event: ConsumerEvent::LiveTranscript { transcript, .. }
        } if conn == "ca" && transcript.revision == 2 && transcript.acked_edit_revision == Some(1)
    )));

    // Set context on ca, then cb claims with context: None -> clears latest_context AND latest_live_edit,
    // while preserving monotonic last_edit_revision == 1 in cb's SessionSnapshot!
    core.handle_raw_command(
        "ca",
        raw(json!({
            "id": 6,
            "op": "context",
            "session": sid,
            "context": { "title": "Secret A" }
        })),
        t1,
    );
    core.drain_actions();

    core.observe_activation(AppInstanceId::Pid(201), "win-b".into(), t1);
    core.handle_raw_command("cb", raw(json!({ "id": 7, "op": "claim" })), t1);
    let actions = core.drain_actions();
    let cb_snap = actions
        .iter()
        .find_map(|a| match a {
            CoreAction::ReplyOk { conn, id: 7, ok } if conn == "cb" => {
                Some(serde_json::from_value::<SessionSnapshot>(ok.clone()).unwrap())
            }
            _ => None,
        })
        .expect("cb claim snapshot");
    assert_eq!(cb_snap.last_edit_revision, Some(1));

    // cb attempting edit_revision == 1 fails invalid_argument (monotonic across claim!).
    core.handle_raw_command(
        "cb",
        raw(json!({
            "id": 8,
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 2, "text": "stale rev" }
        })),
        t1,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 8, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // Without any new edit from cb, cap completes -> processor receives context: None and latest_edit: None!
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 14,
            "op": "complete",
            "session": sid,
            "transcript": { "text": "raw", "acked_edit_revision": 1 }
        })),
        t1,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::ProcessSession {
                last_revision: 2,
                context: None,
                latest_edit: None,
                ..
            }
        } if conn == "proc"
    )));

    // cb sends edit_revision: 2 during post-processing -> relayed directly to active processor!
    core.handle_raw_command(
        "cb",
        raw(json!({
            "id": 9,
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 2, "base_revision": 2, "text": "from B" }
        })),
        t1,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::LiveTranscriptEdit { edit, .. }
        } if conn == "proc" && edit.edit_revision == 2 && edit.text == "from B"
    )));

    // Consumer without live_transcript_edit gets unsupported_feature.
    core.observe_activation(AppInstanceId::Pid(202), "win-no-edit".into(), t1);
    let (sid2, snap2) = start_captured(&mut core, "c_no_edit", 202, "cap", 20, t1);
    assert_eq!(snap2.last_edit_revision, None);
    core.handle_raw_command(
        "c_no_edit",
        raw(json!({
            "id": 21,
            "op": "live_transcript_edit",
            "session": sid2,
            "edit": { "edit_revision": 1, "base_revision": 0, "text": "nope" }
        })),
        t1,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 21, error, .. }] if error.code == error_codes::UNSUPPORTED_FEATURE
    ));
}

#[test]
fn multi_processor_pipeline_chaining_bypass_and_uncaptured_finished() {
    let t0 = Instant::now();
    let mut core = Core::new();
    connect_provider(&mut core, "cap", 100, &all_features(), t0);
    connect_processor(&mut core, "p1", 101, &all_features(), t0);
    connect_processor(&mut core, "p2", 102, &[FEATURE_LIVE_TRANSCRIPT, FEATURE_CONTEXT], t0);
    connect_consumer(&mut core, "c", 200, &all_features(), t0);

    // 1. Captured session chained through p1 -> p2 with pending_end auto-accept,
    //    monotonic live_transcript revisions, and role isolation checks.
    let (sid, _) = start_captured(&mut core, "c", 200, "cap", 2, t0);
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 10,
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 3, "stable": "um ", "tentative": "hello" }
        })),
        t0,
    );
    core.drain_actions();

    core.handle_raw_command(
        "c",
        raw(json!({
            "id": 3,
            "op": "live_transcript_edit",
            "session": sid,
            "edit": { "edit_revision": 1, "base_revision": 3, "text": "Hello" }
        })),
        t0,
    );
    core.drain_actions();

    core.handle_raw_command("c", raw(json!({ "id": 4, "op": "end", "session": sid })), t0);
    core.drain_actions();

    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 11,
            "op": "complete",
            "session": sid,
            "transcript": { "text": "um hello", "submit": false }
        })),
        t0,
    );
    let actions = core.drain_actions();
    // Response-before-event on cap, auto-accept end BEFORE Status(formatting), ProcessSession to p1.
    let cap_ok_pos = actions
        .iter()
        .position(|a| matches!(a, CoreAction::ReplyOk { conn, id: 11, .. } if conn == "cap"))
        .expect("cap complete ok");
    let end_ok_pos = actions
        .iter()
        .position(|a| matches!(a, CoreAction::ReplyOk { conn, id: 4, ok } if conn == "c" && ok["accepted"] == true))
        .expect("auto-accepted end");
    let status_pos = actions
        .iter()
        .position(|a| matches!(
            a,
            CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Status { status, .. } }
                if conn == "c"
                    && status.phase == SessionPhase::Processing
                    && status.state == status_states::OK
                    && !status.stalled
                    && status.code.as_deref() == Some(status_codes::FORMATTING)
        ))
        .expect("formatting status");
    assert!(cap_ok_pos < end_ok_pos);
    assert!(end_ok_pos < status_pos);

    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::ProcessSession {
                session,
                transcript,
                last_revision: 3,
                captured: true,
                target: Some(_),
                latest_edit: Some(edit),
                features,
                ..
            }
        } if conn == "p1"
            && session == &sid
            && transcript.text == "um hello"
            && edit.edit_revision == 1
            && features == &vec![
                FEATURE_LIVE_TRANSCRIPT.to_string(),
                FEATURE_LIVE_TRANSCRIPT_EDIT.to_string(),
                FEATURE_CONTEXT.to_string(),
            ]
    )));

    // Role isolation during post-processing:
    // - cap calling heartbeat/status/live_transcript/complete/cancel/visualization/resolve_end -> invalid_state.
    for (idx, op_json) in [
        json!({ "id": 30, "op": "heartbeat", "session": sid }),
        json!({ "id": 31, "op": "visualization", "session": sid, "frame": { "level": 0.5 } }),
        json!({ "id": 32, "op": "resolve_end", "session": sid, "request_id": 1, "accepted": false }),
        json!({ "id": 33, "op": "complete", "session": sid, "transcript": { "text": "dup" } }),
        json!({ "id": 34, "op": "cancel", "session": sid }),
    ]
    .into_iter()
    .enumerate()
    {
        core.handle_raw_command("cap", raw(op_json), t0);
        assert!(
            matches!(
                core.drain_actions().as_slice(),
                [CoreAction::ReplyError { error, .. }] if error.code == error_codes::INVALID_STATE
            ),
            "cap call #{idx} should fail invalid_state"
        );
    }

    // - p2 (not active yet) calling heartbeat -> unknown_session.
    core.handle_raw_command("p2", raw(json!({ "id": 40, "op": "heartbeat", "session": sid })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 40, error, .. }] if error.code == error_codes::UNKNOWN_SESSION
    ));

    // - p1 (active processor) calling visualization / resolve_end -> invalid_state.
    core.handle_raw_command(
        "p1",
        raw(json!({ "id": 41, "op": "visualization", "session": sid, "frame": { "level": 0.1 } })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 41, error, .. }] if error.code == error_codes::INVALID_STATE
    ));
    core.handle_raw_command(
        "p1",
        raw(json!({ "id": 42, "op": "resolve_end", "session": sid, "request_id": 1, "accepted": true })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 42, error, .. }] if error.code == error_codes::INVALID_STATE
    ));

    // - p1 emitting live_transcript revision <= 3 fails invalid_argument; revision 4 succeeds!
    core.handle_raw_command(
        "p1",
        raw(json!({
            "id": 43,
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 3, "stable": "bad", "tentative": "" }
        })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 43, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));
    core.handle_raw_command(
        "p1",
        raw(json!({
            "id": 44,
            "op": "live_transcript",
            "session": sid,
            "transcript": { "revision": 4, "stable": "Hello,", "tentative": "", "acked_edit_revision": 1 }
        })),
        t0,
    );
    core.drain_actions();

    // p1 completes with post_process: false (MUST be ignored on processor stages!) -> advances to p2 with last_revision: 4!
    core.handle_raw_command(
        "p1",
        raw(json!({
            "id": 45,
            "op": "complete",
            "session": sid,
            "transcript": { "text": "Hello,", "submit": false, "acked_edit_revision": 1 },
            "post_process": false
        })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::ProcessSession {
                session,
                transcript,
                last_revision: 4,
                latest_edit: None, // p2 did not negotiate live_transcript_edit
                ..
            }
        } if conn == "p2" && session == &sid && transcript.text == "Hello,"
    )));

    // p1 is now finished with the session -> heartbeat returns unknown_session.
    core.handle_raw_command("p1", raw(json!({ "id": 46, "op": "heartbeat", "session": sid })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 46, error, .. }] if error.code == error_codes::UNKNOWN_SESSION
    ));

    // p2 completes -> Consumer gets final Transcript, ack sends Finished(applied: true, transcript: None) to cap.
    core.handle_raw_command(
        "p2",
        raw(json!({
            "id": 50,
            "op": "complete",
            "session": sid,
            "transcript": { "text": "Hello!", "submit": true, "acked_edit_revision": 1 }
        })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent {
            conn,
            event: ConsumerEvent::Transcript { transcript, .. }
        } if conn == "c" && transcript.text == "Hello!" && transcript.submit && transcript.acked_edit_revision == Some(1)
    )));
    core.handle_raw_command(
        "c",
        raw(json!({ "id": 51, "op": "ack", "session": sid, "applied": true })),
        t0,
    );
    assert!(core.drain_actions().iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Finished { applied: true, transcript: None, .. }
        } if conn == "cap"
    )));

    // 2. Bypasses on capture complete: post_process == false AND empty+submit skip processors!
    let (sid_skip, _) = start_captured(&mut core, "c", 200, "cap", 60, t0);
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 61,
            "op": "complete",
            "session": sid_skip,
            "transcript": { "text": "already clean" },
            "post_process": false
        })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(!actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { event: ProviderEvent::ProcessSession { .. }, .. }
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Transcript { transcript, .. } }
            if conn == "c" && transcript.text == "already clean"
    )));
    core.handle_raw_command("c", raw(json!({ "id": 62, "op": "ack", "session": sid_skip, "applied": true })), t0);
    core.drain_actions();

    let (sid_submit, _) = start_captured(&mut core, "c", 200, "cap", 63, t0);
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 64,
            "op": "complete",
            "session": sid_submit,
            "transcript": { "text": "", "submit": true }
        })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(!actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { event: ProviderEvent::ProcessSession { .. }, .. }
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Transcript { transcript, .. } }
            if conn == "c" && transcript.text.is_empty() && transcript.submit
    )));
    core.handle_raw_command("c", raw(json!({ "id": 65, "op": "ack", "session": sid_submit, "applied": true })), t0);
    core.drain_actions();

    // 3. Uncaptured post-processed completion returns refined transcript in cap's Finished!
    core.clear_focus();
    core.handle_raw_command("cap", raw(json!({ "id": 70, "op": "begin" })), t0);
    let sid_uncap = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };
    core.handle_raw_command(
        "cap",
        raw(json!({
            "id": 71,
            "op": "complete",
            "session": sid_uncap,
            "transcript": { "text": "raw uncaptured" }
        })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::ProcessSession {
                captured: false,
                target: None,
                context: None,
                latest_edit: None,
                features,
                ..
            }
        } if conn == "p1" && features.is_empty()
    )));
    core.handle_raw_command(
        "p1",
        raw(json!({ "id": 72, "op": "complete", "session": sid_uncap, "transcript": { "text": "stage1" } })),
        t0,
    );
    core.drain_actions();
    core.handle_raw_command(
        "p2",
        raw(json!({ "id": 73, "op": "complete", "session": sid_uncap, "transcript": { "text": "Refined uncaptured." } })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Finished {
                applied: false,
                transcript: Some(tx),
                message: None,
                ..
            }
        } if conn == "cap" && tx.text == "Refined uncaptured."
    )));
    assert_eq!(core.next_deadline(), None);
}

#[test]
fn processor_fallback_semantic_cancel_disconnects_and_offer_resolution() {
    let t0 = Instant::now();
    let mut core = Core::new();
    connect_provider(&mut core, "cap", 100, &all_features(), t0);
    connect_processor(&mut core, "p1", 101, &all_features(), t0);
    connect_processor(&mut core, "p2", 102, &all_features(), t0);
    connect_consumer(&mut core, "c", 200, &all_features(), t0);

    // 1. Non-semantic cancel(error) on p1 falls back to stage_transcript and advances to p2;
    //    PROVIDER_TIMEOUT on p2 sends ended(timeout) to p2 and delivers fallback to Consumer!
    let (sid1, _) = start_captured(&mut core, "c", 200, "cap", 2, t0);
    core.handle_raw_command(
        "cap",
        raw(json!({ "id": 3, "op": "complete", "session": sid1, "transcript": { "text": "asr fallback" } })),
        t0,
    );
    core.drain_actions();

    core.handle_raw_command(
        "p1",
        raw(json!({ "id": 4, "op": "cancel", "session": sid1, "code": "error", "message": "oom" })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::ProcessSession { transcript, .. }
        } if conn == "p2" && transcript.text == "asr fallback"
    )));

    core.expire_at(t0 + PROVIDER_TIMEOUT);
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Ended { code, .. }
        } if conn == "p2" && code == ended_codes::TIMEOUT
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent {
            conn,
            event: ConsumerEvent::Transcript { transcript, .. }
        } if conn == "c" && transcript.text == "asr fallback"
    )));
    core.handle_raw_command(
        "c",
        raw(json!({ "id": 5, "op": "ack", "session": sid1, "applied": true })),
        t0 + PROVIDER_TIMEOUT,
    );
    core.drain_actions();

    // 2. Semantic cancel(no_speech) on p1 aborts session and notifies BOTH Consumer AND Capture Provider!
    let t1 = t0 + PROVIDER_TIMEOUT;
    let (sid2, _) = start_captured(&mut core, "c", 200, "cap", 10, t1);
    core.handle_raw_command(
        "cap",
        raw(json!({ "id": 11, "op": "complete", "session": sid2, "transcript": { "text": "uh" } })),
        t1,
    );
    core.drain_actions();
    core.handle_raw_command(
        "p1",
        raw(json!({ "id": 12, "op": "cancel", "session": sid2, "code": "no_speech" })),
        t1,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Ended { code, .. } }
            if conn == "c" && code == ended_codes::NO_SPEECH
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::Ended { code, .. } }
            if conn == "cap" && code == ended_codes::NO_SPEECH
    )));

    // 3. Consumer cancel during post-processing notifies BOTH active processor AND capture provider!
    let (sid3, _) = start_captured(&mut core, "c", 200, "cap", 20, t1);
    core.handle_raw_command(
        "cap",
        raw(json!({ "id": 21, "op": "complete", "session": sid3, "transcript": { "text": "cancel me" } })),
        t1,
    );
    core.drain_actions();
    core.handle_raw_command("c", raw(json!({ "id": 22, "op": "cancel", "session": sid3 })), t1);
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::Ended { code, .. } }
            if conn == "p1" && code == ended_codes::USER_CANCELLED
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::Ended { code, .. } }
            if conn == "cap" && code == ended_codes::USER_CANCELLED
    )));

    // 4. pending_offers accept while in_post_processing emits target_updated to BOTH cap and active processor!
    core.observe_activation(AppInstanceId::Pid(200), "win".into(), t1);
    core.handle_raw_command("cap", raw(json!({ "id": 30, "op": "begin" })), t1);
    let sid4 = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };
    core.handle_raw_command(
        "cap",
        raw(json!({ "id": 31, "op": "complete", "session": sid4, "transcript": { "text": "offer race" } })),
        t1,
    );
    core.drain_actions();
    core.handle_raw_command(
        "c",
        raw(json!({
            "id": 32,
            "op": "accept",
            "session": sid4,
            "context": { "title": "Late Accept" }
        })),
        t1,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::TargetUpdated { captured: true, context: Some(ctx), .. }
        } if conn == "cap" && ctx.title.as_deref() == Some("Late Accept")
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::TargetUpdated { captured: true, context: Some(ctx), features, .. }
        } if conn == "p1"
            && ctx.title.as_deref() == Some("Late Accept")
            && !features.iter().any(|f| f == FEATURE_VISUALIZATION || f == FEATURE_END_INTENT)
    )));

    // 5. Active processor p1 disconnects -> falls back to p2; capture provider disconnects while p2 runs ->
    //    session SURVIVES and delivers to Consumer!
    core.disconnect("p1", t1);
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::ProcessSession { transcript, captured: true, context: Some(ctx), .. }
        } if conn == "p2" && transcript.text == "offer race" && ctx.title.as_deref() == Some("Late Accept")
    )));

    core.disconnect("cap", t1);
    assert!(core.drain_actions().is_empty(), "captured post-processing survives cap disconnect");

    core.handle_raw_command(
        "p2",
        raw(json!({ "id": 33, "op": "complete", "session": sid4, "transcript": { "text": "Survived!" } })),
        t1,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent {
            conn,
            event: ConsumerEvent::Transcript { transcript, .. }
        } if conn == "c" && transcript.text == "Survived!"
    )));
    core.handle_raw_command("c", raw(json!({ "id": 34, "op": "ack", "session": sid4, "applied": true })), t1);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { conn, id: 34, .. }] if conn == "c"
    ));

    // 6. Capture provider disconnect during UNCAPTURED post-processing aborts active processor.
    connect_provider(&mut core, "cap2", 103, &all_features(), t1);
    core.clear_focus();
    core.handle_raw_command("cap2", raw(json!({ "id": 40, "op": "begin" })), t1);
    let sid5 = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };
    core.handle_raw_command(
        "cap2",
        raw(json!({ "id": 41, "op": "complete", "session": sid5, "transcript": { "text": "orphan" } })),
        t1,
    );
    core.drain_actions();
    core.disconnect("cap2", t1);
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Ended { code, .. }
        } if conn == "p2" && code == ended_codes::PROVIDER_DISCONNECTED
    )));
    assert_eq!(core.next_deadline(), None);
}

fn connect_named_provider(
    core: &mut Core,
    conn: &str,
    pid: u32,
    name: &str,
    role: Option<&str>,
    exe_path: Option<&str>,
    features: &[&str],
    now: Instant,
) -> Value {
    let mut id = PeerIdentity::from_pid(pid);
    id.executable_path = exe_path.map(str::to_string);
    core.connect(conn.into(), Role::Provider, id, now);
    let mut hello = json!({
        "id": 1,
        "op": "hello",
        "major": 0,
        "minor": 1,
        "name": name,
        "features": features,
    });
    if let Some(r) = role {
        hello.as_object_mut().unwrap().insert("role".into(), json!(r));
    }
    core.handle_raw_command(conn, raw(hello), now);
    match core.drain_actions().as_slice() {
        [CoreAction::ReplyOk { conn: c, id: 1, ok }] if c == conn => ok.clone(),
        other => panic!("provider {name} hello failed: {other:?}"),
    }
}

fn connect_consumer_full(
    core: &mut Core,
    conn: &str,
    pid: u32,
    app_id: &str,
    exe_path: Option<&str>,
    features: &[&str],
    min_security: Option<&str>,
    now: Instant,
) -> Value {
    let mut id = PeerIdentity::from_pid(pid);
    id.executable_path = exe_path.map(str::to_string);
    core.connect(conn.into(), Role::Consumer, id, now);
    let mut hello = json!({
        "id": 1,
        "op": "hello",
        "major": 0,
        "minor": 1,
        "application": { "id": app_id, "name": format!("App {conn}") },
        "features": features,
    });
    if let Some(ms) = min_security {
        hello
            .as_object_mut()
            .unwrap()
            .insert("min_security".into(), json!(ms));
    }
    core.handle_raw_command(conn, raw(hello), now);
    match core.drain_actions().as_slice() {
        [CoreAction::ReplyOk { conn: c, id: 1, ok }] if c == conn => ok.clone(),
        other => panic!("consumer {conn} hello failed: {other:?}"),
    }
}

#[test]
fn security_levels_default_custom_ladder_and_policy_json_loading() {
    let t0 = Instant::now();
    let mut core = Core::new();

    // 1. Pre-hello set_security -> not_authorized; unknown hello.min_security -> invalid_argument (stays open).
    core.connect("c1".into(), Role::Consumer, PeerIdentity::from_pid(10), t0);
    core.handle_raw_command(
        "c1",
        raw(json!({ "id": 1, "op": "set_security", "min_security": "offline" })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 1, error, .. }] if error.code == error_codes::NOT_AUTHORIZED
    ));
    core.handle_raw_command(
        "c1",
        raw(json!({
            "id": 2,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "application": { "id": "org.test.sec", "name": "Sec" },
            "min_security": "unknown_level"
        })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 2, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));

    // Valid Consumer & Provider hello ALWAYS announce default security_levels ["online", "offline"].
    core.handle_raw_command(
        "c1",
        raw(json!({
            "id": 3,
            "op": "hello",
            "major": 0,
            "minor": 1,
            "application": { "id": "org.test.sec", "name": "Sec" }
        })),
        t0,
    );
    match core.drain_actions().as_slice() {
        [CoreAction::ReplyOk { id: 3, ok, .. }] => {
            assert_eq!(ok["security_levels"], json!(["online", "offline"]));
        }
        other => panic!("unexpected c1 hello: {other:?}"),
    }
    let p_ok = connect_named_provider(&mut core, "p", 20, "Unclassified", None, None, &[], t0);
    assert_eq!(p_ok["security_levels"], json!(["online", "offline"]));

    // 2. Policy JSON loading & fail-closed validation.
    let dir = tempfile::tempdir().unwrap();
    let valid_path = dir.path().join("valid.json");
    std::fs::write(
        &valid_path,
        serde_json::to_string(&json!({
            "security_levels": ["online", "self_hosted", "offline", "enclave"],
            "default_provider_security": "online",
            "provider_security": [
                {
                    "name": "LocalWhisper",
                    "role": "capture",
                    "executable_name": "whisperd",
                    "security": "offline"
                },
                {
                    "executable_path": "/opt/enclave/asr",
                    "security": "enclave"
                },
                {
                    "name": "SelfHostedCap",
                    "security": "self_hosted"
                }
            ],
            "app_security": [
                { "app_id": "org.test.vault", "min_security": "self_hosted" },
                { "executable_name": "keepassxc", "min_security": "offline" },
                { "executable_path": "/usr/bin/enclave-app", "min_security": "enclave" }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = BrokerPolicy::from_json_file(&valid_path).unwrap();
    assert_eq!(
        loaded.security_levels,
        vec!["online", "self_hosted", "offline", "enclave"]
    );
    assert_eq!(
        loaded.classify_provider("LocalWhisper", ProviderRole::Capture, Some("/usr/bin/whisperd")),
        "offline"
    );
    assert_eq!(
        loaded.classify_provider("LocalWhisper", ProviderRole::Processor, Some("/usr/bin/whisperd")),
        "online"
    );
    assert_eq!(
        loaded.classify_provider("Anything", ProviderRole::Capture, Some("/opt/enclave/asr")),
        "enclave"
    );
    assert_eq!(
        loaded.app_min_security(Some("org.test.vault"), None, Some("/usr/bin/keepassxc")),
        Some("offline".into())
    );
    assert_eq!(
        loaded.app_min_security(None, None, Some("/usr/bin/enclave-app")),
        Some("enclave".into())
    );

    // Invalid policies fail closed.
    for (name, body) in [
        ("empty_levels", json!({ "security_levels": [] })),
        ("dup_levels", json!({ "security_levels": ["online", "online"] })),
        ("bad_open_code", json!({ "security_levels": ["ONLINE"] })),
        (
            "bad_default",
            json!({ "security_levels": ["online", "offline"], "default_provider_security": "enclave" }),
        ),
        (
            "bad_provider_rule",
            json!({
                "security_levels": ["online", "offline"],
                "provider_security": [{ "name": "X", "security": "unknown" }]
            }),
        ),
        (
            "bad_app_rule",
            json!({
                "security_levels": ["online", "offline"],
                "app_security": [{ "app_id": "org.x", "min_security": "unknown" }]
            }),
        ),
    ] {
        let bad_path = dir.path().join(format!("{name}.json"));
        std::fs::write(&bad_path, serde_json::to_string(&body).unwrap()).unwrap();
        assert!(
            BrokerPolicy::from_json_file(&bad_path).is_err(),
            "expected invalid policy {name} to fail closed"
        );
    }

    // 3. Live reclassification on policy_set_security_levels / policy_set_provider_security / policy_reset.
    let mut core2 = Core::with_policy(loaded);
    let c_ok = connect_consumer_full(&mut core2, "c", 100, "org.test.app", None, &[], None, t0);
    assert_eq!(
        c_ok["security_levels"],
        json!(["online", "self_hosted", "offline", "enclave"])
    );
    connect_named_provider(&mut core2, "p_self", 200, "SelfHostedCap", None, None, &[], t0);
    connect_named_provider(
        &mut core2,
        "p_enc",
        201,
        "EnclaveCap",
        None,
        Some("/opt/enclave/asr"),
        &[],
        t0,
    );
    core2.observe_activation(AppInstanceId::Pid(100), "w".into(), t0);

    // Reclassify SelfHostedCap up to "enclave" while already connected -> satisfies "enclave"!
    core2
        .policy_set_provider_security("SelfHostedCap".into(), "enclave".into())
        .unwrap();
    core2.handle_raw_command(
        "c",
        raw(json!({ "id": 10, "op": "start", "min_security": "enclave" })),
        t0,
    );
    let sid = match core2.drain_actions().as_slice() {
        [
            CoreAction::ProviderEvent {
                conn,
                event:
                    ProviderEvent::StartSession {
                        session,
                        reason: Some(reason),
                        ..
                    },
            },
        ] if conn == "p_self" && reason == start_reasons::CONSUMER_START => session.clone(),
        other => panic!("expected reclassified p_self selected, got {other:?}"),
    };
    core2.handle_raw_command(
        "p_self",
        raw(json!({ "id": 11, "op": "start_result", "session": sid, "accepted": true })),
        t0,
    );
    let actions = core2.drain_actions();
    let snap = actions
        .iter()
        .find_map(|a| match a {
            CoreAction::ReplyOk { conn, id: 10, ok } if conn == "c" => {
                Some(serde_json::from_value::<SessionSnapshot>(ok.clone()).unwrap())
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(snap.security_level.as_deref(), Some("enclave"));
    core2.handle_raw_command("c", raw(json!({ "id": 12, "op": "cancel", "session": sid })), t0);
    core2.drain_actions();

    // policy_reset restores ["online", "offline"] and reclassifies connected providers back to "online".
    core2.policy_reset();
    core2.handle_raw_command(
        "c",
        raw(json!({ "id": 13, "op": "start", "min_security": "offline" })),
        t0,
    );
    assert!(matches!(
        core2.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 13, error, .. }] if error.code == error_codes::INSUFFICIENT_SECURITY
    ));
}

#[test]
fn proactive_begin_rejection_security_switch_and_focus_isolation() {
    let t0 = Instant::now();
    let mut core = Core::new();
    core.policy_set_provider_security("OnlineCap".into(), "online".into())
        .unwrap();
    core.policy_set_provider_security("OfflineCap".into(), "offline".into())
        .unwrap();
    core.policy.app_security.push(AppSecurityRule {
        app_id: None,
        executable_name: Some("keepassxc".into()),
        executable_path: None,
        pid: None,
        min_security: "offline".into(),
    });

    connect_named_provider(&mut core, "p_on", 10, "OnlineCap", None, None, &all_features(), t0);
    connect_consumer_full(
        &mut core,
        "ca",
        100,
        "org.test.a",
        None,
        &all_features(),
        Some("offline"),
        t0,
    );
    connect_consumer_full(
        &mut core,
        "cb",
        101,
        "org.test.b",
        None,
        &all_features(),
        None,
        t0,
    );

    // 1. Fail closed when no offline Provider is connected.
    core.observe_activation(AppInstanceId::Pid(100), "win-a".into(), t0);
    core.handle_raw_command("p_on", raw(json!({ "id": 2, "op": "begin" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { conn, id: 2, error }]
            if conn == "p_on" && error.code == error_codes::INSUFFICIENT_SECURITY
    ));

    // 2. Connect OfflineCap -> proactive begin rejection + automatic security_switch.
    connect_named_provider(
        &mut core,
        "p_off",
        11,
        "OfflineCap",
        None,
        None,
        &all_features(),
        t0,
    );
    core.handle_raw_command("p_on", raw(json!({ "id": 3, "op": "begin" })), t0);
    let actions = core.drain_actions();
    assert!(matches!(
        &actions[0],
        CoreAction::ReplyError { conn, id: 3, error }
            if conn == "p_on" && error.code == error_codes::INSUFFICIENT_SECURITY
    ));
    let switched_sid = match &actions[1] {
        CoreAction::ProviderEvent {
            conn,
            event:
                ProviderEvent::StartSession {
                    session,
                    captured: false,
                    target: None,
                    context: None,
                    features,
                    reason: Some(reason),
                },
        } if conn == "p_off" && features.is_empty() && reason == start_reasons::SECURITY_SWITCH => {
            session.clone()
        }
        other => panic!("expected security_switch start_session, got {other:?}"),
    };

    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 4, "op": "start_result", "session": switched_sid, "accepted": true })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent {
            conn,
            event: ConsumerEvent::Offer {
                session,
                provider,
                security_level: Some(lvl),
                ..
            }
        } if conn == "ca" && session == &switched_sid && provider == "OfflineCap" && lvl == "offline"
    )));
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 5, "op": "cancel", "session": switched_sid })),
        t0,
    );
    core.drain_actions();

    // 3. Focus isolation: unfocused ca ("offline") does NOT block focused cb (None).
    core.observe_activation(AppInstanceId::Pid(101), "win-b".into(), t0);
    core.handle_raw_command("p_on", raw(json!({ "id": 6, "op": "begin" })), t0);
    let actions = core.drain_actions();
    let sid_b = match &actions[0] {
        CoreAction::ReplyOk { conn, id: 6, ok } if conn == "p_on" => {
            ok["session"].as_str().unwrap().to_string()
        }
        other => panic!("expected online begin ok for cb, got {other:?}"),
    };
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent {
            conn,
            event: ConsumerEvent::Offer {
                security_level: Some(lvl),
                ..
            }
        } if conn == "cb" && lvl == "online"
    )));
    core.handle_raw_command(
        "p_on",
        raw(json!({ "id": 7, "op": "cancel", "session": sid_b })),
        t0,
    );
    core.drain_actions();

    // 4. Non-DDP focused app matched by executable_name -> proactive rejection + switch -> uncaptured TargetUpdated.
    core.observe_activation_with_pid(
        AppInstanceId::Pid(999),
        "keepass-win".into(),
        Some(999),
        Some("/usr/bin/keepassxc".into()),
        t0,
    );
    core.handle_raw_command("p_on", raw(json!({ "id": 8, "op": "begin" })), t0);
    let actions = core.drain_actions();
    assert!(matches!(
        &actions[0],
        CoreAction::ReplyError { id: 8, error, .. } if error.code == error_codes::INSUFFICIENT_SECURITY
    ));
    let sid_nd = match &actions[1] {
        CoreAction::ProviderEvent {
            conn,
            event:
                ProviderEvent::StartSession {
                    session,
                    reason: Some(reason),
                    ..
                },
        } if conn == "p_off" && reason == start_reasons::SECURITY_SWITCH => session.clone(),
        other => panic!("expected switch for keepassxc, got {other:?}"),
    };
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 9, "op": "start_result", "session": sid_nd, "accepted": true })),
        t0,
    );
    assert!(core.drain_actions().iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::TargetUpdated {
                session,
                captured: false,
                features,
                ..
            }
        } if conn == "p_off" && session == &sid_nd && features.is_empty()
    )));
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 10, "op": "cancel", "session": sid_nd })),
        t0,
    );
    core.drain_actions();

    // 5. trigger_start respects focused_app_min_security() and emits reason: "broker_trigger".
    let trig_sid = core.trigger_start(t0).unwrap();
    assert!(core.drain_actions().iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::StartSession {
                session,
                captured: false,
                reason: Some(reason),
                ..
            }
        } if conn == "p_off" && session == &trig_sid && reason == start_reasons::BROKER_TRIGGER
    )));
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 11, "op": "start_result", "session": trig_sid, "accepted": false })),
        t0,
    );
    core.drain_actions();

    // 6. Focus shifting to higher-security app while uncaptured Starting -> start_result aborts & switches!
    core.policy_set_security_levels(vec!["online".into(), "offline".into(), "enclave".into()])
        .unwrap();
    core.policy_set_provider_security("OfflineCap".into(), "offline".into())
        .unwrap();
    core.policy_set_provider_security("EnclaveCap".into(), "enclave".into())
        .unwrap();
    connect_named_provider(&mut core, "p_enc", 12, "EnclaveCap", None, None, &[], t0);

    core.observe_activation(AppInstanceId::Pid(100), "win-a".into(), t0);
    let sid_race = core.trigger_start(t0).unwrap();
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::StartSession { session, .. } }
            if conn == "p_off" && session == &sid_race
    )));
    // Raise ca's standing security to "enclave" BEFORE p_off confirms start_result.
    core.handle_raw_command(
        "ca",
        raw(json!({ "id": 20, "op": "set_security", "min_security": "enclave" })),
        t0,
    );
    core.drain_actions();
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 21, "op": "start_result", "session": sid_race, "accepted": true })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Ended { session, code, .. }
        } if conn == "p_off" && session == &sid_race && code == ended_codes::INSUFFICIENT_SECURITY
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::StartSession { reason: Some(r), .. }
        } if conn == "p_enc" && r == start_reasons::SECURITY_SWITCH
    )));
}

#[test]
fn reactive_decline_min_security_across_phases_and_focus_loss() {
    let t0 = Instant::now();
    let mut core = Core::new();
    core.policy_set_provider_security("OnlineCap".into(), "online".into())
        .unwrap();
    core.policy_set_provider_security("OfflineCap".into(), "offline".into())
        .unwrap();
    core.policy_set_provider_security("OnlineProc".into(), "online".into())
        .unwrap();

    connect_named_provider(&mut core, "p_on", 10, "OnlineCap", None, None, &[], t0);
    connect_named_provider(&mut core, "p_off", 11, "OfflineCap", None, None, &[], t0);
    connect_consumer_full(&mut core, "ca1", 100, "org.test.a", None, &[], None, t0);
    connect_consumer_full(&mut core, "ca2", 100, "org.test.a", None, &[], None, t0);
    connect_consumer_full(&mut core, "cb", 200, "org.test.b", None, &[], None, t0);

    // 1. Capturing with sibling pending offers: decline(min_security: "offline") ->
    //    EmptyOk, sibling gets offer_expired, OnlineCap gets ended(insufficient_security) (NEVER target_updated!),
    //    OfflineCap gets security_switch!
    core.observe_activation(AppInstanceId::Pid(100), "win-a".into(), t0);
    core.handle_raw_command("p_on", raw(json!({ "id": 2, "op": "begin" })), t0);
    let sid1 = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };

    // Already satisfied ("online") and unknown level fail invalid_argument leaving offer alive.
    for bad in ["online", "nonexistent"] {
        core.handle_raw_command(
            "ca1",
            raw(json!({ "id": 10, "op": "decline", "session": sid1, "min_security": bad })),
            t0,
        );
        assert!(matches!(
            core.drain_actions().as_slice(),
            [CoreAction::ReplyError { id: 10, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
        ));
    }

    core.handle_raw_command(
        "ca1",
        raw(json!({ "id": 11, "op": "decline", "session": sid1, "min_security": "offline" })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(matches!(
        &actions[0],
        CoreAction::ReplyOk { conn, id: 11, .. } if conn == "ca1"
    ));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent {
            conn,
            event: ConsumerEvent::Ended { session, code, .. }
        } if conn == "ca2" && session == &sid1 && code == ended_codes::OFFER_EXPIRED
    )));
    assert!(!actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { event: ProviderEvent::TargetUpdated { .. }, .. }
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Ended { session, code, .. }
        } if conn == "p_on" && session == &sid1 && code == ended_codes::INSUFFICIENT_SECURITY
    )));
    let sid2 = actions
        .iter()
        .find_map(|a| match a {
            CoreAction::ProviderEvent {
                conn,
                event:
                    ProviderEvent::StartSession {
                        session,
                        captured: false,
                        reason: Some(r),
                        ..
                    },
            } if conn == "p_off" && r == start_reasons::SECURITY_SWITCH => Some(session.clone()),
            _ => None,
        })
        .expect("security_switch on p_off");
    assert_ne!(sid1, sid2);
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 12, "op": "start_result", "session": sid2, "accepted": false })),
        t0,
    );
    core.drain_actions();

    // 2. Focus moved to cb before ca1 declines -> aborts fail-closed WITHOUT launching security_switch!
    core.handle_raw_command("p_on", raw(json!({ "id": 20, "op": "begin" })), t0);
    let sid3 = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };
    core.observe_activation(AppInstanceId::Pid(200), "win-b".into(), t0);
    core.handle_raw_command(
        "ca1",
        raw(json!({ "id": 21, "op": "decline", "session": sid3, "min_security": "offline" })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Ended { session, code, .. }
        } if conn == "p_on" && session == &sid3 && code == ended_codes::INSUFFICIENT_SECURITY
    )));
    assert!(!actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { event: ProviderEvent::StartSession { .. }, .. }
    )));

    // 3. Delivering phase (buffered complete) -> finished(applied: false, transcript: None) + switch while focused.
    core.observe_activation(AppInstanceId::Pid(100), "win-a".into(), t0);
    core.handle_raw_command("p_on", raw(json!({ "id": 30, "op": "begin" })), t0);
    let sid4 = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };
    core.handle_raw_command(
        "p_on",
        raw(json!({ "id": 31, "op": "complete", "session": sid4, "transcript": { "text": "buffered" } })),
        t0,
    );
    core.drain_actions();
    core.handle_raw_command(
        "ca1",
        raw(json!({ "id": 32, "op": "decline", "session": sid4, "min_security": "offline" })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Finished {
                session,
                applied: false,
                transcript: None,
                ..
            }
        } if conn == "p_on" && session == &sid4
    )));
    let sid5 = actions
        .iter()
        .find_map(|a| match a {
            CoreAction::ProviderEvent {
                conn,
                event:
                    ProviderEvent::StartSession {
                        session,
                        reason: Some(r),
                        ..
                    },
            } if conn == "p_off" && r == start_reasons::SECURITY_SWITCH => Some(session.clone()),
            _ => None,
        })
        .expect("switch after Delivering decline");
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 33, "op": "start_result", "session": sid5, "accepted": false })),
        t0,
    );
    core.drain_actions();

    // 4. Processing phase (in post-processing while offer pending) -> BOTH capture_provider & active processor get ended(insufficient_security).
    connect_named_provider(
        &mut core,
        "proc_on",
        12,
        "OnlineProc",
        Some("processor"),
        None,
        &[],
        t0,
    );
    core.handle_raw_command("p_on", raw(json!({ "id": 40, "op": "begin" })), t0);
    let sid6 = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };
    core.handle_raw_command(
        "p_on",
        raw(json!({ "id": 41, "op": "complete", "session": sid6, "transcript": { "text": "in proc" } })),
        t0,
    );
    core.drain_actions();
    core.handle_raw_command(
        "ca1",
        raw(json!({ "id": 42, "op": "decline", "session": sid6, "min_security": "offline" })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Ended { session, code, .. }
        } if conn == "p_on" && session == &sid6 && code == ended_codes::INSUFFICIENT_SECURITY
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent {
            conn,
            event: ProviderEvent::Ended { session, code, .. }
        } if conn == "proc_on" && session == &sid6 && code == ended_codes::INSUFFICIENT_SECURITY
    )));
}

#[test]
fn start_query_active_claim_and_processor_security_gating() {
    let t0 = Instant::now();
    let mut core = Core::new();
    core.policy_set_provider_security("OnlineCap".into(), "online".into())
        .unwrap();
    core.policy_set_provider_security("OfflineCap".into(), "offline".into())
        .unwrap();
    core.policy_set_provider_security("OnlineProc".into(), "online".into())
        .unwrap();
    core.policy_set_provider_security("OfflineProc".into(), "offline".into())
        .unwrap();
    core.policy_set_provider_security("OnlineProc2".into(), "online".into())
        .unwrap();

    connect_consumer_full(&mut core, "ca", 100, "org.test.a", None, &all_features(), None, t0);
    connect_consumer_full(&mut core, "cb", 200, "org.test.b", None, &all_features(), None, t0);
    core.observe_activation(AppInstanceId::Pid(100), "win-a".into(), t0);

    // 1. start gating: 0 capture providers -> provider_unavailable; only online -> insufficient_security.
    core.handle_raw_command(
        "ca",
        raw(json!({ "id": 2, "op": "start", "min_security": "offline" })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 2, error, .. }] if error.code == error_codes::PROVIDER_UNAVAILABLE
    ));

    connect_named_provider(&mut core, "p_on", 10, "OnlineCap", None, None, &all_features(), t0);
    core.handle_raw_command(
        "ca",
        raw(json!({ "id": 3, "op": "start", "min_security": "offline" })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 3, error, .. }] if error.code == error_codes::INSUFFICIENT_SECURITY
    ));

    connect_named_provider(&mut core, "p_off", 11, "OfflineCap", None, None, &all_features(), t0);
    // OnlineCap is connected FIRST, OfflineCap SECOND -> start(min_security: "offline") selects OfflineCap!
    core.handle_raw_command(
        "ca",
        raw(json!({ "id": 4, "op": "start", "min_security": "offline" })),
        t0,
    );
    let sid_off = match core.drain_actions().as_slice() {
        [
            CoreAction::ProviderEvent {
                conn,
                event:
                    ProviderEvent::StartSession {
                        session,
                        reason: Some(r),
                        ..
                    },
            },
        ] if conn == "p_off" && r == start_reasons::CONSUMER_START => session.clone(),
        other => panic!("expected OfflineCap selected, got {other:?}"),
    };
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 5, "op": "start_result", "session": sid_off, "accepted": true })),
        t0,
    );
    core.drain_actions();

    // 2. query_active & claim gating.
    core.handle_raw_command(
        "cb",
        raw(json!({ "id": 6, "op": "set_security", "min_security": "offline" })),
        t0,
    );
    core.drain_actions();
    core.observe_activation(AppInstanceId::Pid(200), "win-b".into(), t0);
    core.handle_raw_command("cb", raw(json!({ "id": 7, "op": "query_active" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { id: 7, ok, .. }] if ok == &json!({ "active": true })
    ));
    // Unknown min_security on claim does NOT spend probe budget.
    core.handle_raw_command(
        "cb",
        raw(json!({ "id": 8, "op": "claim", "min_security": "bogus" })),
        t0,
    );
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 8, error, .. }] if error.code == error_codes::INVALID_ARGUMENT
    ));
    // Valid claim on offline session succeeds.
    core.handle_raw_command(
        "cb",
        raw(json!({ "id": 9, "op": "claim", "min_security": "offline" })),
        t0,
    );
    let actions = core.drain_actions();
    let claim_snap = actions
        .iter()
        .find_map(|a| match a {
            CoreAction::ReplyOk { conn, id: 9, ok } if conn == "cb" => {
                Some(serde_json::from_value::<SessionSnapshot>(ok.clone()).unwrap())
            }
            _ => None,
        })
        .expect("claim snapshot");
    assert_eq!(claim_snap.security_level.as_deref(), Some("offline"));
    core.handle_raw_command("cb", raw(json!({ "id": 10, "op": "cancel", "session": sid_off })), t0);
    core.drain_actions();

    // External online session: cb(offline) sees query_active=false and claim -> insufficient_security + spends probe!
    core.observe_activation(AppInstanceId::Pid(100), "win-a".into(), t0);
    let (sid_on, _) = start_captured(&mut core, "ca", 100, "p_on", 11, t0);
    core.observe_activation(AppInstanceId::Pid(200), "win-b".into(), t0);
    core.handle_raw_command("cb", raw(json!({ "id": 12, "op": "query_active" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyOk { id: 12, ok, .. }] if ok == &json!({ "active": false })
    ));
    core.handle_raw_command("cb", raw(json!({ "id": 13, "op": "claim" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 13, error, .. }] if error.code == error_codes::INSUFFICIENT_SECURITY
    ));
    // Probe budget is spent -> second claim returns claim_unavailable!
    core.handle_raw_command("cb", raw(json!({ "id": 14, "op": "claim" })), t0);
    assert!(matches!(
        core.drain_actions().as_slice(),
        [CoreAction::ReplyError { id: 14, error, .. }] if error.code == error_codes::CLAIM_UNAVAILABLE
    ));
    core.handle_raw_command("ca", raw(json!({ "id": 15, "op": "cancel", "session": sid_on })), t0);
    // active_cleared MUST NOT fire on cb because query_active returned false!
    assert!(!core.drain_actions().iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::ActiveCleared } if conn == "cb"
    )));

    // 3. Processor stage gating + mid-session & mid-pipeline set_security (never lowered).
    connect_named_provider(&mut core, "proc_on", 20, "OnlineProc", Some("processor"), None, &[], t0);
    connect_named_provider(&mut core, "proc_off", 21, "OfflineProc", Some("processor"), None, &[], t0);
    connect_named_provider(&mut core, "proc_on2", 22, "OnlineProc2", Some("processor"), None, &[], t0);

    // 3a. Mid-session set_security("offline") then set_security(null) MUST keep session.min_security == "offline"
    //     and skip BOTH OnlineProc and OnlineProc2!
    core.observe_activation(AppInstanceId::Pid(100), "win-a".into(), t0);
    core.handle_raw_command("p_off", raw(json!({ "id": 30, "op": "begin" })), t0);
    let sid_mid = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };
    core.handle_raw_command("ca", raw(json!({ "id": 31, "op": "accept", "session": sid_mid })), t0);
    core.drain_actions();
    core.handle_raw_command(
        "ca",
        raw(json!({ "id": 32, "op": "set_security", "min_security": "offline" })),
        t0,
    );
    core.drain_actions();
    core.handle_raw_command(
        "ca",
        raw(json!({ "id": 33, "op": "set_security", "min_security": null })),
        t0,
    );
    core.drain_actions();

    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 34, "op": "complete", "session": sid_mid, "transcript": { "text": "secret" } })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::ProcessSession { transcript, .. } }
            if conn == "proc_off" && transcript.text == "secret"
    )));
    assert!(!actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::ProcessSession { .. } }
            if conn == "proc_on" || conn == "proc_on2"
    )));
    core.handle_raw_command(
        "proc_off",
        raw(json!({ "id": 35, "op": "complete", "session": sid_mid, "transcript": { "text": "clean secret" } })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Transcript { transcript, .. } }
            if conn == "ca" && transcript.text == "clean secret"
    )));
    core.handle_raw_command("ca", raw(json!({ "id": 36, "op": "ack", "session": sid_mid, "applied": true })), t0);
    core.drain_actions();

    // 3b. Mid-pipeline set_security("offline") while proc_off is active skips already-queued proc_on2 in advance_pipeline!
    core.handle_raw_command("p_off", raw(json!({ "id": 40, "op": "begin" })), t0);
    let sid_pipe = match &core.drain_actions()[0] {
        CoreAction::ReplyOk { ok, .. } => ok["session"].as_str().unwrap().to_string(),
        other => panic!("expected begin ok, got {other:?}"),
    };
    core.handle_raw_command("ca", raw(json!({ "id": 41, "op": "accept", "session": sid_pipe })), t0);
    core.drain_actions();
    // Complete with min_security: None -> queues [proc_on, proc_off, proc_on2] and starts proc_on.
    core.handle_raw_command(
        "p_off",
        raw(json!({ "id": 42, "op": "complete", "session": sid_pipe, "transcript": { "text": "p0" } })),
        t0,
    );
    assert!(core.drain_actions().iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::ProcessSession { .. } } if conn == "proc_on"
    )));
    // Raise security mid-pipeline while proc_on is running -> proc_off runs next, proc_on2 MUST be skipped!
    core.handle_raw_command(
        "ca",
        raw(json!({ "id": 43, "op": "set_security", "min_security": "offline" })),
        t0,
    );
    core.drain_actions();
    core.handle_raw_command(
        "proc_on",
        raw(json!({ "id": 44, "op": "complete", "session": sid_pipe, "transcript": { "text": "p1" } })),
        t0,
    );
    assert!(core.drain_actions().iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::ProcessSession { .. } } if conn == "proc_off"
    )));
    core.handle_raw_command(
        "proc_off",
        raw(json!({ "id": 45, "op": "complete", "session": sid_pipe, "transcript": { "text": "p2" } })),
        t0,
    );
    let actions = core.drain_actions();
    assert!(!actions.iter().any(|a| matches!(
        a,
        CoreAction::ProviderEvent { conn, event: ProviderEvent::ProcessSession { .. } } if conn == "proc_on2"
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        CoreAction::ConsumerEvent { conn, event: ConsumerEvent::Transcript { transcript, .. } }
            if conn == "ca" && transcript.text == "p2"
    )));

    // Keep ProviderSecurityRule used in test imports.
    let _rule = ProviderSecurityRule {
        name: Some("OnlineCap".into()),
        role: Some(ProviderRole::Capture),
        executable_name: None,
        executable_path: None,
        security: "online".into(),
    };
}
