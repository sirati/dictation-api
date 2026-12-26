use dictation_broker::core::{AppInstanceId, Core, CoreAction, PeerIdentity};
use dictation_protocol::{
    constants::{
        CORE_FEATURES, DELIVERY_TIMEOUT, END_INTENT_TIMEOUT, FEATURE_CONTEXT, FEATURE_END_INTENT,
        FEATURE_LIVE_TRANSCRIPT, FEATURE_VISUALIZATION, FOCUS_QUERY_WINDOW, HELLO_TIMEOUT,
        OFFER_TIMEOUT, PROVIDER_TIMEOUT, STALL_TIMEOUT, START_TIMEOUT, end_reject_codes,
        ended_codes, error_codes,
    },
    consumer::{ConsumerEvent, SessionSnapshot},
    provider::ProviderEvent,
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
