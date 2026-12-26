//! RFC-Draft §4 conformance tests: handshake, version negotiation, forward compatibility,
//! unknown properties/ops, open enums, feature negotiation, intersection, and event gating.

use std::time::Duration;

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, has_feature, provider_hello, provider_hello_with_role, start_captured_session,
    TestCase, TestEnv, TestOutcome, TestRequirements, SHORT_TIMEOUT,
};
use crate::validate::is_absent_or_null;
use crate::{check, try_fail, try_outcome};

pub fn tests() -> Vec<TestCase> {
    vec![
        TestCase {
            id: "s04_pre_hello_not_authorized_keeps_open",
            section: "§4.1",
            title: "Commands before hello return not_authorized while keeping connection open",
            rfc_ref: "RFC §4.1: Any command before successful hello fails with not_authorized; peer may then send hello.",
            req: TestRequirements::both(),
            run: test_pre_hello_not_authorized,
        },
        TestCase {
            id: "s04_hello_timeout_closes_connection",
            section: "§4.1",
            title: "Close connection if hello does not arrive within HELLO_TIMEOUT (5 s)",
            rfc_ref: "RFC §4.1 & §8.3: First command MUST arrive within HELLO_TIMEOUT (5 s) or Broker closes connection.",
            req: TestRequirements::consumer().with_timeout(),
            run: test_hello_timeout,
        },
        TestCase {
            id: "s04_hello_retry_on_invalid_arg_and_duplicate_invalid_state",
            section: "§4.1",
            title: "Keep connection open after invalid_argument on hello (incl. bad/missing major & features:null); duplicate hello returns invalid_state before inspecting payload",
            rfc_ref: "RFC §4.1, §6.1 & §7.1: missing/non-UInt32 major or features:null returns invalid_argument keeping connection open; duplicate hello fails invalid_state before inspecting major/payload.",
            req: TestRequirements::both(),
            run: test_hello_retry_and_duplicate,
        },
        TestCase {
            id: "s04_hello_major_not_zero_unsupported_version_and_close",
            section: "§4.1",
            title: "Inspect hello.major before 0.1 schema; reply unsupported_version and close if major != 0",
            rfc_ref: "RFC §4.1: Broker MUST inspect initial hello.major before 0.1 schema; if UInt32 major != 0 reply unsupported_version and close.",
            req: TestRequirements::both(),
            run: test_hello_major_not_zero,
        },
        TestCase {
            id: "s04_hello_minor_negotiation",
            section: "§4.1",
            title: "Negotiate effective_minor = min(broker_minor, peer_minor)",
            rfc_ref: "RFC §4.1: Negotiate effective_minor = min(broker_minor, peer_minor).",
            req: TestRequirements::consumer(),
            run: test_hello_minor_negotiation,
        },
        TestCase {
            id: "s04_ignore_unknown_object_properties",
            section: "§4.2",
            title: "Ignore unknown properties on every JSON object (forward compatibility)",
            rfc_ref: "RFC §4.2 rule 1: Decoders MUST ignore unrecognized properties on every JSON object.",
            req: TestRequirements::both_focus(),
            run: test_ignore_unknown_properties,
        },
        TestCase {
            id: "s04_open_enumerations_relayed",
            section: "§4.2",
            title: "Accept and relay unknown OpenCode values on open enumerations",
            rfc_ref: "RFC §4.2 rule 2: field_kind, StatusState, status.code, EndReply.code, EndedEvent.code are open OpenCode enums.",
            req: TestRequirements::both_focus(),
            run: test_open_enumerations,
        },
        TestCase {
            id: "s04_unknown_op_unsupported_operation_stays_open",
            section: "§4.2",
            title: "Unrecognized op after hello returns unsupported_operation and leaves connection open",
            rfc_ref: "RFC §4.2 rule 3: Unrecognized op after hello MUST fail with unsupported_operation while leaving connection open.",
            req: TestRequirements::both(),
            run: test_unknown_op,
        },
        TestCase {
            id: "s04_features_negotiation_and_unknown_extensions_omitted",
            section: "§4.3",
            title: "Omitted features defaults to []; unimplemented extensions/features omitted from HelloReply",
            rfc_ref: "RFC §4.3: Brokers MUST NOT advertise extensions they do not implement; negotiated subset <= requested.",
            req: TestRequirements::both(),
            run: test_features_negotiation_and_unknown_ext,
        },
        TestCase {
            id: "s04_features_intersection_and_capability_gated_events",
            section: "§4.3",
            title: "Active session features equal provider ∩ consumer; suppress unnegotiated events",
            rfc_ref: "RFC §4.2 rule 4, §4.3 & §5.4.6: Broker MUST NOT emit events gated by unnegotiated features.",
            req: TestRequirements::both_focus(),
            run: test_features_intersection_and_gating,
        },
        TestCase {
            id: "s04_unnegotiated_feature_commands_and_asymmetric_context",
            section: "§4.3",
            title: "Reject unnegotiated feature commands with unsupported_feature; withhold context if Provider lacks it",
            rfc_ref: "RFC §4.3 & §5.4.6: Sender commands require feature in sender hello; end requires intersection; context withheld if Provider lacks it.",
            req: TestRequirements::both_focus(),
            run: test_unnegotiated_commands_and_asymmetric_context,
        },
        TestCase {
            id: "s04_live_transcript_edit_requires_live_transcript",
            section: "§4.3",
            title: "Never negotiate live_transcript_edit without live_transcript on Consumer, Capture Provider, or Processor",
            rfc_ref: "RFC §4.3: Brokers MUST NOT negotiate live_transcript_edit unless live_transcript is also negotiated on that connection.",
            req: TestRequirements::both(),
            run: test_live_transcript_edit_dependency,
        },
    ]
}

fn test_pre_hello_not_authorized(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    try_fail!(c.call_err(json!({ "op": "query_active" }), "not_authorized", SHORT_TIMEOUT));
    // Connection remains open for valid hello
    try_fail!(consumer_hello(&mut c, "org.test.pre", "Pre", &[]));

    let mut p = try_fail!(env.connect_provider());
    try_fail!(p.call_err(json!({ "op": "begin" }), "not_authorized", SHORT_TIMEOUT));
    try_fail!(provider_hello(&mut p, "Pre Provider", &[]));
    TestOutcome::Pass
}

fn test_hello_timeout(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    // Wait up to 7.5s for HELLO_TIMEOUT (5s)
    try_fail!(c.expect_closed(Duration::from_millis(7500), None));
    TestOutcome::Pass
}

fn test_hello_retry_and_duplicate(env: &mut TestEnv) -> TestOutcome {
    // Consumer: invalid initial hellos (missing fields, missing/non-UInt32 major, features:null)
    // MUST return invalid_argument and leave the connection open until HELLO_TIMEOUT.
    let mut c = try_fail!(env.connect_consumer());
    let bad_consumer_hellos = [
        json!({ "op": "hello", "major": 0, "minor": 1 }),
        json!({ "op": "hello", "minor": 1, "application": { "id": "org.test.retry", "name": "Retry" } }),
        json!({ "op": "hello", "major": null, "minor": 1, "application": { "id": "org.test.retry", "name": "Retry" } }),
        json!({ "op": "hello", "major": "0", "minor": 1, "application": { "id": "org.test.retry", "name": "Retry" } }),
        json!({ "op": "hello", "major": -1, "minor": 1, "application": { "id": "org.test.retry", "name": "Retry" } }),
        json!({ "op": "hello", "major": 0.5, "minor": 1, "application": { "id": "org.test.retry", "name": "Retry" } }),
        json!({ "op": "hello", "major": 4294967296_u64, "minor": 1, "application": { "id": "org.test.retry", "name": "Retry" } }),
        json!({ "op": "hello", "major": true, "minor": 1, "application": { "id": "org.test.retry", "name": "Retry" } }),
        json!({ "op": "hello", "major": 0, "minor": 1, "application": { "id": "org.test.retry", "name": "Retry" }, "features": null }),
    ];
    for (i, cmd) in bad_consumer_hellos.iter().enumerate() {
        try_fail!(c
            .call_err(cmd.clone(), "invalid_argument", SHORT_TIMEOUT)
            .map_err(|e| format!("Consumer bad hello #{i} should return invalid_argument and stay open: {e}")));
    }
    try_fail!(consumer_hello(&mut c, "org.test.retry", "Retry", &[]));

    // Duplicate hello after success MUST return invalid_state BEFORE inspecting major/payload
    // and keep the connection open (§4.1).
    let dup_consumer_hellos = [
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.retry", "name": "Retry" }
        }),
        json!({ "op": "hello", "major": 1, "minor": 0 }),
        json!({ "op": "hello", "major": 2, "minor": 0 }),
        json!({ "op": "hello" }),
    ];
    for (i, cmd) in dup_consumer_hellos.iter().enumerate() {
        try_fail!(c
            .call_err(cmd.clone(), "invalid_state", SHORT_TIMEOUT)
            .map_err(|e| format!("Consumer duplicate hello #{i} should return invalid_state: {e}")));
    }
    // Connection stays open after invalid_state
    try_fail!(c.call_err(json!({ "op": "nonexistent" }), "unsupported_operation", SHORT_TIMEOUT));

    // Provider: same invalid initial hellos + duplicate hello checks
    let mut p = try_fail!(env.connect_provider());
    let bad_provider_hellos = [
        json!({ "op": "hello", "major": 0, "minor": 1 }),
        json!({ "op": "hello", "minor": 1, "name": "Retry Provider" }),
        json!({ "op": "hello", "major": null, "minor": 1, "name": "Retry Provider" }),
        json!({ "op": "hello", "major": "0", "minor": 1, "name": "Retry Provider" }),
        json!({ "op": "hello", "major": -1, "minor": 1, "name": "Retry Provider" }),
        json!({ "op": "hello", "major": 0.5, "minor": 1, "name": "Retry Provider" }),
        json!({ "op": "hello", "major": 4294967296_u64, "minor": 1, "name": "Retry Provider" }),
        json!({ "op": "hello", "major": 0, "minor": 1, "name": "Retry Provider", "features": null }),
    ];
    for (i, cmd) in bad_provider_hellos.iter().enumerate() {
        try_fail!(p
            .call_err(cmd.clone(), "invalid_argument", SHORT_TIMEOUT)
            .map_err(|e| format!("Provider bad hello #{i} should return invalid_argument and stay open: {e}")));
    }
    try_fail!(provider_hello(&mut p, "Retry Provider", &[]));

    let dup_provider_hellos = [
        json!({ "op": "hello", "major": 0, "minor": 1, "name": "Retry Provider" }),
        json!({ "op": "hello", "major": 1, "minor": 0 }),
        json!({ "op": "hello", "major": 2, "minor": 0 }),
        json!({ "op": "hello" }),
    ];
    for (i, cmd) in dup_provider_hellos.iter().enumerate() {
        try_fail!(p
            .call_err(cmd.clone(), "invalid_state", SHORT_TIMEOUT)
            .map_err(|e| format!("Provider duplicate hello #{i} should return invalid_state: {e}")));
    }
    try_fail!(p.call_err(json!({ "op": "nonexistent" }), "unsupported_operation", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_hello_major_not_zero(env: &mut TestEnv) -> TestOutcome {
    // Deliberately omit 0.1 `application` / `name` to prove Broker inspects `major` BEFORE 0.1 schema (§4.1)!
    for major in [1u64, 2u64, 99u64] {
        let mut c = try_fail!(env.connect_consumer());
        try_fail!(c.call_err(
            json!({ "op": "hello", "major": major, "minor": 0 }),
            "unsupported_version",
            SHORT_TIMEOUT,
        ).map_err(|e| format!("Consumer hello(major={major}) failed: {e}")));
        try_fail!(c.expect_closed(SHORT_TIMEOUT, None)
            .map_err(|e| format!("Consumer hello(major={major}) did not close connection: {e}")));

        let mut p = try_fail!(env.connect_provider());
        try_fail!(p.call_err(
            json!({ "op": "hello", "major": major, "minor": 0 }),
            "unsupported_version",
            SHORT_TIMEOUT,
        ).map_err(|e| format!("Provider hello(major={major}) failed: {e}")));
        try_fail!(p.expect_closed(SHORT_TIMEOUT, None)
            .map_err(|e| format!("Provider hello(major={major}) did not close connection: {e}")));
    }

    // Also test major=1 with complete 0.1 fields -> unsupported_version + close.
    let mut c_full = try_fail!(env.connect_consumer());
    try_fail!(c_full.call_err(
        json!({
            "op": "hello", "major": 1, "minor": 0,
            "application": { "id": "org.test.v1", "name": "V1" }
        }),
        "unsupported_version",
        SHORT_TIMEOUT,
    ));
    try_fail!(c_full.expect_closed(SHORT_TIMEOUT, None));

    let mut p_full = try_fail!(env.connect_provider());
    try_fail!(p_full.call_err(
        json!({ "op": "hello", "major": 1, "minor": 0, "name": "V1 Provider" }),
        "unsupported_version",
        SHORT_TIMEOUT,
    ));
    try_fail!(p_full.expect_closed(SHORT_TIMEOUT, None));
    TestOutcome::Pass
}

fn test_hello_minor_negotiation(env: &mut TestEnv) -> TestOutcome {
    // peer_minor = 0 -> effective_minor = 0
    let mut c0 = try_fail!(env.connect_consumer());
    let (ok0, _) = try_fail!(c0.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 0,
            "application": { "id": "org.test.minor", "name": "Minor0" }
        }),
        SHORT_TIMEOUT,
    ));
    check!(
        ok0.get("major").and_then(Value::as_u64) == Some(0)
            && ok0.get("minor").and_then(Value::as_u64) == Some(0),
        "peer_minor=0 must negotiate major=0, effective_minor=0, got {ok0}"
    );

    // peer_minor = 1 -> effective_minor <= 1 (and == min(broker_minor, 1))
    let mut c1 = try_fail!(env.connect_consumer());
    let (ok1, _) = try_fail!(c1.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.minor", "name": "Minor1" }
        }),
        SHORT_TIMEOUT,
    ));
    let eff1 = try_fail!(ok1
        .get("minor")
        .and_then(Value::as_u64)
        .ok_or("HelloReply missing minor"));
    check!(
        ok1.get("major").and_then(Value::as_u64) == Some(0) && eff1 <= 1,
        "peer_minor=1 must negotiate major=0, effective_minor <= 1, got {ok1}"
    );

    // peer_minor = 99 -> effective_minor = broker_minor (>= 1 and <= 99, matching endpoint.json.minor)
    let mut c99 = try_fail!(env.connect_consumer());
    let (ok99, _) = try_fail!(c99.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 99,
            "application": { "id": "org.test.minor", "name": "Minor99" }
        }),
        SHORT_TIMEOUT,
    ));
    let eff99 = try_fail!(ok99
        .get("minor")
        .and_then(Value::as_u64)
        .ok_or("HelloReply missing minor"));
    check!(
        ok99.get("major").and_then(Value::as_u64) == Some(0) && (1..=99).contains(&eff99),
        "peer_minor=99 must negotiate major=0, effective_minor in 1..=99, got {ok99}"
    );
    check!(
        eff1 == eff99.min(1),
        "peer_minor=1 effective_minor ({eff1}) != min(broker_minor={eff99}, 1)"
    );
    if let Some(ep_minor) = env.ep.broker_minor {
        check!(
            eff99 == (ep_minor as u64).min(99),
            "effective_minor {eff99} != min(endpoint.json broker_minor {ep_minor}, 99)"
        );
        check!(
            eff1 == (ep_minor as u64).min(1),
            "peer_minor=1 effective_minor {eff1} != min(endpoint.json broker_minor {ep_minor}, 1)"
        );
    }
    TestOutcome::Pass
}

fn test_ignore_unknown_properties(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let (cok, _) = try_fail!(c.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1, "x_future_hello": true,
            "application": { "id": "org.test.unk", "name": "Unk", "x_future_app": [1, 2] },
            "features": ["visualization", "live_transcript", "context"]
        }),
        SHORT_TIMEOUT,
    ));
    let (pok, _) = try_fail!(p.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1, "name": "Unk Provider",
            "x_future_provider": "ignored",
            "features": ["visualization", "live_transcript", "context"]
        }),
        SHORT_TIMEOUT,
    ));
    let c_has_ctx = cok
        .pointer("/features")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|v| v == "context"));
    let p_has_vis = pok
        .pointer("/features")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|v| v == "visualization"));
    let p_has_lt = pok
        .pointer("/features")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|v| v == "live_transcript"));

    try_outcome!(env.focus_app(&app));

    let mut start_cmd = json!({ "op": "start", "x_future_start": 42 });
    if c_has_ctx {
        start_cmd["context"] = json!({
            "field_kind": "plain_text",
            "items": [{ "kind": "reference", "text": "ref", "x_future_item": 1 }],
            "x_future_ctx": "ok"
        });
    }
    let start_id = try_fail!(c.send_cmd(start_cmd));
    let (ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(ev.get("session").and_then(Value::as_str).ok_or("missing session")).to_string();

    try_fail!(p.call_ok(
        json!({ "op": "start_result", "session": sid, "accepted": true, "x_extra": 1 }),
        SHORT_TIMEOUT,
    ));
    let (rep, _) = try_fail!(c.read_reply(start_id, SHORT_TIMEOUT));
    check!(rep.get("ok").is_some(), "start with unknown props failed: {rep}");

    if p_has_vis {
        try_fail!(p.call_ok(
            json!({
                "op": "visualization", "session": sid, "x_v": 1,
                "frame": { "level": 0.5, "bands": [0.2], "x_frame": true }
            }),
            SHORT_TIMEOUT,
        ));
    }
    if p_has_lt {
        try_fail!(p.call_ok(
            json!({
                "op": "live_transcript", "session": sid, "x_lt": 1,
                "transcript": { "revision": 1, "stable": "hi", "tentative": "", "x_t": 2 }
            }),
            SHORT_TIMEOUT,
        ));
    }
    try_fail!(p.call_ok(
        json!({
            "op": "status", "session": sid,
            "status": { "phase": "processing", "state": "ok", "x_st": "abc" }
        }),
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(
        json!({
            "op": "complete", "session": sid, "x_c": 1,
            "transcript": { "text": "done", "x_tr": "extra" }
        }),
        SHORT_TIMEOUT,
    ));
    try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    try_fail!(c.call_ok(
        json!({ "op": "ack", "session": sid, "applied": true, "x_ack": 9 }),
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_open_enumerations(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(
        &mut c,
        "org.test.enum",
        "Enum",
        &["context", "end_intent"]
    ));
    let pf = try_fail!(provider_hello(&mut p, "Enum Provider", &["context", "end_intent"]));
    try_outcome!(env.focus_app(&app));

    let ctx = if has_feature(&cf, "context") {
        Some(json!({
            "field_kind": "custom_spreadsheet_cell",
            "language": "custom_dsl_lang",
            "items": [
                { "kind": "custom_diff_hunk", "language": "custom_patch", "text": "+line" }
            ]
        }))
    } else {
        None
    };
    let (sid, _, start_ev) = try_fail!(start_captured_session(&mut c, &mut p, ctx));
    if has_feature(&cf, "context") && has_feature(&pf, "context") {
        check!(
            start_ev.pointer("/context/field_kind").and_then(Value::as_str)
                == Some("custom_spreadsheet_cell")
                && start_ev.pointer("/context/language").and_then(Value::as_str)
                    == Some("custom_dsl_lang")
                && start_ev
                    .pointer("/context/items/0/kind")
                    .and_then(Value::as_str)
                    == Some("custom_diff_hunk"),
            "custom open-enum DictationContext fields not relayed: {start_ev}"
        );
    }

    // Open StatusState and status.code
    try_fail!(p.call_ok(
        json!({
            "op": "status", "session": sid,
            "status": { "phase": "capturing", "state": "custom_warming", "code": "custom_gpu_init" }
        }),
        SHORT_TIMEOUT,
    ));
    let (st_ev, _) = try_fail!(c.expect_event("status", SHORT_TIMEOUT));
    check!(
        st_ev.pointer("/status/state").and_then(Value::as_str) == Some("custom_warming")
            && st_ev.pointer("/status/code").and_then(Value::as_str) == Some("custom_gpu_init")
            && st_ev.pointer("/status/stalled").and_then(Value::as_bool) == Some(false),
        "open status enum not relayed cleanly: {st_ev}"
    );

    // Open EndReply.code
    if has_feature(&cf, "end_intent") && has_feature(&pf, "end_intent") {
        let end_id = try_fail!(c.send_cmd(json!({ "op": "end", "session": sid })));
        let (er, _) = try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
        let rid = try_fail!(er.get("request_id").and_then(Value::as_u64).ok_or("no request_id"));
        try_fail!(p.call_ok(
            json!({
                "op": "resolve_end", "session": sid, "request_id": rid,
                "accepted": false, "code": "custom_ptt_locked"
            }),
            SHORT_TIMEOUT,
        ));
        let (end_rep, _) = try_fail!(c.read_reply(end_id, SHORT_TIMEOUT));
        check!(
            end_rep.pointer("/ok/accepted").and_then(Value::as_bool) == Some(false)
                && end_rep.pointer("/ok/code").and_then(Value::as_str) == Some("custom_ptt_locked"),
            "open EndReply.code not relayed: {end_rep}"
        );
    }

    // Open EndedEvent.code via cancel
    try_fail!(p.call_ok(
        json!({ "op": "cancel", "session": sid, "code": "custom_hotkey_abort" }),
        SHORT_TIMEOUT,
    ));
    let (ended, _) = try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    check!(
        ended.get("code").and_then(Value::as_str) == Some("custom_hotkey_abort"),
        "open ended.code not relayed: {ended}"
    );
    TestOutcome::Pass
}

fn test_unknown_op(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    try_fail!(consumer_hello(&mut c, "org.test.unkop", "UnkOp", &[]));
    try_fail!(c.call_err(
        json!({ "op": "future_magic_op", "arg": 123 }),
        "unsupported_operation",
        SHORT_TIMEOUT,
    ));
    // Connection MUST stay open
    let qa_id = try_fail!(c.send_cmd(json!({ "op": "query_active" })));
    let (rep, _) = try_fail!(c.read_reply(qa_id, SHORT_TIMEOUT));
    check!(
        rep.get("ok").is_some() || rep.get("error").is_some(),
        "Consumer connection closed after unsupported_operation"
    );

    let mut p = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p, "UnkOp Provider", &[]));
    try_fail!(p.call_err(
        json!({ "op": "future_provider_op" }),
        "unsupported_operation",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({ "op": "heartbeat", "session": "no-such-session" }),
        "unknown_session",
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_features_negotiation_and_unknown_ext(env: &mut TestEnv) -> TestOutcome {
    // Omitting `features` -> empty list
    let mut c1 = try_fail!(env.connect_consumer());
    let (ok1, _) = try_fail!(c1.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.feat", "name": "Feat" }
        }),
        SHORT_TIMEOUT,
    ));
    check!(
        ok1.get("features").and_then(Value::as_array).is_some_and(Vec::is_empty),
        "omitting features must negotiate [], got {ok1}"
    );

    // Unknown extension & unknown open-code feature MUST NOT be advertised
    let mut c2 = try_fail!(env.connect_consumer());
    let feats = try_fail!(consumer_hello(
        &mut c2,
        "org.test.feat",
        "Feat",
        &[
            "visualization",
            "future_unimplemented_feature",
            "org.ddp-conformance.nonexistent_ext@1",
        ]
    ));
    check!(
        !has_feature(&feats, "future_unimplemented_feature")
            && !has_feature(&feats, "org.ddp-conformance.nonexistent_ext@1"),
        "Broker advertised unimplemented feature/extension: {feats:?}"
    );

    let mut p = try_fail!(env.connect_provider());
    let pfeats = try_fail!(provider_hello(
        &mut p,
        "Feat Provider",
        &["org.ddp-conformance.nonexistent_ext@1"]
    ));
    check!(
        pfeats.is_empty(),
        "Broker advertised unimplemented extension to Provider: {pfeats:?}"
    );
    TestOutcome::Pass
}

fn test_features_intersection_and_gating(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.gate", "Gate", &["live_transcript"]));
    let pf = try_fail!(provider_hello(
        &mut p,
        "Gate Provider",
        &["visualization", "live_transcript"]
    ));
    if !has_feature(&pf, "visualization") || !has_feature(&pf, "live_transcript") || !has_feature(&cf, "live_transcript") {
        return TestOutcome::Skip("Broker did not negotiate visualization + live_transcript".into());
    }
    try_outcome!(env.focus_app(&app));

    let (sid, snap, start_ev) = try_fail!(start_captured_session(&mut c, &mut p, None));
    let snap_feats = snap["features"].as_array().unwrap();
    let start_feats = start_ev["features"].as_array().unwrap();
    check!(
        snap_feats.len() == 1 && snap_feats[0] == "live_transcript",
        "SessionSnapshot.features must be intersection ['live_transcript'], got {snap_feats:?}"
    );
    check!(
        start_feats.len() == 1 && start_feats[0] == "live_transcript",
        "start_session.features must be intersection ['live_transcript'], got {start_feats:?}"
    );

    // Provider sends visualization: MUST succeed on Provider, MUST NOT reach Consumer
    try_fail!(p.call_ok(
        json!({ "op": "visualization", "session": sid, "frame": { "level": 0.7 } }),
        SHORT_TIMEOUT,
    ));
    // Provider sends live_transcript: MUST reach Consumer (and no visualization precedes it)
    try_fail!(p.call_ok(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 1, "stable": "hello", "tentative": "" }
        }),
        SHORT_TIMEOUT,
    ));
    let (lt_ev, skipped) = try_fail!(c.expect_event("live_transcript", SHORT_TIMEOUT));
    check!(
        skipped.is_empty(),
        "Broker leaked unnegotiated event before live_transcript: {skipped:?}"
    );
    check!(
        lt_ev.pointer("/transcript/stable").and_then(Value::as_str) == Some("hello"),
        "unexpected live_transcript: {lt_ev}"
    );

    try_fail!(p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(c.expect_event("ended", SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_unnegotiated_commands_and_asymmetric_context(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    // Consumer negotiates ["context", "end_intent"], Provider negotiates []
    let cf = try_fail!(consumer_hello(
        &mut c,
        "org.test.asym",
        "Asym",
        &["context", "end_intent"]
    ));
    try_fail!(provider_hello(&mut p, "Asym Provider", &[]));
    try_outcome!(env.focus_app(&app));

    // Consumer sends start WITH context (if Broker permitted context for Consumer):
    // must succeed, while Provider MUST NOT receive `context` in start_session!
    let start_ctx = if has_feature(&cf, "context") {
        Some(json!({ "field_kind": "code", "before_cursor": "let x = " }))
    } else {
        None
    };
    let (sid, _, start_ev) = try_fail!(start_captured_session(&mut c, &mut p, start_ctx));
    check!(
        is_absent_or_null(&start_ev, "context"),
        "Broker forwarded context to Provider that did not negotiate context: {start_ev}"
    );

    // Provider with features: [] MUST fail visualization and live_transcript with unsupported_feature
    try_fail!(p.call_err(
        json!({ "op": "visualization", "session": sid, "frame": { "level": 0.5 } }),
        "unsupported_feature",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_err(
        json!({
            "op": "live_transcript", "session": sid,
            "transcript": { "revision": 1, "stable": "a", "tentative": "" }
        }),
        "unsupported_feature",
        SHORT_TIMEOUT,
    ));

    // Consumer `end` MUST fail with unsupported_feature because Provider lacks end_intent!
    try_fail!(c.call_err(
        json!({ "op": "end", "session": sid }),
        "unsupported_feature",
        SHORT_TIMEOUT,
    ));

    // Consumer mid-session `context` succeeds when Consumer has context, but Provider receives NO context event
    if has_feature(&cf, "context") {
        try_fail!(c.call_ok(
            json!({
                "op": "context", "session": sid,
                "context": { "field_kind": "chat" }
            }),
            SHORT_TIMEOUT,
        ));
        try_fail!(p.expect_silence(Duration::from_millis(150)));
    }
    try_fail!(c.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT));
    try_fail!(p.expect_event("ended", SHORT_TIMEOUT));

    // Consumer without context feature MUST fail start(context) and context command with unsupported_feature
    let mut c2 = try_fail!(app.connect());
    try_fail!(consumer_hello(&mut c2, "org.test.noctx", "NoCtx", &[]));
    try_fail!(c2.call_err(
        json!({ "op": "start", "context": { "field_kind": "chat" } }),
        "unsupported_feature",
        SHORT_TIMEOUT,
    ));
    let (sid2, _, _) = try_fail!(start_captured_session(&mut c2, &mut p, None));
    try_fail!(c2.call_err(
        json!({ "op": "context", "session": sid2, "context": { "field_kind": "chat" } }),
        "unsupported_feature",
        SHORT_TIMEOUT,
    ));
    try_fail!(c2.call_ok(json!({ "op": "cancel", "session": sid2 }), SHORT_TIMEOUT));
    TestOutcome::Pass
}

fn test_live_transcript_edit_dependency(env: &mut TestEnv) -> TestOutcome {
    // 1) Consumer advertising live_transcript_edit without live_transcript
    let mut c = try_fail!(env.connect_consumer());
    let cf = try_fail!(consumer_hello(
        &mut c,
        "org.test.ltedep",
        "LTEDep",
        &["live_transcript_edit", "context"]
    ));
    check!(
        !has_feature(&cf, "live_transcript_edit"),
        "Consumer negotiated live_transcript_edit without live_transcript: {cf:?}"
    );

    // 2) Capture Provider advertising live_transcript_edit without live_transcript
    let mut p_cap = try_fail!(env.connect_provider());
    let pf_cap = try_fail!(provider_hello_with_role(
        &mut p_cap,
        "LTEDep Capture",
        Some("capture"),
        &["live_transcript_edit", "visualization"]
    ));
    check!(
        !has_feature(&pf_cap, "live_transcript_edit"),
        "Capture Provider negotiated live_transcript_edit without live_transcript: {pf_cap:?}"
    );

    // 3) Processor Provider advertising live_transcript_edit without live_transcript
    let mut p_proc = try_fail!(env.connect_provider());
    let pf_proc = try_fail!(provider_hello_with_role(
        &mut p_proc,
        "LTEDep Processor",
        Some("processor"),
        &["live_transcript_edit", "context"]
    ));
    check!(
        !has_feature(&pf_proc, "live_transcript_edit"),
        "Processor Provider negotiated live_transcript_edit without live_transcript: {pf_proc:?}"
    );
    TestOutcome::Pass
}
