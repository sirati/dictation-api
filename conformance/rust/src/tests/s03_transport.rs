//! RFC-Draft §3 conformance tests: discovery, Unix permissions, split sockets, raw NDJSON
//! framing, MAX_FRAME_BYTES, duplicate in-flight IDs, ordering, queue coalescing, and shutdown.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, has_feature, provider_hello, start_captured_session, TestCase, TestEnv,
    TestOutcome, TestRequirements, SHORT_TIMEOUT,
};
use crate::validate::{validate_target_binding, MAX_FRAME_BYTES};
use crate::{check, try_fail, try_outcome};

pub fn tests() -> Vec<TestCase> {
    vec![
        TestCase {
            id: "s03_endpoint_discovery_and_unix_perms",
            section: "§3.2",
            title: "Verify endpoint.json schema, 0700 directory, 0600 file/sockets, and split paths",
            rfc_ref: "RFC §3.1 & §3.2: Dir owned by user with mode 0700; endpoint.json and Unix sockets 0600; distinct consumer/provider endpoints.",
            req: TestRequirements::both().with_endpoint(),
            run: test_endpoint_discovery_and_unix_perms,
        },
        TestCase {
            id: "s03_split_consumer_provider_endpoints",
            section: "§3.1",
            title: "Consumer and Provider endpoints enforce separate hello schemas",
            rfc_ref: "RFC §3.1: Separate Consumer and Provider endpoints speak separate protocols.",
            req: TestRequirements::both(),
            run: test_split_endpoints,
        },
        TestCase {
            id: "s03_framing_invalid_utf8_before_lf_closes",
            section: "§3.5",
            title: "Split on raw 0x0A before UTF-8 decode and close on invalid UTF-8",
            rfc_ref: "RFC §3.5: Split on raw %x0A before UTF-8/JSON decode; any framing error closes connection.",
            req: TestRequirements::consumer(),
            run: test_framing_invalid_utf8_closes,
        },
        TestCase {
            id: "s03_framing_malformed_json_and_non_object_closes",
            section: "§3.5",
            title: "Close connection on malformed JSON, empty line, and non-object top-level JSON",
            rfc_ref: "RFC §3.5: Each frame MUST parse as one I-JSON object; framing errors close the connection.",
            req: TestRequirements::consumer(),
            run: test_framing_malformed_json_closes,
        },
        TestCase {
            id: "s03_framing_raw_cr_rejected_and_htab_accepted",
            section: "§3.5",
            title: "Reject raw CR (0x0D) and raw C0 control bytes; accept HTAB (0x09)",
            rfc_ref: "RFC §3.5: frame-octet = %x09 / %x20-FF (no CR %x0D or LF %x0A).",
            req: TestRequirements::consumer(),
            run: test_framing_cr_and_htab,
        },
        TestCase {
            id: "s03_max_frame_bytes_exact_and_over",
            section: "§3.5",
            title: "Accept exact 1048576-octet frame (incl. LF) and close on 1048577 octets",
            rfc_ref: "RFC §3.5 & §8.3: Enforce MAX_FRAME_BYTES (1048576 octets incl. LF) before UTF-8/JSON decode.",
            req: TestRequirements::consumer(),
            run: test_max_frame_bytes,
        },
        TestCase {
            id: "s03_flat_mutually_exclusive_envelopes",
            section: "§3.5",
            title: "Close connection immediately on peer-sent non-command envelopes",
            rfc_ref: "RFC §3.5: Peer-sent frame lacking UInt32 id or String op, or including ok/error/event, is a protocol error closing the connection immediately.",
            req: TestRequirements::consumer(),
            run: test_flat_mutually_exclusive_envelopes,
        },
        TestCase {
            id: "s03_duplicate_inflight_id_closes_and_reuse_after_reply_ok",
            section: "§3.5",
            title: "Allow id reuse after reply; close connection on duplicate in-flight command id",
            rfc_ref: "RFC §3.5: Reusing an id with a reply still in flight is a protocol error and closes the connection.",
            req: TestRequirements::both_focus(),
            run: test_duplicate_inflight_id,
        },
        TestCase {
            id: "s03_fifo_initiation_and_out_of_order_async_replies",
            section: "§3.5",
            title: "Commands initiate in FIFO order; pipelined async replies can complete out of order",
            rfc_ref: "RFC §3.5: FIFO command initiation; start/end wait asynchronously so replies may complete out of order correlated by id.",
            req: TestRequirements::both_focus(),
            run: test_fifo_and_out_of_order_replies,
        },
        TestCase {
            id: "s03_response_before_caused_event_ordering",
            section: "§3.5",
            title: "Enqueue response before events caused by that request on the same connection",
            rfc_ref: "RFC §3.5 & §7.2: Response to begin MUST arrive before target_updated(captured=false).",
            req: TestRequirements::provider(),
            run: test_response_before_caused_event,
        },
        TestCase {
            id: "s03_outbound_queue_coalescing_and_non_droppable_control",
            section: "§3.5",
            title: "Coalesce bursty visualization updates while preserving non-droppable lifecycle events",
            rfc_ref: "RFC §3.5: Undelivered visualization may be replaced; control/lifecycle events MUST NEVER be dropped.",
            req: TestRequirements::both_focus(),
            run: test_outbound_queue_coalescing,
        },
        TestCase {
            id: "s03_graceful_broker_shutdown_disconnected_event",
            section: "§3.5",
            title: "Emit disconnected(broker_shutdown) before clean EOF on graceful Broker shutdown",
            rfc_ref: "RFC §3.5 & §8.2: Graceful shutdown emits disconnected(code: broker_shutdown) before closing.",
            req: TestRequirements::both().with_shutdown(),
            run: test_graceful_shutdown,
        },
    ]
}

fn current_uid() -> Result<u32, String> {
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|e| format!("failed to read /proc/self uid: {e}"))
}

fn test_endpoint_discovery_and_unix_perms(env: &mut TestEnv) -> TestOutcome {
    let ep_path = try_fail!(env
        .ep
        .endpoint_path
        .as_deref()
        .ok_or("endpoint.json not found"));
    let my_uid = try_fail!(current_uid());

    let dir = try_fail!(ep_path.parent().ok_or("endpoint.json has no parent dir"));
    let dir_meta = try_fail!(fs::metadata(dir).map_err(|e| format!("stat dir: {e}")));
    check!(
        dir_meta.uid() == my_uid,
        "runtime dir {} owned by uid {}, expected {}",
        dir.display(),
        dir_meta.uid(),
        my_uid
    );
    let dir_mode = dir_meta.mode() & 0o777;
    check!(
        dir_mode == 0o700,
        "runtime dir {} mode is {:04o}, MUST be 0700",
        dir.display(),
        dir_mode
    );

    let file_meta = try_fail!(fs::metadata(ep_path).map_err(|e| format!("stat endpoint.json: {e}")));
    let file_mode = file_meta.mode() & 0o777;
    check!(
        file_mode == 0o600,
        "endpoint.json mode is {:04o}, MUST be 0600",
        file_mode
    );

    let c_sock = try_fail!(env.consumer_sock());
    let p_sock = try_fail!(env.provider_sock());
    check!(
        c_sock != p_sock,
        "consumer and provider sockets MUST be distinct endpoints ({})",
        c_sock.display()
    );
    for (label, sock) in [("consumer", c_sock), ("provider", p_sock)] {
        let sm = try_fail!(fs::metadata(sock).map_err(|e| format!("stat {label} sock: {e}")));
        let mode = sm.mode() & 0o777;
        check!(
            mode == 0o600,
            "{label} socket {} mode is {:04o}, MUST be 0600",
            sock.display(),
            mode
        );
    }
    TestOutcome::Pass
}

fn test_split_endpoints(env: &mut TestEnv) -> TestOutcome {
    // Provider hello on Consumer socket must fail
    let mut c = try_fail!(env.connect_consumer());
    try_fail!(c.call_err(
        json!({ "op": "hello", "major": 0, "minor": 1, "name": "Wrong Socket Provider" }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    // Consumer hello on Provider socket must fail
    let mut p = try_fail!(env.connect_provider());
    try_fail!(p.call_err(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.wrong.sock", "name": "Wrong" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_framing_invalid_utf8_closes(env: &mut TestEnv) -> TestOutcome {
    // Before hello
    let mut c = try_fail!(env.connect_consumer());
    try_fail!(c.write_raw(&[0x7B, 0xFF, 0xFE, 0x80, 0x7D, b'\n']));
    try_fail!(c.expect_closed(SHORT_TIMEOUT, Some("protocol_error")));

    // After valid hello
    let mut c2 = try_fail!(env.connect_consumer());
    try_fail!(consumer_hello(&mut c2, "org.test.utf8frame", "UTF8", &[]));
    try_fail!(c2.write_raw(b"{\"id\":2,\"op\":\"query_active\",\"x\":\"\xFF\xFE\"}\n"));
    try_fail!(c2.expect_closed(SHORT_TIMEOUT, Some("protocol_error")));
    TestOutcome::Pass
}

fn test_framing_malformed_json_closes(env: &mut TestEnv) -> TestOutcome {
    let cases: &[&[u8]] = &[
        b"\n",
        b"{not valid json}\n",
        b"[]\n",
        b"\"just a string\"\n",
        b"42\n",
        b"null\n",
    ];
    for (i, raw) in cases.iter().enumerate() {
        let mut c = try_fail!(env.connect_consumer());
        try_fail!(c.write_raw(raw));
        try_fail!(c.expect_closed(SHORT_TIMEOUT, Some("protocol_error"))
            .map_err(|e| format!("malformed frame #{i} did not close connection: {e}")));
    }
    TestOutcome::Pass
}

fn test_framing_cr_and_htab(env: &mut TestEnv) -> TestOutcome {
    // Raw CRLF must close connection
    let mut c1 = try_fail!(env.connect_consumer());
    try_fail!(c1.write_raw(
        b"{\"id\":1,\"op\":\"hello\",\"major\":0,\"minor\":1,\"application\":{\"id\":\"a\",\"name\":\"A\"}}\r\n"
    ));
    try_fail!(c1.expect_closed(SHORT_TIMEOUT, Some("protocol_error")));

    // Embedded raw CR before LF must close connection
    let mut c2 = try_fail!(env.connect_consumer());
    try_fail!(c2.write_raw(
        b"{\"id\":1,\r\"op\":\"hello\",\"major\":0,\"minor\":1,\"application\":{\"id\":\"a\",\"name\":\"A\"}}\n"
    ));
    try_fail!(c2.expect_closed(SHORT_TIMEOUT, Some("protocol_error")));

    // Raw NUL byte must close connection
    let mut c3 = try_fail!(env.connect_consumer());
    try_fail!(c3.write_raw(b"{\"id\":1,\x00\"op\":\"query_active\"}\n"));
    try_fail!(c3.expect_closed(SHORT_TIMEOUT, Some("protocol_error")));

    // Raw HTAB (0x09) is allowed by frame-octet and JSON whitespace
    let mut c4 = try_fail!(env.connect_consumer());
    try_fail!(c4.write_raw(
        b"{\t\"id\":1,\t\"op\":\"hello\",\t\"major\":0,\t\"minor\":1,\t\"application\":{\"id\":\"org.test.tab\",\"name\":\"Tab\"}\t}\n"
    ));
    let (reply, _) = try_fail!(c4.read_reply(1, SHORT_TIMEOUT));
    check!(reply.get("ok").is_some(), "HTAB-formatted hello failed: {reply}");
    TestOutcome::Pass
}

fn test_max_frame_bytes(env: &mut TestEnv) -> TestOutcome {
    // 1) Exact 1048576 octets including LF -> MUST succeed
    let base = "{\"id\":1,\"op\":\"hello\",\"major\":0,\"minor\":1,\"application\":{\"id\":\"org.test.max\",\"name\":\"Max\"}}";
    let mut exact = Vec::with_capacity(MAX_FRAME_BYTES);
    exact.extend_from_slice(base.as_bytes());
    exact.resize(MAX_FRAME_BYTES - 1, b' ');
    exact.push(b'\n');
    check!(exact.len() == MAX_FRAME_BYTES, "exact frame len");

    let mut c1 = try_fail!(env.connect_consumer());
    try_fail!(c1.write_raw(&exact));
    let (reply, _) = try_fail!(c1.read_reply(1, SHORT_TIMEOUT));
    check!(
        reply.get("ok").is_some(),
        "exact MAX_FRAME_BYTES (1048576) frame failed: {reply}"
    );

    // 2) 1048577 octets including LF -> MUST close connection
    let mut over = Vec::with_capacity(MAX_FRAME_BYTES + 1);
    over.extend_from_slice(base.as_bytes());
    over.resize(MAX_FRAME_BYTES, b' ');
    over.push(b'\n');
    let mut c2 = try_fail!(env.connect_consumer());
    let _ = c2.write_raw(&over); // broker may close mid-write
    try_fail!(c2.expect_closed(SHORT_TIMEOUT, Some("protocol_error")));

    // 3) 1048577 octets with NO LF at all -> MUST close connection without waiting for LF
    let mut no_lf = vec![b' '; MAX_FRAME_BYTES + 1];
    no_lf[0] = b'{';
    let mut c3 = try_fail!(env.connect_consumer());
    let _ = c3.write_raw(&no_lf);
    try_fail!(c3.expect_closed(SHORT_TIMEOUT, Some("protocol_error")));

    TestOutcome::Pass
}

fn test_flat_mutually_exclusive_envelopes(env: &mut TestEnv) -> TestOutcome {
    // Pre-hello non-command envelopes MUST close immediately (§3.5).
    let pre_hello_bad = [
        json!({ "op": "hello", "major": 0, "minor": 1, "application": { "id": "a", "name": "A" } }),
        json!({ "id": 1, "op": "hello", "ok": {} }),
    ];
    for (i, frame) in pre_hello_bad.iter().enumerate() {
        let mut c = try_fail!(env.connect_consumer());
        try_fail!(c.send_json(frame));
        try_fail!(c
            .expect_closed(SHORT_TIMEOUT, Some("protocol_error"))
            .map_err(|e| format!("pre-hello bad envelope #{i} ({frame}) did not close connection: {e}")));
    }

    // Post-hello non-command envelopes: missing/non-UInt32 id, missing/non-String op,
    // or including response/event keys (ok, error, event) MUST close immediately (§3.5).
    let bad_frames = [
        json!({ "op": "query_active" }),
        json!({ "id": -1, "op": "query_active" }),
        json!({ "id": 4294967296_u64, "op": "query_active" }),
        json!({ "id": 1.5, "op": "query_active" }),
        json!({ "id": "2", "op": "query_active" }),
        json!({ "id": null, "op": "query_active" }),
        json!({ "id": 2 }),
        json!({ "id": 2, "op": 123 }),
        json!({ "id": 2, "op": null }),
        json!({ "id": 2, "op": "query_active", "ok": {} }),
        json!({ "id": 2, "op": "query_active", "error": { "code": "error", "message": "x" } }),
        json!({ "id": 2, "op": "query_active", "event": "active_cleared" }),
        json!({ "event": "active_cleared" }),
        json!({ "id": 2, "ok": {} }),
        json!({ "id": 2, "error": { "code": "error", "message": "x" } }),
    ];
    for (i, frame) in bad_frames.iter().enumerate() {
        let mut c = try_fail!(env.connect_consumer());
        try_fail!(consumer_hello(&mut c, "org.test.env", "Env", &[]));
        try_fail!(c.send_json(frame));
        try_fail!(c
            .expect_closed(SHORT_TIMEOUT, Some("protocol_error"))
            .map_err(|e| format!("bad envelope #{i} ({frame}) did not close connection: {e}")));
    }
    TestOutcome::Pass
}

fn test_duplicate_inflight_id(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    // First verify reusing an id AFTER reply completes is legal
    try_fail!(c.send_json(&json!({
        "id": 1, "op": "hello", "major": 0, "minor": 1,
        "application": { "id": "org.test.dupid", "name": "DupId" }
    })));
    let (r1, _) = try_fail!(c.read_reply(1, SHORT_TIMEOUT));
    check!(r1.get("ok").is_some(), "hello failed: {r1}");
    try_fail!(c.send_json(&json!({ "id": 1, "op": "query_active" })));
    let (r2, _) = try_fail!(c.read_reply(1, SHORT_TIMEOUT));
    check!(
        r2.get("ok").is_some() || r2.get("error").is_some(),
        "reused id after completion should be answered normally: {r2}"
    );

    try_fail!(provider_hello(&mut p, "DupId Provider", &[]));
    try_outcome!(env.focus_app(&app));

    // Hold `start` (id=42) in flight waiting for Provider `start_result`
    try_fail!(c.send_json(&json!({ "id": 42, "op": "start" })));
    let (start_ev, _) = try_fail!(p.expect_event("start_session", SHORT_TIMEOUT));
    let sid = try_fail!(start_ev
        .get("session")
        .and_then(Value::as_str)
        .ok_or("start_session missing session"))
    .to_string();

    // Reuse in-flight id=42 -> MUST close Consumer connection (protocol_error)
    try_fail!(c.send_json(&json!({ "id": 42, "op": "query_active" })));
    try_fail!(c.expect_closed(SHORT_TIMEOUT, Some("protocol_error")));

    // Provider should see session aborted (consumer_disconnected)
    let (ended, _) = try_fail!(p.expect_event("ended", SHORT_TIMEOUT));
    check!(
        ended.get("session").and_then(Value::as_str) == Some(sid.as_str())
            && ended.get("code").and_then(Value::as_str) == Some("consumer_disconnected"),
        "expected ended(consumer_disconnected) after peer protocol_error close, got {ended}"
    );
    TestOutcome::Pass
}

fn test_fifo_and_out_of_order_replies(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let c_feats = try_fail!(consumer_hello(
        &mut c,
        "org.test.pipe",
        "Pipe App",
        &["end_intent", "context"]
    ));
    let p_feats = try_fail!(provider_hello(&mut p, "Pipe Provider", &["end_intent", "context"]));
    if !has_feature(&c_feats, "end_intent") || !has_feature(&p_feats, "end_intent") {
        return TestOutcome::Skip("Broker did not negotiate end_intent".into());
    }
    try_outcome!(env.focus_app(&app));

    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // Consumer sends async `end` (id=100), held by Provider, then pipelines `cancel`? No, pipeline
    // `query_active` or `context` (id=101) which completes immediately while `end` waits!
    try_fail!(c.send_json(&json!({ "id": 100, "op": "end", "session": sid })));
    let (end_req, _) = try_fail!(p.expect_event("end_requested", SHORT_TIMEOUT));
    let req_id = try_fail!(end_req
        .get("request_id")
        .and_then(Value::as_u64)
        .ok_or("end_requested missing request_id"));

    // Send id=101 while id=100 is still pending
    if has_feature(&c_feats, "context") {
        try_fail!(c.send_json(&json!({
            "id": 101, "op": "context", "session": sid,
            "context": { "field_kind": "plain_text" }
        })));
    } else {
        try_fail!(c.send_json(&json!({ "id": 101, "op": "query_active" })));
    }
    let first_reply = try_fail!(c.expect_frame(SHORT_TIMEOUT));
    check!(
        first_reply.get("id").and_then(Value::as_u64) == Some(101),
        "expected out-of-order reply for id=101 before pending id=100, got {first_reply}"
    );

    // Now resolve `end`
    try_fail!(p.call_ok(
        json!({ "op": "resolve_end", "session": sid, "request_id": req_id, "accepted": true }),
        SHORT_TIMEOUT,
    ));
    let (end_reply, _) = try_fail!(c.read_reply(100, SHORT_TIMEOUT));
    check!(
        end_reply.pointer("/ok/accepted").and_then(Value::as_bool) == Some(true),
        "expected end reply ok.accepted=true, got {end_reply}"
    );

    // Verify Provider FIFO pipelining: send status(processing) + complete in one raw write
    let batch = format!(
        "{}\n{}\n",
        json!({
            "id": 500, "op": "status", "session": sid,
            "status": { "phase": "processing", "state": "ok", "code": "transcribing" }
        }),
        json!({
            "id": 501, "op": "complete", "session": sid,
            "transcript": { "text": "pipelined fifo" }
        })
    );
    try_fail!(p.write_raw(batch.as_bytes()));
    let (r500, _) = try_fail!(p.read_reply(500, SHORT_TIMEOUT));
    let (r501, _) = try_fail!(p.read_reply(501, SHORT_TIMEOUT));
    check!(r500.get("ok").is_some(), "pipelined status failed: {r500}");
    check!(r501.get("ok").is_some(), "pipelined complete failed: {r501}");

    let (tr, _) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr.pointer("/transcript/text").and_then(Value::as_str) == Some("pipelined fifo"),
        "unexpected transcript: {tr}"
    );
    try_fail!(c.call_ok(
        json!({ "op": "ack", "session": sid, "applied": true }),
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_response_before_caused_event(env: &mut TestEnv) -> TestOutcome {
    if env.cfg.focus_cmd.is_some() {
        try_outcome!(env.unfocus());
    }
    let mut p = try_fail!(env.connect_provider());
    try_fail!(provider_hello(&mut p, "Ordering Provider", &[]));

    let cmd_id = try_fail!(p.send_cmd(json!({ "op": "begin" })));
    // First frame MUST be the reply to `begin`, NOT `target_updated`!
    let first = try_fail!(p.expect_frame(SHORT_TIMEOUT));
    check!(
        first.get("id").and_then(Value::as_u64) == Some(cmd_id as u64) && first.get("ok").is_some(),
        "RFC §3.5 violation: response to begin MUST precede caused event, got first frame: {first}"
    );
    let sid = try_fail!(first
        .pointer("/ok/session")
        .and_then(Value::as_str)
        .ok_or("begin reply missing session"))
    .to_string();

    // If no Consumer is focused, Broker immediately enqueues target_updated(captured=false)
    // (Skip second check only if no focus hook was supplied and an external desktop app was focused.)
    if env.cfg.focus_cmd.is_some() {
        let second = try_fail!(p.expect_frame(SHORT_TIMEOUT));
        check!(
            second.get("event").and_then(Value::as_str) == Some("target_updated")
                && second.get("session").and_then(Value::as_str) == Some(sid.as_str())
                && second.get("captured").and_then(Value::as_bool) == Some(false),
            "expected target_updated(captured=false) after begin reply, got {second}"
        );
        try_fail!(validate_target_binding(&second));
    }

    // Clean up session
    let _ = p.call_ok(json!({ "op": "cancel", "session": sid }), SHORT_TIMEOUT);
    TestOutcome::Pass
}

fn test_outbound_queue_coalescing(env: &mut TestEnv) -> TestOutcome {
    let app = try_fail!(env.spawn_consumer_app("app_a"));
    let mut c = try_fail!(app.connect());
    let mut p = try_fail!(env.connect_provider());

    let cf = try_fail!(consumer_hello(&mut c, "org.test.q", "Queue", &["visualization"]));
    let pf = try_fail!(provider_hello(&mut p, "Queue Provider", &["visualization"]));
    if !has_feature(&cf, "visualization") || !has_feature(&pf, "visualization") {
        return TestOutcome::Skip("Broker did not negotiate visualization".into());
    }
    try_outcome!(env.focus_app(&app));

    let (sid, _, _) = try_fail!(start_captured_session(&mut c, &mut p, None));

    // Burst 60 visualization frames rapidly without Consumer reading, then complete session
    for i in 0..60 {
        let level = (i as f64) / 59.0;
        try_fail!(p.call_ok(
            json!({ "op": "visualization", "session": sid, "frame": { "level": level } }),
            SHORT_TIMEOUT,
        ));
    }
    try_fail!(p.call_ok(
        json!({ "op": "complete", "session": sid, "transcript": { "text": "must arrive" } }),
        SHORT_TIMEOUT,
    ));

    // Consumer drains: non-droppable `transcript` MUST arrive!
    let (tr, skipped) = try_fail!(c.expect_event("transcript", SHORT_TIMEOUT));
    check!(
        tr.pointer("/transcript/text").and_then(Value::as_str) == Some("must arrive"),
        "wrong transcript: {tr}"
    );
    let vis_count = skipped
        .iter()
        .filter(|e| e.get("event").and_then(Value::as_str) == Some("visualization"))
        .count();
    check!(
        vis_count < 60,
        "expected outbound visualization throttling/coalescing (< 60 frames), got {vis_count}"
    );
    try_fail!(c.call_ok(
        json!({ "op": "ack", "session": sid, "applied": true }),
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_graceful_shutdown(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    let mut p = try_fail!(env.connect_provider());
    try_fail!(consumer_hello(&mut c, "org.test.shut", "Shutdown", &[]));
    try_fail!(provider_hello(&mut p, "Shutdown Provider", &[]));

    try_outcome!(env.trigger_broker_shutdown());

    let c_disc = try_fail!(c.expect_closed(Duration::from_secs(5), Some("broker_shutdown")));
    check!(
        c_disc.is_some(),
        "Consumer did not receive disconnected(broker_shutdown) before EOF"
    );
    let p_disc = try_fail!(p.expect_closed(Duration::from_secs(5), Some("broker_shutdown")));
    check!(
        p_disc.is_some(),
        "Provider did not receive disconnected(broker_shutdown) before EOF"
    );
    TestOutcome::Pass
}
