//! Self-contained offline verification suite for wire framing, I-JSON, ABNF, UTF-8 octets,
//! PNG/Base64, payload validation, companion JSON Schema cross-checks, and local Unix socket
//! harness primitives. Runs both under `#[test]` (zero external Broker required) and via
//! `ddp-conformance --self-check [--schema-dir <dir>]`.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::png::{
    base64_decode_strict, base64_encode, make_exact_size_png, make_png, make_png_bad_ihdr_len,
    make_png_non_ihdr_first_chunk, validate_icon_png_base64, MAX_ICON_BYTES,
};
use crate::schema::SchemaSet;
use crate::sut::{bridge_streams, AppInstanceProxy};
use crate::tests::all_tests;
use crate::validate::{
    is_context_text, is_diagnostic_message, is_extension_id, is_feature_id,
    is_non_empty_identifier, is_non_negative_safe_int, is_normalized_unit, is_open_code,
    is_positive_safe_int, is_session_id, is_uint32, parse_wire_frame, validate_application_info,
    validate_broker_frame_envelope, validate_dictation_context, validate_endpoint_doc,
    validate_feature_list, validate_finished_event, validate_hello_reply, validate_ijson_object,
    validate_live_transcript, validate_live_transcript_edit, validate_offer_event,
    validate_process_session, validate_provider_status, validate_security_level_list,
    validate_session_snapshot, validate_session_status, validate_start_session,
    validate_target_binding, validate_transcript, validate_visualization_frame, MAX_CONTEXT_ITEMS,
    MAX_CONTEXT_TEXT_BYTES, MAX_CONTEXT_TOTAL_BYTES, MAX_FRAME_BYTES, MAX_SECURITY_LEVELS,
};
use crate::wire::{PeerRole, RawConn, ReadEvent};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_sock_path(tag: &str) -> std::path::PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    env::temp_dir().join(format!("ddp-self-{tag}-{}-{seq}.sock", std::process::id()))
}

pub struct SelfCheckReport {
    pub passed: usize,
    pub failed: Vec<(String, String)>,
}

/// Run all offline self-checks; if `schema_dir` is provided, also validates positive and
/// negative vectors directly against the four `ddp-*.schema.json` files.
pub fn run_all_self_checks(
    schema_dir: Option<&Path>,
    include_subprocess_proxy: bool,
) -> SelfCheckReport {
    let mut checks: Vec<(&str, Result<(), String>)> = vec![
        ("registry_invariants", check_registry_invariants()),
        ("ijson_and_wire_framing", check_ijson_and_wire_framing()),
        ("primitives_abnf_and_utf8_octets", check_primitives_abnf_and_utf8()),
        ("png_and_base64_vectors", check_png_and_base64()),
        ("payload_and_envelope_validators", check_payload_validators()),
        ("raw_conn_unix_socket_loopback", check_raw_conn_loopback()),
        ("bridge_streams_disconnect_propagation", check_bridge_streams()),
    ];

    if include_subprocess_proxy {
        checks.push((
            "subprocess_app_instance_proxy",
            check_subprocess_app_instance_proxy(),
        ));
    }

    if let Some(dir) = schema_dir {
        checks.push(("companion_json_schemas", check_companion_schemas(dir)));
    }

    let mut passed = 0;
    let mut failed = Vec::new();
    for (name, res) in checks {
        match res {
            Ok(()) => passed += 1,
            Err(e) => failed.push((name.to_string(), e)),
        }
    }
    SelfCheckReport { passed, failed }
}

pub fn check_registry_invariants() -> Result<(), String> {
    let cases = all_tests();
    if cases.len() < 45 {
        return Err(format!("expected broad RFC coverage, only {} tests", cases.len()));
    }
    let mut seen = std::collections::HashSet::new();
    for tc in &cases {
        if !seen.insert(tc.id) {
            return Err(format!("duplicate test ID {:?}", tc.id));
        }
        if !tc.section.starts_with('§') {
            return Err(format!("test {} section {:?} missing '§'", tc.id, tc.section));
        }
        if tc.rfc_ref.is_empty() || tc.title.is_empty() {
            return Err(format!("test {} missing title or rfc_ref", tc.id));
        }
    }
    Ok(())
}

pub fn check_ijson_and_wire_framing() -> Result<(), String> {
    // Valid frames including HTAB and exact MAX_FRAME_BYTES
    parse_wire_frame(b"{\"id\":1,\"op\":\"query_active\"}\n")?;
    parse_wire_frame(b"{\t\"id\":1,\t\"op\":\"query_active\"\t}\n")?;
    parse_wire_frame(b"{\"id\":1,\"op\":\"hello\",\"name\":\"\xF0\x9F\xA6\x80\"}\n")?;

    let mut exact = b"{\"id\":1,\"ok\":{}}".to_vec();
    exact.resize(MAX_FRAME_BYTES - 1, b' ');
    exact.push(b'\n');
    parse_wire_frame(&exact)?;

    // Exact MAX_FRAME_BYTES + 1 -> rejected
    let mut over = b"{\"id\":1,\"ok\":{}}".to_vec();
    over.resize(MAX_FRAME_BYTES, b' ');
    over.push(b'\n');
    if parse_wire_frame(&over).is_ok() {
        return Err("accepted MAX_FRAME_BYTES + 1".into());
    }

    // Invalid wire frames
    let bad_raw: &[(&str, &[u8])] = &[
        ("missing_lf", b"{\"id\":1,\"ok\":{}}"),
        ("empty_line", b"\n"),
        ("crlf", b"{\"id\":1,\"ok\":{}}\r\n"),
        ("raw_cr", b"{\"id\":1,\r\"ok\":{}}\n"),
        ("raw_nul", b"{\"id\":1,\x00\"ok\":{}}\n"),
        ("invalid_utf8", b"{\"a\":\"\xFF\xFE\"}\n"),
        ("non_object_arr", b"[1,2]\n"),
        ("non_object_str", b"\"hi\"\n"),
        ("dup_top_key", b"{\"a\":1,\"a\":2}\n"),
        ("dup_nested_key", b"{\"x\":{\"k\":1,\"k\":2}}\n"),
        ("dup_escaped_key", b"{\"a\":1,\"\\u0061\":2}\n"),
        ("unpaired_high_surrogate", b"{\"a\":\"\\uD800\"}\n"),
        ("unpaired_low_surrogate", b"{\"a\":\"\\uDC00\"}\n"),
        ("malformed_json", b"{bad}\n"),
    ];
    for (name, raw) in bad_raw {
        if parse_wire_frame(raw).is_ok() {
            return Err(format!("bad wire frame {name} was accepted"));
        }
    }

    // Valid surrogate pair (U+1F980 crab emoji = \uD83E\uDD80) MUST be accepted
    validate_ijson_object("{\"emoji\":\"\\uD83E\\uDD80\"}")?;

    // Exact MAX_JSON_DEPTH (32 nested containers) MUST be accepted; 33 MUST be rejected.
    let ok_obj_32 = format!("{}{}", "{\"a\":".repeat(31), "{}".to_string() + &"}".repeat(31));
    validate_ijson_object(&ok_obj_32)?;
    let ok_val_32 = format!("{}1{}", "{\"a\":".repeat(32), "}".repeat(32));
    validate_ijson_object(&ok_val_32)?;
    let ok_arr_32 = format!("{{\"a\":{}1{}}}", "[".repeat(31), "]".repeat(31));
    validate_ijson_object(&ok_arr_32)?;

    let bad_obj_33 = format!("{}{}", "{\"a\":".repeat(32), "{}".to_string() + &"}".repeat(32));
    if validate_ijson_object(&bad_obj_33).is_ok() {
        return Err("accepted 33 nested JSON objects (> MAX_JSON_DEPTH=32)".into());
    }
    let bad_val_33 = format!("{}1{}", "{\"a\":".repeat(33), "}".repeat(33));
    if validate_ijson_object(&bad_val_33).is_ok() {
        return Err("accepted 33 nested JSON containers with scalar (> MAX_JSON_DEPTH=32)".into());
    }
    let bad_arr_33 = format!("{{\"a\":{}1{}}}", "[".repeat(32), "]".repeat(32));
    if validate_ijson_object(&bad_arr_33).is_ok() {
        return Err("accepted 33 nested JSON object+array containers (> MAX_JSON_DEPTH=32)".into());
    }
    Ok(())
}

pub fn check_primitives_abnf_and_utf8() -> Result<(), String> {
    assert!(is_uint32(&json!(0)));
    assert!(is_uint32(&json!(4_294_967_295u64)));
    assert!(!is_uint32(&json!(-1)));
    assert!(!is_uint32(&json!(4_294_967_296u64)));
    assert!(!is_uint32(&json!(1.5)));

    assert!(is_positive_safe_int(&json!(1)));
    assert!(is_positive_safe_int(&json!(9_007_199_254_740_991u64)));
    assert!(!is_positive_safe_int(&json!(0)));
    assert!(!is_positive_safe_int(&json!(9_007_199_254_740_992u64)));

    assert!(is_non_negative_safe_int(&json!(0)));
    assert!(is_non_negative_safe_int(&json!(9_007_199_254_740_991u64)));
    assert!(!is_non_negative_safe_int(&json!(-1)));
    assert!(!is_non_negative_safe_int(&json!(9_007_199_254_740_992u64)));

    assert!(is_normalized_unit(&json!(0.0)));
    assert!(is_normalized_unit(&json!(1.0)));
    assert!(!is_normalized_unit(&json!(-0.001)));
    assert!(!is_normalized_unit(&json!(1.001)));

    // UTF-8 octets vs Unicode code points
    let ok_256 = "\u{1F980}".repeat(64);
    let bad_260 = "\u{1F980}".repeat(65);
    assert!(is_non_empty_identifier(&ok_256));
    assert!(!is_non_empty_identifier(&bad_260));
    assert!(!is_non_empty_identifier(""));
    assert!(!is_non_empty_identifier("a\tb"));
    assert!(!is_non_empty_identifier("a\u{007f}b"));

    assert!(is_session_id(&"s".repeat(128)));
    assert!(!is_session_id(&"s".repeat(129)));
    assert!(is_diagnostic_message("ok msg"));
    assert!(!is_diagnostic_message(""));

    // ABNF open-code
    assert!(is_open_code("a"));
    assert!(is_open_code("end_intent"));
    assert!(is_open_code(&"a".repeat(64)));
    assert!(!is_open_code(""));
    assert!(!is_open_code(&"a".repeat(65)));
    assert!(!is_open_code("Upper"));
    assert!(!is_open_code("1abc"));
    assert!(!is_open_code("_abc"));
    assert!(!is_open_code("a-b"));

    // ABNF ext-id
    assert!(is_extension_id("org.example.word_timestamps@1"));
    assert!(is_extension_id("A.b-1_2@999999999"));
    assert!(is_extension_id(&format!("a.{}.c@1", "b".repeat(122))));
    assert!(!is_extension_id(&format!("a.{}.c@1", "b".repeat(123))));
    assert!(!is_extension_id("single@1"));
    assert!(!is_extension_id("a.b@0"));
    assert!(!is_extension_id("a.b@01"));
    assert!(!is_extension_id("a.b@1000000000"));
    assert!(!is_extension_id("1a.b@1"));
    assert!(!is_extension_id("a..b@1"));
    assert!(!is_extension_id("a.-b@1"));
    assert!(
        is_feature_id("visualization")
            && is_feature_id("live_transcript_edit")
            && is_feature_id("org.example.x@1")
    );

    // FeatureList max 64 & unique
    validate_feature_list(&json!((0..64).map(|i| format!("f_{i}")).collect::<Vec<_>>()))?;
    if validate_feature_list(&json!((0..65).map(|i| format!("f_{i}")).collect::<Vec<_>>())).is_ok() {
        return Err("accepted 65 features".into());
    }
    if validate_feature_list(&json!(["visualization", "visualization"])).is_ok() {
        return Err("accepted duplicate features".into());
    }

    // ContextText: 4096 UTF-8 octets, allows HT/LF/CR, forbids NUL/VT/FF/ESC/DEL
    assert!(is_context_text(""));
    assert!(is_context_text("a\tb\nc\rd"));
    assert!(is_context_text(&"\u{1F980}".repeat(1024)));
    assert!(!is_context_text(&"\u{1F980}".repeat(1025)));
    assert!(!is_context_text("a\u{0000}b"));
    assert!(!is_context_text("a\u{000B}b"));
    assert!(!is_context_text("a\u{000C}b"));
    assert!(!is_context_text("a\u{001B}b"));
    assert!(!is_context_text("a\u{007F}b"));
    Ok(())
}

pub fn check_png_and_base64() -> Result<(), String> {
    // Round-trip Base64
    for len in 0..17 {
        let raw: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
        let enc = base64_encode(&raw);
        if raw.is_empty() {
            assert!(enc.is_empty());
        } else {
            let dec = base64_decode_strict(&enc)?;
            if dec != raw {
                return Err(format!("base64 roundtrip mismatch for len {len}"));
            }
        }
    }
    if base64_decode_strict("AB==").is_ok() {
        return Err("accepted non-canonical base64 padding bits".into());
    }

    // Valid PNG boundaries
    let (w, h, _) = validate_icon_png_base64(&base64_encode(&make_png(1, 1)))?;
    assert_eq!((w, h), (1, 1));
    let (w, h, _) = validate_icon_png_base64(&base64_encode(&make_png(256, 256)))?;
    assert_eq!((w, h), (256, 256));
    let exact64 = make_exact_size_png(MAX_ICON_BYTES);
    let (_, _, len) = validate_icon_png_base64(&base64_encode(&exact64))?;
    assert_eq!(len, MAX_ICON_BYTES);

    // Invalid PNGs
    let bad = [
        base64_encode(&make_exact_size_png(MAX_ICON_BYTES + 1)),
        base64_encode(&make_png(0, 1)),
        base64_encode(&make_png(1, 0)),
        base64_encode(&make_png(257, 1)),
        base64_encode(&make_png(1, 257)),
        base64_encode(&make_png_non_ihdr_first_chunk()),
        base64_encode(&make_png_bad_ihdr_len()),
        base64_encode(b"<svg></svg>"),
        "/etc/passwd".into(),
        "https://example.com/icon.png".into(),
    ];
    for (i, b) in bad.iter().enumerate() {
        if validate_icon_png_base64(b).is_ok() {
            return Err(format!("invalid icon vector #{i} was accepted"));
        }
    }
    Ok(())
}

pub fn check_payload_validators() -> Result<(), String> {
    validate_application_info(&json!({
        "id": "org.example.app",
        "name": "App",
        "icon_png": base64_encode(&make_png(16, 16))
    }))?;
    validate_visualization_frame(&json!({ "level": 0.42, "bands": [0.1, 0.9] }))?;
    if validate_visualization_frame(&json!({ "level": 0.5, "bands": [] })).is_ok() {
        return Err("accepted empty bands".into());
    }
    if validate_visualization_frame(&json!({ "level": 0.5, "bands": vec![0.1; 17] })).is_ok() {
        return Err("accepted 17 bands".into());
    }
    validate_live_transcript(&json!({ "revision": 1, "stable": "", "tentative": "hi", "acked_edit_revision": 0 }))?;
    validate_live_transcript(&json!({ "revision": 2, "stable": "hi", "tentative": "", "acked_edit_revision": null }))?;
    if validate_live_transcript(&json!({ "revision": 2, "stable": "hi", "tentative": "", "acked_edit_revision": -1 })).is_ok() {
        return Err("LiveTranscript accepted negative acked_edit_revision".into());
    }
    validate_live_transcript_edit(&json!({ "edit_revision": 1, "base_revision": 0, "text": "edited" }))?;
    if validate_live_transcript_edit(&json!({ "edit_revision": 0, "base_revision": 0, "text": "" })).is_ok() {
        return Err("LiveTranscriptEdit accepted edit_revision=0".into());
    }
    if validate_live_transcript_edit(&json!({ "edit_revision": 1, "base_revision": -1, "text": "" })).is_ok() {
        return Err("LiveTranscriptEdit accepted negative base_revision".into());
    }
    validate_transcript(&json!({ "text": "", "submit": true, "acked_edit_revision": 2 }))?;
    if validate_transcript(&json!({ "text": "ok", "acked_edit_revision": -1 })).is_ok() {
        return Err("Transcript accepted negative acked_edit_revision".into());
    }
    if validate_transcript(&json!({ "text": "" })).is_ok() {
        return Err("accepted empty transcript without submit=true".into());
    }
    if validate_transcript(&json!({ "text": "", "submit": false })).is_ok() {
        return Err("accepted empty transcript with submit=false".into());
    }
    validate_provider_status(&json!({ "phase": "capturing", "state": "ok" }))?;
    if validate_provider_status(&json!({ "phase": "capturing", "state": "ok", "stalled": false })).is_ok() {
        return Err("ProviderStatus accepted stalled".into());
    }
    validate_session_status(&json!({ "phase": "processing", "state": "retrying", "stalled": true }))?;
    if validate_session_status(&json!({ "phase": "capturing", "state": "ok" })).is_ok() {
        return Err("SessionStatus accepted missing stalled".into());
    }
    validate_dictation_context(&json!({
        "field_kind": "comment",
        "language": "rust",
        "location": "Thread: dictation",
        "title": "DDP 0.1 Protocol Revision",
        "summary": "Adding typed context entries and post-processor chaining.",
        "before_cursor": "fn main() {\n\t",
        "selected": "",
        "after_cursor": null,
        "items": [
            { "kind": "surrounding_before", "label": "Lines 1-10", "language": "rust", "text": "use std::io;\n" },
            { "kind": "conversation_turn", "role": "assistant", "text": "One capturing session at a time." },
            { "kind": "quoted_excerpt", "role": "assistant", "label": "Quoted", "text": "capturing session" },
            { "kind": "custom_open_item", "text": "open enum item" }
        ],
        "vocabulary": ["DDP", "IHDR"]
    }))?;
    // Exact 32 items & exact 65536 combined UTF-8 bytes accepted
    let items_32: Vec<Value> = (0..MAX_CONTEXT_ITEMS)
        .map(|i| json!({ "kind": "reference", "text": format!("item {i}") }))
        .collect();
    validate_dictation_context(&json!({ "items": items_32 }))?;
    let mut items_33 = items_32;
    items_33.push(json!({ "kind": "reference", "text": "overflow" }));
    if validate_dictation_context(&json!({ "items": items_33 })).is_ok() {
        return Err("DictationContext accepted 33 items".into());
    }
    let chunk_4096 = "a".repeat(MAX_CONTEXT_TEXT_BYTES);
    let items_15_full: Vec<Value> = (0..15)
        .map(|_| json!({ "kind": "reference", "text": chunk_4096 }))
        .collect();
    assert_eq!(15 * MAX_CONTEXT_TEXT_BYTES + MAX_CONTEXT_TEXT_BYTES, MAX_CONTEXT_TOTAL_BYTES);
    validate_dictation_context(&json!({
        "summary": "a".repeat(MAX_CONTEXT_TEXT_BYTES),
        "items": items_15_full
    }))?;
    if validate_dictation_context(&json!({
        "summary": "a".repeat(MAX_CONTEXT_TEXT_BYTES),
        "before_cursor": "x",
        "items": items_15_full
    }))
    .is_ok()
    {
        return Err("DictationContext accepted 65537 combined UTF-8 bytes".into());
    }
    if validate_dictation_context(&json!({
        "items": [{ "kind": "reference", "text": "a".repeat(MAX_CONTEXT_TEXT_BYTES + 1) }]
    }))
    .is_ok()
    {
        return Err("DictationContext accepted 4097-byte item text".into());
    }
    for bad_ctx in [
        json!({ "title": "bad\ttitle" }),
        json!({ "summary": "bad\u{0000}summary" }),
        json!({ "items": [{ "kind": "reference", "label": "bad\nlabel", "text": "ok" }] }),
        json!({ "items": [{ "kind": "reference", "text": "bad\u{001B}text" }] }),
    ] {
        if validate_dictation_context(&bad_ctx).is_ok() {
            return Err(format!("DictationContext accepted bad control chars: {bad_ctx}"));
        }
    }
    validate_endpoint_doc(&json!({
        "major": 0,
        "minor": 1,
        "transport": "unix",
        "consumer": "/run/user/1000/dictation-api/consumer.sock",
        "provider": "/run/user/1000/dictation-api/provider.sock"
    }))?;
    validate_endpoint_doc(&json!({
        "major": 0,
        "minor": 1,
        "transport": "named_pipe",
        "consumer": r"\\.\pipe\ddp-consumer",
        "provider": null
    }))?;
    if validate_endpoint_doc(&json!({
        "major": 1,
        "minor": 0,
        "transport": "unix",
        "consumer": "/run/user/1000/dictation-api/consumer.sock"
    }))
    .is_ok()
    {
        return Err("Endpoint accepted unsupported major=1".into());
    }
    if validate_endpoint_doc(&json!({ "major": 0, "minor": 1, "transport": "unix" })).is_ok() {
        return Err("Endpoint accepted with neither consumer nor provider".into());
    }
    validate_broker_frame_envelope(&json!({ "id": 1, "ok": {} }))?;
    validate_broker_frame_envelope(&json!({ "id": 1, "error": { "code": "invalid_state", "message": "bad" } }))?;
    validate_broker_frame_envelope(&json!({ "event": "active_cleared" }))?;
    if validate_broker_frame_envelope(&json!({ "id": 1, "ok": {}, "event": "x" })).is_ok() {
        return Err("Envelope accepted ok+event".into());
    }
    validate_session_snapshot(&json!({
        "session": "s-1",
        "provider": "Test",
        "security_level": "offline",
        "features": ["live_transcript", "live_transcript_edit"],
        "status": { "phase": "capturing", "state": "ok", "stalled": false },
        "latest_transcript": null,
        "last_edit_revision": 3
    }))?;
    if validate_session_snapshot(&json!({
        "session": "s-1",
        "provider": "Test",
        "security_level": null,
        "features": [],
        "status": { "phase": "capturing", "state": "ok", "stalled": false }
    }))
    .is_ok()
    {
        return Err("SessionSnapshot accepted null security_level".into());
    }
    if validate_session_snapshot(&json!({
        "session": "s-1",
        "provider": "Test",
        "security_level": "OFFLINE",
        "features": [],
        "status": { "phase": "capturing", "state": "ok", "stalled": false }
    }))
    .is_ok()
    {
        return Err("SessionSnapshot accepted invalid OpenCode security_level".into());
    }
    if validate_session_snapshot(&json!({
        "session": "s-1",
        "provider": "Test",
        "features": [],
        "status": { "phase": "capturing", "state": "ok", "stalled": false },
        "last_edit_revision": null
    }))
    .is_ok()
    {
        return Err("SessionSnapshot accepted null last_edit_revision".into());
    }
    validate_security_level_list(&json!(["online", "offline"]))?;
    validate_security_level_list(&json!((0..MAX_SECURITY_LEVELS).map(|i| format!("lvl_{i}")).collect::<Vec<_>>()))?;
    for bad_sl in [
        json!([]),
        json!(null),
        json!(["online", "online"]),
        json!(["Online"]),
        json!((0..=MAX_SECURITY_LEVELS).map(|i| format!("lvl_{i}")).collect::<Vec<_>>()),
    ] {
        if validate_security_level_list(&bad_sl).is_ok() {
            return Err(format!("SecurityLevelList accepted invalid value: {bad_sl}"));
        }
    }
    validate_hello_reply(&json!({
        "major": 0, "minor": 1, "features": ["context"],
        "security_levels": ["online", "self_hosted", "offline", "enclave"]
    }))?;
    validate_hello_reply(&json!({ "major": 0, "minor": 1, "features": [] }))?;
    for bad_hr in [
        json!({ "major": 0, "minor": 1, "features": [], "security_levels": null }),
        json!({ "major": 0, "minor": 1, "features": [], "security_levels": [] }),
        json!({ "major": 0, "minor": 1, "features": [], "security_levels": ["online", "online"] }),
    ] {
        if validate_hello_reply(&bad_hr).is_ok() {
            return Err(format!("HelloReply accepted invalid security_levels: {bad_hr}"));
        }
    }
    validate_offer_event(&json!({
        "event": "offer", "session": "s-1", "provider": "ASR",
        "security_level": "online", "features": []
    }))?;
    validate_offer_event(&json!({
        "event": "offer", "session": "s-1", "provider": "ASR", "features": []
    }))?;
    for bad_offer in [
        json!({ "event": "offer", "session": "s-1", "provider": "ASR", "security_level": null, "features": [] }),
        json!({ "event": "offer", "session": "s-1", "provider": "ASR", "security_level": "BAD", "features": [] }),
    ] {
        if validate_offer_event(&bad_offer).is_ok() {
            return Err(format!("offer accepted invalid security_level: {bad_offer}"));
        }
    }
    validate_start_session(&json!({
        "event": "start_session", "session": "s-1", "captured": false,
        "features": [], "reason": "security_switch"
    }))?;
    validate_start_session(&json!({
        "event": "start_session", "session": "s-1", "captured": true,
        "features": [], "reason": null
    }))?;
    if validate_start_session(&json!({
        "event": "start_session", "session": "s-1", "captured": false,
        "features": [], "reason": "BAD_REASON"
    }))
    .is_ok()
    {
        return Err("start_session accepted invalid OpenCode reason".into());
    }
    validate_target_binding(&json!({
        "session": "s-1",
        "captured": false,
        "features": []
    }))?;
    validate_process_session(&json!({
        "event": "process_session",
        "session": "s-1",
        "transcript": { "text": "raw text" },
        "last_revision": 2,
        "captured": true,
        "target": { "id": "org.a", "name": "A" },
        "context": { "field_kind": "comment", "title": "PR" },
        "latest_edit": { "edit_revision": 1, "base_revision": 2, "text": "edited" },
        "features": ["live_transcript", "live_transcript_edit", "context"]
    }))?;
    validate_process_session(&json!({
        "event": "process_session",
        "session": "s-1",
        "transcript": { "text": "uncaptured" },
        "last_revision": 0,
        "captured": false,
        "features": []
    }))?;
    if validate_process_session(&json!({
        "event": "process_session",
        "session": "s-1",
        "transcript": { "text": "raw" },
        "last_revision": 0,
        "captured": true,
        "latest_edit": { "edit_revision": 1, "base_revision": 0, "text": "edit" },
        "features": ["live_transcript"]
    }))
    .is_ok()
    {
        return Err("process_session accepted latest_edit without live_transcript_edit feature".into());
    }
    validate_finished_event(&json!({
        "event": "finished",
        "session": "s-1",
        "applied": false,
        "transcript": { "text": "refined uncaptured" }
    }))?;
    if validate_target_binding(&json!({
        "session": "s-1",
        "captured": false,
        "features": ["visualization"]
    }))
    .is_ok()
    {
        return Err("TargetBinding accepted non-empty features when captured=false".into());
    }
    if validate_target_binding(&json!({
        "session": "s-1",
        "captured": true,
        "target": { "id": "a", "name": "A", "pid": 1234 },
        "features": []
    }))
    .is_ok()
    {
        return Err("TargetBinding accepted pid in target".into());
    }
    Ok(())
}

pub fn check_raw_conn_loopback() -> Result<(), String> {
    let sock = temp_sock_path("loopback");
    let _ = fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| format!("bind: {e}"))?;

    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).expect("read");
        assert!(buf[..n].ends_with(b"\n"));
        // Write reply in two fragmented chunks to test line assembly
        let reply = b"{\"id\":1,\"ok\":{\"major\":0,\"minor\":1,\"features\":[]}}\n";
        s.write_all(&reply[..15]).expect("w1");
        s.flush().expect("f1");
        thread::sleep(Duration::from_millis(10));
        s.write_all(&reply[15..]).expect("w2");
        // Follow with disconnected + close
        s.write_all(b"{\"event\":\"disconnected\",\"code\":\"broker_shutdown\"}\n")
            .expect("w3");
        s.flush().expect("f2");
    });

    let mut conn = RawConn::connect(&sock, PeerRole::Consumer, None)?;
    let (ok, _) = conn.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.loop", "name": "Loop" }
        }),
        Duration::from_secs(2),
    )?;
    if ok.get("major").and_then(Value::as_u64) != Some(0) {
        return Err(format!("unexpected loopback reply: {ok}"));
    }
    let disc = conn.expect_closed(Duration::from_secs(2), Some("broker_shutdown"))?;
    if disc.is_none() {
        return Err("missing disconnected event before EOF".into());
    }
    server.join().map_err(|_| "server thread panicked")?;
    let _ = fs::remove_file(&sock);
    Ok(())
}

pub fn check_bridge_streams() -> Result<(), String> {
    let target_sock = temp_sock_path("target");
    let bridge_sock = temp_sock_path("bridge");
    let _ = fs::remove_file(&target_sock);
    let _ = fs::remove_file(&bridge_sock);

    let target_listener = UnixListener::bind(&target_sock).map_err(|e| format!("bind target: {e}"))?;
    let bridge_listener = UnixListener::bind(&bridge_sock).map_err(|e| format!("bind bridge: {e}"))?;

    // Target server verifies round-trip and clean EOF when client drops bridge
    let srv = thread::spawn(move || -> Result<(), String> {
        let (mut s, _) = target_listener.accept().map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        if &buf[..n] != b"{\"id\":1,\"op\":\"query_active\"}\n" {
            return Err("unexpected bytes at target".into());
        }
        s.write_all(b"{\"id\":1,\"ok\":{\"active\":false}}\n")
            .map_err(|e| e.to_string())?;
        s.flush().map_err(|e| e.to_string())?;
        // Wait for EOF after client drops
        s.set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        let n2 = s.read(&mut buf).map_err(|e| e.to_string())?;
        if n2 != 0 {
            return Err(format!("expected EOF on target after bridge drop, got {n2} bytes"));
        }
        Ok(())
    });

    let ts_path = target_sock.clone();
    let proxy_thread = thread::spawn(move || {
        let (b, _) = bridge_listener.accept().expect("bridge accept");
        let t = UnixStream::connect(&ts_path).expect("target connect");
        bridge_streams(b, t);
    });

    let stream = UnixStream::connect(&bridge_sock).map_err(|e| format!("connect bridge: {e}"))?;
    let mut conn = RawConn::from_stream(stream, PeerRole::Consumer, None);
    let (ok, _) = conn.call_ok(json!({ "op": "query_active" }), Duration::from_secs(2))?;
    if ok.get("active").and_then(Value::as_bool) != Some(false) {
        return Err(format!("unexpected bridged reply: {ok}"));
    }
    // Check silence returns Timeout before dropping
    if !matches!(conn.read_frame(Duration::from_millis(30))?, ReadEvent::Timeout) {
        return Err("expected timeout during idle".into());
    }
    drop(conn);

    srv.join().map_err(|_| "srv panic")??;
    proxy_thread.join().map_err(|_| "proxy panic")?;
    let _ = fs::remove_file(&target_sock);
    let _ = fs::remove_file(&bridge_sock);
    Ok(())
}

pub fn check_subprocess_app_instance_proxy() -> Result<(), String> {
    let sock = temp_sock_path("subproxy");
    let _ = fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| format!("bind: {e}"))?;

    let srv = thread::spawn(move || -> Result<(), String> {
        for _ in 0..2 {
            let (mut s, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("unexpected early EOF".into());
            }
            s.write_all(b"{\"id\":1,\"ok\":{\"active\":false}}\n")
                .map_err(|e| e.to_string())?;
            s.flush().map_err(|e| e.to_string())?;
        }
        Ok(())
    });

    let proxy = AppInstanceProxy::spawn(&sock, PeerRole::Consumer, None)?;
    if proxy.pid() == std::process::id() {
        return Err("proxy child PID unexpectedly equal to parent PID".into());
    }
    let mut c1 = proxy.connect()?;
    let mut c2 = proxy.connect()?;
    let (ok1, _) = c1.call_ok(json!({ "op": "query_active" }), Duration::from_secs(2))?;
    let (ok2, _) = c2.call_ok(json!({ "op": "query_active" }), Duration::from_secs(2))?;
    if ok1.get("active") != Some(&Value::Bool(false))
        || ok2.get("active") != Some(&Value::Bool(false))
    {
        return Err(format!("unexpected proxy replies: {ok1}, {ok2}"));
    }
    drop(c1);
    drop(c2);
    drop(proxy);

    srv.join().map_err(|_| "server panic")??;
    let _ = fs::remove_file(&sock);
    Ok(())
}

pub fn check_companion_schemas(dir: &Path) -> Result<(), String> {
    let schemas = SchemaSet::load_from_dir(dir)?;

    // Valid Consumer frames
    let valid_consumer = [
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "application": { "id": "org.a", "name": "A" }, "features": ["visualization", "live_transcript", "live_transcript_edit", "org.ex.x@1"], "min_security": "offline" }),
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "application": { "id": "org.a", "name": "A" }, "min_security": null }),
        json!({ "id": 1, "ok": { "major": 0, "minor": 1, "features": ["context"], "security_levels": ["online", "offline"] } }),
        json!({ "id": 10, "op": "set_security", "min_security": "offline" }),
        json!({ "id": 11, "op": "set_security", "min_security": null }),
        json!({
            "id": 2, "op": "start",
            "min_security": "offline",
            "context": {
                "field_kind": "comment",
                "language": "rust",
                "location": "Thread: dictation",
                "title": "DDP 0.1",
                "summary": "Reviewing changes.",
                "before_cursor": "Please clarify ",
                "selected": "",
                "after_cursor": "",
                "items": [
                    { "kind": "conversation_turn", "role": "assistant", "text": "One session." },
                    { "kind": "quoted_excerpt", "label": "Quote", "text": "session" }
                ],
                "vocabulary": ["Foo"]
            }
        }),
        json!({ "id": 2, "ok": { "session": "s-1", "provider": "ASR", "security_level": "offline", "features": ["live_transcript", "live_transcript_edit", "context"], "status": { "phase": "capturing", "state": "ok", "stalled": false }, "latest_transcript": { "revision": 1, "stable": "hi", "tentative": "", "acked_edit_revision": 1 }, "last_edit_revision": 1 } }),
        json!({ "id": 12, "op": "decline", "session": "s-1", "min_security": "offline" }),
        json!({ "id": 13, "op": "decline", "session": "s-1", "min_security": null }),
        json!({ "id": 14, "op": "claim", "min_security": "offline" }),
        json!({ "id": 3, "op": "query_active" }),
        json!({ "id": 3, "ok": { "active": true } }),
        json!({ "id": 4, "op": "live_transcript_edit", "session": "s-1", "edit": { "edit_revision": 1, "base_revision": 0, "text": "edited" } }),
        json!({ "id": 5, "op": "end", "session": "s-1" }),
        json!({ "id": 5, "ok": { "accepted": false, "code": "user_continuing", "message": "PTT" } }),
        json!({ "id": 6, "error": { "code": "not_focused", "message": "Unfocused." } }),
        json!({ "id": 7, "error": { "code": "insufficient_security", "message": "Requires offline." } }),
        json!({ "event": "offer", "session": "s-1", "provider": "ASR", "security_level": "online", "features": [] }),
        json!({ "event": "live_transcript", "session": "s-1", "transcript": { "revision": 2, "stable": "edited", "tentative": "", "acked_edit_revision": 1 } }),
        json!({ "event": "transcript", "session": "s-1", "transcript": { "text": "", "submit": true, "acked_edit_revision": 1 } }),
        json!({ "event": "active_cleared" }),
        json!({ "event": "ended", "session": "s-1", "code": "transferred" }),
        json!({ "event": "ended", "session": "s-1", "code": "insufficient_security" }),
        json!({ "event": "disconnected", "code": "broker_shutdown" }),
    ];
    for (i, frame) in valid_consumer.iter().enumerate() {
        schemas
            .validate_consumer_frame(frame)
            .map_err(|e| format!("valid consumer frame #{i} failed schema: {e}"))?;
    }

    // Invalid Consumer frames
    let too_many_items: Vec<Value> = (0..33)
        .map(|i| json!({ "kind": "reference", "text": format!("i{i}") }))
        .collect();
    let invalid_consumer = [
        json!({ "id": 1, "op": "hello", "major": 1, "minor": 0, "application": { "id": "a", "name": "A" } }),
        json!({ "id": 1, "op": "hello", "major": 2, "minor": 0, "application": { "id": "a", "name": "A" } }),
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "application": { "id": "a", "name": "A" }, "features": null }),
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "application": { "id": "a", "name": "A" }, "min_security": "BAD" }),
        json!({ "id": 1, "op": "set_security" }),
        json!({ "id": 1, "op": "set_security", "min_security": "BAD" }),
        json!({ "id": 1, "op": "start", "min_security": 123 }),
        json!({ "id": 1, "op": "decline", "session": "s-1", "min_security": "" }),
        json!({ "id": 1, "op": "claim", "min_security": "Upper" }),
        json!({ "id": 1, "op": "query_active", "ok": {} }),
        json!({ "id": 2, "op": "context", "session": "s-1", "context": { "items": too_many_items } }),
        json!({ "id": 3, "op": "live_transcript_edit", "session": "s-1", "edit": { "edit_revision": 0, "base_revision": 0, "text": "" } }),
        json!({ "event": "offer", "session": "s-1", "provider": "ASR", "security_level": null, "features": [] }),
        json!({ "event": "offer", "session": "s-1", "provider": "ASR", "security_level": "BAD", "features": [] }),
        json!({ "event": "transcript", "session": "s-1", "transcript": { "text": "" } }),
        json!({ "event": "live_transcript", "session": "s-1", "transcript": { "revision": 1, "stable": "", "tentative": "", "acked_edit_revision": -1 } }),
        json!({ "event": "status", "session": "s-1", "status": { "phase": "capturing", "state": "ok" } }),
    ];
    for (i, frame) in invalid_consumer.iter().enumerate() {
        if schemas.validate_consumer_frame(frame).is_ok() {
            return Err(format!("invalid consumer frame #{i} passed schema: {frame}"));
        }
    }

    // Validate SessionSnapshot & HelloReply $defs directly (ConsumerReply anyOf includes open EmptyOk)
    schemas
        .validate(
            "ddp-common.schema.json",
            "/$defs/HelloReply",
            &json!({
                "major": 0, "minor": 1, "features": ["context"],
                "security_levels": ["online", "self_hosted", "offline", "enclave"]
            }),
        )
        .map_err(|e| format!("valid HelloReply failed schema: {e}"))?;
    for bad_hr in [
        json!({ "major": 0, "minor": 1, "features": [], "security_levels": [] }),
        json!({ "major": 0, "minor": 1, "features": [], "security_levels": null }),
        json!({ "major": 0, "minor": 1, "features": [], "security_levels": ["online", "online"] }),
    ] {
        if schemas
            .validate("ddp-common.schema.json", "/$defs/HelloReply", &bad_hr)
            .is_ok()
        {
            return Err(format!("HelloReply schema accepted invalid payload: {bad_hr}"));
        }
    }
    schemas
        .validate(
            "ddp-consumer.schema.json",
            "/$defs/SessionSnapshot",
            &json!({
                "session": "s-1", "provider": "ASR", "security_level": "offline",
                "features": ["live_transcript", "live_transcript_edit"],
                "status": { "phase": "capturing", "state": "ok", "stalled": false },
                "latest_transcript": null, "last_edit_revision": 2
            }),
        )
        .map_err(|e| format!("valid SessionSnapshot failed schema: {e}"))?;
    if schemas
        .validate(
            "ddp-consumer.schema.json",
            "/$defs/SessionSnapshot",
            &json!({
                "session": "s-1", "provider": "ASR", "security_level": null, "features": [],
                "status": { "phase": "capturing", "state": "ok", "stalled": false }
            }),
        )
        .is_ok()
    {
        return Err("SessionSnapshot schema accepted security_level: null".into());
    }
    if schemas
        .validate(
            "ddp-consumer.schema.json",
            "/$defs/SessionSnapshot",
            &json!({
                "session": "s-1", "provider": "ASR", "features": [],
                "status": { "phase": "capturing", "state": "ok", "stalled": false },
                "last_edit_revision": null
            }),
        )
        .is_ok()
    {
        return Err("SessionSnapshot schema accepted last_edit_revision: null".into());
    }

    // Valid Provider frames
    let valid_provider = [
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "name": "Local ASR", "role": "capture", "features": ["visualization", "live_transcript", "live_transcript_edit", "end_intent", "context"] }),
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "name": "LLM Cleanup", "role": "processor", "features": ["live_transcript", "live_transcript_edit", "context"] }),
        json!({ "id": 2, "op": "begin" }),
        json!({ "id": 2, "ok": { "session": "s-1" } }),
        json!({ "id": 3, "op": "status", "session": "s-1", "status": { "phase": "processing", "state": "retrying", "code": "offline", "retry_after_ms": 2000 } }),
        json!({ "id": 4, "op": "heartbeat", "session": "s-1" }),
        json!({ "id": 5, "op": "resolve_end", "session": "s-1", "request_id": 1, "accepted": true }),
        json!({ "id": 6, "op": "complete", "session": "s-1", "transcript": { "text": "done", "acked_edit_revision": 1 }, "post_process": false }),
        json!({ "event": "start_session", "session": "s-1", "captured": false, "features": [] }),
        json!({ "event": "start_session", "session": "s-1", "captured": false, "features": [], "reason": "security_switch" }),
        json!({ "event": "start_session", "session": "s-1", "captured": true, "features": [], "reason": "consumer_start" }),
        json!({ "event": "start_session", "session": "s-1", "captured": false, "features": [], "reason": null }),
        json!({
            "event": "process_session",
            "session": "s-1",
            "transcript": { "text": "um ship draft", "submit": false },
            "last_revision": 3,
            "captured": true,
            "target": { "id": "org.a", "name": "A" },
            "context": { "field_kind": "comment", "title": "DDP 0.1" },
            "latest_edit": { "edit_revision": 1, "base_revision": 3, "text": "ship draft" },
            "features": ["live_transcript", "live_transcript_edit", "context"]
        }),
        json!({
            "event": "process_session",
            "session": "s-1",
            "transcript": { "text": "uncaptured" },
            "last_revision": 0,
            "captured": false,
            "features": []
        }),
        json!({ "event": "target_updated", "session": "s-1", "captured": true, "target": { "id": "a", "name": "A" }, "context": { "field_kind": "code" }, "features": ["context"] }),
        json!({ "event": "context", "session": "s-1", "context": null }),
        json!({ "event": "live_transcript_edit", "session": "s-1", "edit": { "edit_revision": 1, "base_revision": 0, "text": "edited" } }),
        json!({ "event": "end_requested", "session": "s-1", "request_id": 1 }),
        json!({ "event": "finished", "session": "s-1", "applied": true }),
        json!({ "event": "finished", "session": "s-1", "applied": false, "transcript": { "text": "refined" } }),
    ];
    for (i, frame) in valid_provider.iter().enumerate() {
        schemas
            .validate_provider_frame(frame)
            .map_err(|e| format!("valid provider frame #{i} failed schema: {e}"))?;
    }

    // Invalid Provider frames
    let invalid_provider = [
        // Unsupported major=1
        json!({ "id": 1, "op": "hello", "major": 1, "minor": 0, "name": "Local ASR" }),
        // Explicit features: null forbidden
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "name": "Local ASR", "features": null }),
        // Invalid role values
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "name": "Local ASR", "role": null }),
        json!({ "id": 1, "op": "hello", "major": 0, "minor": 1, "name": "Local ASR", "role": "unknown" }),
        // Explicit post_process: null forbidden
        json!({ "id": 2, "op": "complete", "session": "s-1", "transcript": { "text": "x" }, "post_process": null }),
        // ProviderStatus forbids `stalled`
        json!({ "id": 3, "op": "status", "session": "s-1", "status": { "phase": "capturing", "state": "ok", "stalled": false } }),
        // captured=false forbids non-empty features
        json!({ "event": "target_updated", "session": "s-1", "captured": false, "features": ["context"] }),
        json!({ "event": "start_session", "session": "s-1", "captured": false, "features": ["context"], "reason": "security_switch" }),
        json!({ "event": "start_session", "session": "s-1", "captured": false, "features": [], "reason": "BAD_REASON" }),
        // non-null context without "context" feature
        json!({ "event": "target_updated", "session": "s-1", "captured": true, "context": { "field_kind": "code" }, "features": [] }),
        // process_session non-null latest_edit without "live_transcript_edit" feature
        json!({
            "event": "process_session",
            "session": "s-1",
            "transcript": { "text": "raw" },
            "last_revision": 0,
            "captured": true,
            "latest_edit": { "edit_revision": 1, "base_revision": 0, "text": "e" },
            "features": ["live_transcript"]
        }),
    ];
    for (i, frame) in invalid_provider.iter().enumerate() {
        if schemas.validate_provider_frame(frame).is_ok() {
            return Err(format!("invalid provider frame #{i} passed schema: {frame}"));
        }
    }

    // Endpoint schema
    schemas.validate_endpoint(&json!({
        "major": 0,
        "minor": 1,
        "transport": "unix",
        "consumer": "/run/user/1000/dictation-api/consumer.sock",
        "provider": "/run/user/1000/dictation-api/provider.sock"
    }))?;
    if schemas
        .validate_endpoint(&json!({ "major": 1, "minor": 0, "transport": "unix", "consumer": "/run/user/1000/dictation-api/consumer.sock" }))
        .is_ok()
    {
        return Err("Endpoint schema accepted major=1".into());
    }
    if schemas
        .validate_endpoint(&json!({ "major": 0, "minor": 1, "transport": "unix", "consumer": "relative.sock" }))
        .is_ok()
    {
        return Err("Endpoint schema accepted relative unix path".into());
    }
    Ok(())
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_registry_invariants() {
        check_registry_invariants().unwrap();
    }

    #[test]
    fn test_ijson_and_wire_framing() {
        check_ijson_and_wire_framing().unwrap();
    }

    #[test]
    fn test_primitives_abnf_and_utf8() {
        check_primitives_abnf_and_utf8().unwrap();
    }

    #[test]
    fn test_png_and_base64() {
        check_png_and_base64().unwrap();
    }

    #[test]
    fn test_payload_validators() {
        check_payload_validators().unwrap();
    }

    #[test]
    fn test_raw_conn_loopback() {
        check_raw_conn_loopback().unwrap();
    }

    #[test]
    fn test_bridge_streams() {
        check_bridge_streams().unwrap();
    }

    #[test]
    fn test_companion_schemas_if_present() {
        let candidate = env::var("DDP_SCHEMA_DIR")
            .map(PathBuf::from)
            .ok()
            .or_else(|| {
                let rel = PathBuf::from("../../schema");
                rel.join("ddp-common.schema.json").exists().then_some(rel)
            });
        if let Some(dir) = candidate {
            check_companion_schemas(&dir).unwrap();
        }
    }
}
