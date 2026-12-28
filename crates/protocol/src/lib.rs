//! Desktop Dictation Protocol (DDP 0.1) wire types, validation, and framing.

pub mod constants;
pub mod consumer;
mod ijson;
pub mod png;
pub mod provider;
pub mod types;
pub mod validation;
pub mod wire;

pub use constants::*;
pub use consumer::{
    ActiveStatusReply, ConsumerCommand, ConsumerEvent, ConsumerReply, ConsumerRequest, EndReply,
    SessionSnapshot,
};
pub use png::{PngMetadata, decode_base64, encode_base64, encode_png_base64, validate_png_bytes};
pub use provider::{
    BeginReply, ProviderCommand, ProviderEvent, ProviderReply, ProviderRequest, ProviderRole,
};
pub use types::{
    ApiError, ApplicationInfo, ContextItem, DictationContext, DisconnectedEvent, EmptyOk,
    EndedEvent, Endpoint, ErrorResponse, HelloReply, LiveTranscript, LiveTranscriptEdit,
    ProviderStatus, Role, SessionPhase, SessionStatus, Transcript, Transport, VisualizationFrame,
};
pub use validation::{
    ValidationError, intersect_features, validate_application_info, validate_consumer_event,
    validate_consumer_request, validate_context_item, validate_context_text,
    validate_diagnostic_message, validate_dictation_context, validate_endpoint,
    validate_extension_id, validate_feature_id, validate_feature_list, validate_hello_reply,
    validate_icon_png, validate_live_transcript, validate_live_transcript_edit,
    validate_non_empty_identifier, validate_non_negative_safe_int, validate_normalized_unit,
    validate_open_code, validate_positive_safe_int, validate_provider_event,
    validate_provider_request, validate_provider_status, validate_security_level_list,
    validate_session_id, validate_session_snapshot, validate_session_status, validate_transcript,
    validate_visualization_frame,
};

use ts_rs::TS;

/// Export TypeScript definitions for all DDP 0.1 wire types into `directory/protocol.ts`.
pub fn export_typescript(directory: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(directory)?;
    let definitions = [
        Transport::decl(),
        Role::decl(),
        Endpoint::decl(),
        ApplicationInfo::decl(),
        VisualizationFrame::decl(),
        LiveTranscript::decl(),
        LiveTranscriptEdit::decl(),
        SessionPhase::decl(),
        ProviderStatus::decl(),
        SessionStatus::decl(),
        Transcript::decl(),
        ContextItem::decl(),
        DictationContext::decl(),
        ApiError::decl(),
        HelloReply::decl(),
        EmptyOk::decl(),
        ErrorResponse::decl(),
        EndedEvent::decl(),
        DisconnectedEvent::decl(),
        SessionSnapshot::decl(),
        ActiveStatusReply::decl(),
        EndReply::decl(),
        ConsumerRequest::decl(),
        ConsumerCommand::decl(),
        ConsumerReply::decl(),
        ConsumerEvent::decl(),
        ProviderRole::decl(),
        BeginReply::decl(),
        ProviderRequest::decl(),
        ProviderCommand::decl(),
        ProviderReply::decl(),
        ProviderEvent::decl(),
    ];
    let text = definitions
        .iter()
        .map(|d| format!("export {d}\n"))
        .collect::<String>();
    std::fs::write(
        directory.join("protocol.ts"),
        format!("// Generated from dictation-protocol (DDP 0.1) by ts-rs. Do not edit.\n{text}"),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{
        BrokerMessage, CommandParseError, FrameError, HelloMajorCheck, encode_command,
        encode_error, encode_event, encode_ok, parse_broker_message, parse_ijson,
        parse_raw_command, read_frame, validate_ijson,
    };
    use std::io::Cursor;

    fn make_minimal_png(width: u32, height: u32) -> Vec<u8> {
        let mut png = Vec::new();
        // 8-byte PNG signature
        png.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        // IHDR chunk length = 13
        png.extend_from_slice(&13u32.to_be_bytes());
        // Chunk type = IHDR
        png.extend_from_slice(b"IHDR");
        // Width, height
        png.extend_from_slice(&width.to_be_bytes());
        png.extend_from_slice(&height.to_be_bytes());
        // Bit depth=8, color type=6 (RGBA), compression=0, filter=0, interlace=0
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        // 4-byte placeholder CRC
        png.extend_from_slice(&[0, 0, 0, 0]);
        png
    }

    #[test]
    fn constants_match_rfc() {
        assert_eq!(PROTOCOL_MAJOR, 0);
        assert_eq!(PROTOCOL_MINOR, 1);
        assert_eq!(MAX_FRAME_BYTES, 1_048_576);
        assert_eq!(MAX_JSON_DEPTH, 32);
        assert_eq!(MAX_ICON_BYTES, 65_536);
        assert_eq!(MAX_ICON_BASE64_CHARS, 87_384);
        assert_eq!(MAX_ICON_DIMENSION, 256);
        assert_eq!(MAX_VISUALIZATION_BANDS, 16);
        assert_eq!(MAX_VISUALIZATION_HZ, 30);
        assert_eq!(MAX_CONTEXT_TEXT_BYTES, 4096);
        assert_eq!(MAX_CONTEXT_ITEMS, 32);
        assert_eq!(MAX_CONTEXT_TOTAL_BYTES, 65_536);
        assert_eq!(MAX_CONTEXT_VOCABULARY, 128);
        assert_eq!(MAX_FEATURES, 64);
        assert_eq!(MAX_SECURITY_LEVELS, 64);
        assert_eq!(
            DEFAULT_SECURITY_LEVELS,
            &[security_levels::ONLINE, security_levels::OFFLINE]
        );
        assert_eq!(security_levels::ONLINE, "online");
        assert_eq!(security_levels::OFFLINE, "offline");
        assert_eq!(start_reasons::CONSUMER_START, "consumer_start");
        assert_eq!(start_reasons::BROKER_TRIGGER, "broker_trigger");
        assert_eq!(start_reasons::SECURITY_SWITCH, "security_switch");
        assert_eq!(error_codes::INSUFFICIENT_SECURITY, "insufficient_security");
        assert_eq!(ended_codes::INSUFFICIENT_SECURITY, "insufficient_security");
        assert_eq!(
            CORE_FEATURES,
            &[
                FEATURE_VISUALIZATION,
                FEATURE_LIVE_TRANSCRIPT,
                FEATURE_LIVE_TRANSCRIPT_EDIT,
                FEATURE_END_INTENT,
                FEATURE_CONTEXT,
            ]
        );
        assert_eq!(
            PROCESSING_FEATURES,
            &[
                FEATURE_LIVE_TRANSCRIPT,
                FEATURE_LIVE_TRANSCRIPT_EDIT,
                FEATURE_CONTEXT,
            ]
        );
        assert_eq!(field_kinds::COMMENT, "comment");
        assert_eq!(context_item_kinds::SURROUNDING_BEFORE, "surrounding_before");
        assert_eq!(context_item_kinds::SURROUNDING_AFTER, "surrounding_after");
        assert_eq!(context_item_kinds::CONVERSATION_TURN, "conversation_turn");
        assert_eq!(context_item_kinds::QUOTED_EXCERPT, "quoted_excerpt");
        assert_eq!(context_item_kinds::REFERENCE, "reference");
        assert_eq!(HELLO_TIMEOUT_MS, 5_000);
        assert_eq!(START_TIMEOUT_MS, 5_000);
        assert_eq!(OFFER_TIMEOUT_MS, 5_000);
        assert_eq!(STALL_TIMEOUT_MS, 1_000);
        assert_eq!(PROVIDER_TIMEOUT_MS, 30_000);
        assert_eq!(DELIVERY_TIMEOUT_MS, 10_000);
        assert_eq!(END_INTENT_TIMEOUT_MS, 5_000);
        assert_eq!(FOCUS_QUERY_WINDOW_MS, 2_000);
    }

    #[test]
    fn ijson_rejects_duplicate_keys_including_escaped() {
        assert!(matches!(
            validate_ijson(br#"{"a":1,"a":2}"#),
            Err(FrameError::DuplicateKey(k)) if k == "a"
        ));
        assert!(matches!(
            validate_ijson(br#"{"a":1,"\u0061":2}"#),
            Err(FrameError::DuplicateKey(k)) if k == "a"
        ));
        assert!(matches!(
            validate_ijson(br#"{"outer":[{"x":1,"x":2}]}"#),
            Err(FrameError::DuplicateKey(k)) if k == "x"
        ));
    }

    #[test]
    fn ijson_surrogate_handling() {
        // Valid surrogate pair U+1F600 (grinning face)
        let val = validate_ijson(br#"{"s":"\uD83D\uDE00"}"#).unwrap();
        assert_eq!(val["s"], "😀");

        // Lone high surrogate
        assert!(matches!(
            validate_ijson(br#"{"s":"\uD83D"}"#),
            Err(FrameError::InvalidSurrogate)
        ));
        // High surrogate followed by non-low
        assert!(matches!(
            validate_ijson(br#"{"s":"\uD83D\u0041"}"#),
            Err(FrameError::InvalidSurrogate)
        ));
        // High surrogate followed by plain char
        assert!(matches!(
            validate_ijson(br#"{"s":"\uD83Dx"}"#),
            Err(FrameError::InvalidSurrogate)
        ));
        // Lone low surrogate
        assert!(matches!(
            validate_ijson(br#"{"s":"\uDE00"}"#),
            Err(FrameError::InvalidSurrogate)
        ));
    }

    #[test]
    fn ijson_depth_limit_exact_boundary() {
        // Depth 32: 32 nested objects -> allowed
        let mut ok_json = String::new();
        for _ in 0..31 {
            ok_json.push_str(r#"{"a":"#);
        }
        ok_json.push_str("{}");
        for _ in 0..31 {
            ok_json.push('}');
        }
        assert!(validate_ijson(ok_json.as_bytes()).is_ok());

        // Depth 33: 33 nested objects -> rejected
        let mut deep_json = String::new();
        for _ in 0..32 {
            deep_json.push_str(r#"{"a":"#);
        }
        deep_json.push_str("{}");
        for _ in 0..32 {
            deep_json.push('}');
        }
        assert!(matches!(
            validate_ijson(deep_json.as_bytes()),
            Err(FrameError::DepthExceeded)
        ));

        // Arrays count toward nesting depth as well
        let mut deep_arr = String::from(r#"{"a":"#);
        for _ in 0..32 {
            deep_arr.push('[');
        }
        for _ in 0..32 {
            deep_arr.push(']');
        }
        deep_arr.push('}');
        assert!(matches!(
            validate_ijson(deep_arr.as_bytes()),
            Err(FrameError::DepthExceeded)
        ));
    }

    #[test]
    fn ijson_rejects_non_object_top_level_and_bad_syntax() {
        assert!(matches!(
            validate_ijson(b"[]"),
            Err(FrameError::TopLevelNotObject)
        ));
        assert!(parse_ijson(b"[]").is_ok());
        assert!(validate_ijson(br#"{"a":1,}"#).is_err());
        assert!(validate_ijson(br#"{"a":01}"#).is_err());
        assert!(validate_ijson(br#"{"a":1.}"#).is_err());
        assert!(validate_ijson(br#"{"a":1e}"#).is_err());
        assert!(validate_ijson(br#"{"a":1e99999}"#).is_err());
        assert!(validate_ijson(br#"{}{}"#).is_err());
        assert!(matches!(
            validate_ijson(&[b'{', 0xFF, b'}']),
            Err(FrameError::InvalidUtf8)
        ));
    }

    #[test]
    fn read_frame_enforces_size_cr_utf8_and_eof() {
        let mut r = Cursor::new(b"{\"id\":1,\"op\":\"begin\"}\n".to_vec());
        let frame = read_frame(&mut r).unwrap().unwrap();
        assert_eq!(frame, br#"{"id":1,"op":"begin"}"#);
        assert_eq!(read_frame(&mut r).unwrap(), None);

        // CR rejected
        let mut r = Cursor::new(b"{\"id\":1}\r\n".to_vec());
        assert!(matches!(read_frame(&mut r), Err(FrameError::CarriageReturn)));

        // EOF mid-frame rejected
        let mut r = Cursor::new(b"{\"id\":1}".to_vec());
        assert!(matches!(read_frame(&mut r), Err(FrameError::UnexpectedEof)));

        // Empty line rejected
        let mut r = Cursor::new(b"\n".to_vec());
        assert!(matches!(read_frame(&mut r), Err(FrameError::EmptyFrame)));

        // Invalid UTF-8 rejected
        let mut r = Cursor::new(vec![b'{', 0x80, b'}', b'\n']);
        assert!(matches!(read_frame(&mut r), Err(FrameError::InvalidUtf8)));

        // Exactly MAX_FRAME_BYTES including LF succeeds (at raw-frame layer)
        let mut exact = vec![b' '; MAX_FRAME_BYTES - 1];
        exact.push(b'\n');
        let mut r = Cursor::new(exact);
        assert_eq!(read_frame(&mut r).unwrap().unwrap().len(), MAX_FRAME_BYTES - 1);

        // MAX_FRAME_BYTES + 1 including LF rejected BEFORE UTF-8 check
        let mut too_big = vec![0xFF; MAX_FRAME_BYTES];
        too_big.push(b'\n');
        let mut r = Cursor::new(too_big);
        assert!(matches!(read_frame(&mut r), Err(FrameError::FrameTooLarge)));
    }

    #[test]
    fn png_base64_validation() {
        let png = make_minimal_png(64, 128);
        let b64 = encode_png_base64(&png).unwrap();
        let meta = validate_icon_png(&b64).unwrap();
        assert_eq!(meta.width, 64);
        assert_eq!(meta.height, 128);
        assert_eq!(meta.byte_len, png.len());

        // Dimensions out of bounds
        assert!(encode_png_base64(&make_minimal_png(0, 16)).is_err());
        assert!(encode_png_base64(&make_minimal_png(257, 16)).is_err());
        assert!(encode_png_base64(&make_minimal_png(16, 257)).is_err());
        assert!(encode_png_base64(&make_minimal_png(256, 256)).is_ok());

        // Bad signature / SVG / path / URL
        assert!(validate_icon_png("/usr/share/icons/app.png").is_err());
        assert!(validate_icon_png("https://example.com/icon.png").is_err());
        assert!(validate_icon_png(&encode_base64(b"<svg></svg>")).is_err());

        // Whitespace in base64 rejected
        let with_space = format!("{} ", &b64[..b64.len() - 1]);
        assert!(validate_icon_png(&with_space).is_err());

        // Non-canonical trailing padding bits rejected
        // "AB==" has v1=1 (0b000001), trailing 4 bits non-zero
        assert!(decode_base64("AB==").is_err());
        // "AA==" is valid (1 zero byte)
        assert_eq!(decode_base64("AA==").unwrap(), vec![0]);

        // Decoded size > MAX_ICON_BYTES rejected
        let mut huge = make_minimal_png(16, 16);
        huge.resize(MAX_ICON_BYTES + 1, 0);
        let huge_b64 = encode_base64(&huge);
        assert!(validate_icon_png(&huge_b64).is_err());
    }

    #[test]
    fn endpoint_validation() {
        let unix = Endpoint {
            major: 0,
            minor: 1,
            transport: Transport::Unix,
            consumer: Some("/run/user/1000/dictation-api/consumer.sock".into()),
            provider: Some("/run/user/1000/dictation-api/provider.sock".into()),
        };
        assert!(unix.validate().is_ok());

        let pipe = Endpoint {
            major: 0,
            minor: 1,
            transport: Transport::NamedPipe,
            consumer: Some(r"\\.\pipe\dictation-api-consumer".into()),
            provider: None,
        };
        assert!(pipe.validate().is_ok());

        // Missing both consumer and provider
        let empty = Endpoint {
            major: 0,
            minor: 1,
            transport: Transport::Unix,
            consumer: None,
            provider: None,
        };
        assert!(empty.validate().is_err());

        // Wrong major
        let bad_major = Endpoint { major: 1, ..unix.clone() };
        assert!(bad_major.validate().is_err());

        // Bad prefix for unix
        let bad_unix = Endpoint {
            consumer: Some("relative.sock".into()),
            ..unix.clone()
        };
        assert!(bad_unix.validate().is_err());

        // Bare "/" invalid
        let bare_slash = Endpoint {
            consumer: Some("/".into()),
            ..unix.clone()
        };
        assert!(bare_slash.validate().is_err());

        // Bad prefix for named pipe
        let bad_pipe = Endpoint {
            consumer: Some("/run/pipe".into()),
            ..pipe.clone()
        };
        assert!(bad_pipe.validate().is_err());
    }

    #[test]
    fn feature_and_code_validators() {
        assert!(validate_open_code("ok").is_ok());
        assert!(validate_open_code("live_transcript").is_ok());
        assert!(validate_open_code("a1_b2").is_ok());
        assert!(validate_open_code("").is_err());
        assert!(validate_open_code("1abc").is_err());
        assert!(validate_open_code("BadCode").is_err());
        assert!(validate_open_code("bad-code").is_err());

        assert!(validate_extension_id("org.example.word_timestamps@1").is_ok());
        assert!(validate_extension_id("com.acme.v2-ext@999999999").is_ok());
        assert!(validate_extension_id("single@1").is_err());
        assert!(validate_extension_id("org.example@0").is_err());
        assert!(validate_extension_id("org.example@01").is_err());
        assert!(validate_extension_id("org.example@1000000000").is_err());
        assert!(validate_extension_id("org.example").is_err());

        assert!(validate_feature_list(&[
            FEATURE_VISUALIZATION.into(),
            "org.example.timestamps@1".into()
        ])
        .is_ok());
        assert!(validate_feature_list(&[
            FEATURE_CONTEXT.into(),
            FEATURE_CONTEXT.into()
        ])
        .is_err());
    }

    #[test]
    fn wire_consumer_requests_and_edge_cases() {
        // QueryActive flat wire format
        let encoded = encode_command(7, &ConsumerRequest::QueryActive).unwrap();
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.id, 7);
        assert_eq!(raw.op, "query_active");
        assert_eq!(
            raw.parse_consumer_request().unwrap(),
            ConsumerRequest::QueryActive
        );

        // Context with null MUST include "context": null on the wire
        let ctx_clear = ConsumerRequest::Context {
            session: "s-1".into(),
            context: None,
        };
        let encoded = encode_command(8, &ctx_clear).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.contains(r#""context":null"#), "got: {text}");
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.parse_consumer_request().unwrap(), ctx_clear);

        // Context missing "context" field MUST fail
        let missing_ctx = br#"{"id":8,"op":"context","session":"s-1"}"#;
        let raw = parse_raw_command(missing_ctx).unwrap();
        assert!(matches!(
            raw.parse_consumer_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        // Hello with omitted features defaults to []
        let hello_no_feat = br#"{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"app","name":"App"}}"#;
        let raw = parse_raw_command(hello_no_feat).unwrap();
        assert_eq!(raw.check_hello_major(), HelloMajorCheck::ValidZero);
        assert!(matches!(
            raw.parse_consumer_request(),
            Ok(ConsumerRequest::Hello { features, .. }) if features.is_empty()
        ));

        // Hello with features: null MUST fail with invalid_argument
        let hello_null_feat = br#"{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"app","name":"App"},"features":null}"#;
        let raw = parse_raw_command(hello_null_feat).unwrap();
        assert!(matches!(
            raw.parse_consumer_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        // Hello with major != 0 detected before 0.1 schema
        let hello_v1 = br#"{"id":1,"op":"hello","major":1,"minor":0}"#;
        let raw = parse_raw_command(hello_v1).unwrap();
        assert_eq!(raw.check_hello_major(), HelloMajorCheck::UnsupportedMajor(1));

        // Unknown op -> UnsupportedOperation
        let unknown_op = br#"{"id":9,"op":"future_op","foo":123}"#;
        let raw = parse_raw_command(unknown_op).unwrap();
        assert!(matches!(
            raw.parse_consumer_request(),
            Err(CommandParseError::UnsupportedOperation(op)) if op == "future_op"
        ));

        // Unknown fields ignored on valid request (RFC §4.2)
        let extra_fields = br#"{"id":10,"op":"start","future_field":{"nested":true}}"#;
        let raw = parse_raw_command(extra_fields).unwrap();
        assert_eq!(
            raw.parse_consumer_request().unwrap(),
            ConsumerRequest::Start {
                context: None,
                min_security: None,
            }
        );
    }

    #[test]
    fn wire_provider_requests_and_edge_cases() {
        // ProviderStatus MUST reject "stalled"
        let bad_status = br#"{"id":2,"op":"status","session":"s-1","status":{"phase":"capturing","state":"ok","stalled":false}}"#;
        let raw = parse_raw_command(bad_status).unwrap();
        assert!(matches!(
            raw.parse_provider_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        // ProviderStatus ignores unknown forward-compat fields
        let good_status = br#"{"id":2,"op":"status","session":"s-1","status":{"phase":"processing","state":"retrying","code":"offline","retry_after_ms":2000,"future":1}}"#;
        let raw = parse_raw_command(good_status).unwrap();
        assert!(raw.parse_provider_request().is_ok());

        // Empty transcript without submit=true MUST fail
        let empty_tx = br#"{"id":3,"op":"complete","session":"s-1","transcript":{"text":""}}"#;
        let raw = parse_raw_command(empty_tx).unwrap();
        assert!(matches!(
            raw.parse_provider_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        // Empty transcript WITH submit=true MUST succeed
        let submit_only = br#"{"id":3,"op":"complete","session":"s-1","transcript":{"text":"","submit":true}}"#;
        let raw = parse_raw_command(submit_only).unwrap();
        assert!(raw.parse_provider_request().is_ok());

        // Visualization with empty bands [] MUST fail
        let empty_bands = br#"{"id":4,"op":"visualization","session":"s-1","frame":{"level":0.5,"bands":[]}}"#;
        let raw = parse_raw_command(empty_bands).unwrap();
        assert!(matches!(
            raw.parse_provider_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        // LiveTranscript revision 0 or > 2^53-1 MUST fail
        let rev0 = br#"{"id":5,"op":"live_transcript","session":"s-1","transcript":{"revision":0,"stable":"","tentative":""}}"#;
        assert!(parse_raw_command(rev0).unwrap().parse_provider_request().is_err());
        let rev_huge = br#"{"id":5,"op":"live_transcript","session":"s-1","transcript":{"revision":9007199254740992,"stable":"","tentative":""}}"#;
        assert!(parse_raw_command(rev_huge).unwrap().parse_provider_request().is_err());

        // Begin unit variant flat wire round-trip
        let encoded = encode_command(1, &ProviderRequest::Begin).unwrap();
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.parse_provider_request().unwrap(), ProviderRequest::Begin);
    }

    #[test]
    fn wire_broker_messages_and_envelope_exclusivity() {
        let ok_bytes = encode_ok(4, &ActiveStatusReply { active: true }).unwrap();
        let msg = parse_broker_message(&ok_bytes[..ok_bytes.len() - 1]).unwrap();
        assert!(matches!(msg, BrokerMessage::Ok { id: 4, .. }));

        let err_bytes = encode_error(5, &ApiError::new("not_focused", "Not focused.")).unwrap();
        let msg = parse_broker_message(&err_bytes[..err_bytes.len() - 1]).unwrap();
        assert!(matches!(msg, BrokerMessage::Error { id: 5, .. }));

        let ev_bytes = encode_event(&ConsumerEvent::ActiveCleared).unwrap();
        let msg = parse_broker_message(&ev_bytes[..ev_bytes.len() - 1]).unwrap();
        assert!(matches!(msg, BrokerMessage::Event { ref event, .. } if event == "active_cleared"));

        // ProviderEvent::Context with null serializes "context":null and rejects missing context
        let prov_ctx = encode_event(&ProviderEvent::Context {
            session: "s-1".into(),
            context: None,
        })
        .unwrap();
        assert!(std::str::from_utf8(&prov_ctx).unwrap().contains(r#""context":null"#));
        let missing_ctx_ev = br#"{"event":"context","session":"s-1"}"#;
        assert!(serde_json::from_slice::<ProviderEvent>(missing_ctx_ev).is_err());

        // Envelope mutual exclusion violations
        assert!(parse_raw_command(br#"{"id":1,"op":"begin","ok":{}}"#).is_err());
        assert!(parse_raw_command(br#"{"id":1,"op":"begin","event":"ended"}"#).is_err());
        assert!(parse_raw_command(br#"{"id":1.0,"op":"begin"}"#).is_err());
        assert!(parse_broker_message(br#"{"id":1,"ok":{},"error":{"code":"x","message":"y"}}"#).is_err());
        assert!(parse_broker_message(br#"{"id":1,"event":"active_cleared"}"#).is_err());
        assert!(parse_broker_message(br#"{"id":1,"ok":42}"#).is_err());
    }

    #[test]
    fn context_text_control_and_utf8_byte_bounds() {
        // HT, LF, CR allowed
        assert!(validate_context_text("line1\n\tline2\r\n").is_ok());
        // NUL and DEL forbidden
        assert!(validate_context_text("abc\x00def").is_err());
        assert!(validate_context_text("abc\x7fdef").is_err());
        assert!(validate_context_text("abc\x0bdef").is_err());

        // Exact UTF-8 byte boundary (4-byte emoji * 1024 = 4096 bytes OK; 1025 = 4100 bytes ERR)
        let ok_utf8 = "😀".repeat(1024);
        assert_eq!(ok_utf8.len(), MAX_CONTEXT_TEXT_BYTES);
        assert!(validate_context_text(&ok_utf8).is_ok());

        let too_long_utf8 = "😀".repeat(1025);
        assert!(validate_context_text(&too_long_utf8).is_err());
    }

    #[test]
    fn typescript_export_succeeds_without_bigint() {
        let dir = std::env::temp_dir().join(format!(
            "dictation-protocol-ts-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        export_typescript(&dir).unwrap();
        let ts = std::fs::read_to_string(dir.join("protocol.ts")).unwrap();
        assert!(!ts.contains("bigint"), "unexpected bigint in protocol.ts:\n{ts}");
        assert!(ts.contains("export type ConsumerRequest"));
        assert!(ts.contains("export type ProviderRequest"));
        assert!(ts.contains("export type ConsumerEvent"));
        assert!(ts.contains("export type ProviderEvent"));
        assert!(ts.contains("export type SessionSnapshot"));
        assert!(ts.contains("export type DictationContext"));
        assert!(ts.contains("export type ConsumerCommand"));
        assert!(ts.contains("export type ProviderCommand"));
        assert!(ts.contains("export type ErrorResponse"));
        // Context op/event must require `context: DictationContext | null` (not optional)
        assert!(
            ts.contains("context: DictationContext | null"),
            "missing required nullable context in protocol.ts:\n{ts}"
        );
        assert!(ts.contains("export type ContextItem"));
        assert!(ts.contains("export type LiveTranscriptEdit"));
        assert!(ts.contains("export type ProviderRole"));
        assert!(ts.contains("process_session"));
        assert!(ts.contains("live_transcript_edit"));
        assert!(ts.contains("acked_edit_revision"));
        assert!(ts.contains("last_edit_revision"));
        assert!(ts.contains("set_security"));
        assert!(
            ts.contains("min_security: string | null"),
            "missing required nullable min_security for set_security in protocol.ts:\n{ts}"
        );
        assert!(ts.contains("security_levels"));
        assert!(ts.contains("security_level"));
        assert!(ts.contains("reason"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn structured_dictation_context_and_bounds() {
        let valid = DictationContext {
            field_kind: Some(field_kinds::COMMENT.into()),
            language: Some("rust".into()),
            location: Some("Thread: dictation".into()),
            title: Some("DDP 0.1 Revision".into()),
            summary: Some("Structured context and processor chaining.".into()),
            before_cursor: Some("Please clarify ".into()),
            selected: Some(String::new()),
            after_cursor: Some(String::new()),
            items: Some(vec![
                ContextItem {
                    kind: context_item_kinds::CONVERSATION_TURN.into(),
                    role: Some("assistant".into()),
                    label: None,
                    language: None,
                    text: "At most one capturing session at a time.".into(),
                },
                ContextItem {
                    kind: context_item_kinds::QUOTED_EXCERPT.into(),
                    role: Some("assistant".into()),
                    label: Some("Quoted passage".into()),
                    language: Some("markdown".into()),
                    text: "one capturing session".into(),
                },
            ]),
            vocabulary: Some(vec!["DictationContext".into(), "LiveTranscriptEdit".into()]),
        };
        assert!(validate_dictation_context(&valid).is_ok());

        // Serialization omits None optional fields on ContextItem and DictationContext
        let json = serde_json::to_string(&valid).unwrap();
        assert!(!json.contains("surrounding"));
        let roundtrip: DictationContext = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, valid);

        // Invalid language / title / item kind / item role / item label / item language rejected
        assert!(
            validate_dictation_context(&DictationContext {
                language: Some("Rust".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate_dictation_context(&DictationContext {
                title: Some(String::new()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate_context_item(&ContextItem {
                kind: "BadKind".into(),
                role: None,
                label: None,
                language: None,
                text: "ok".into(),
            })
            .is_err()
        );
        assert!(
            validate_context_item(&ContextItem {
                kind: context_item_kinds::REFERENCE.into(),
                role: Some(String::new()),
                label: None,
                language: None,
                text: "ok".into(),
            })
            .is_err()
        );
        assert!(
            validate_context_item(&ContextItem {
                kind: context_item_kinds::REFERENCE.into(),
                role: None,
                label: Some("bad\nlabel".into()),
                language: None,
                text: "ok".into(),
            })
            .is_err()
        );
        assert!(
            validate_context_item(&ContextItem {
                kind: context_item_kinds::REFERENCE.into(),
                role: None,
                label: None,
                language: Some("bad-lang".into()),
                text: "ok".into(),
            })
            .is_err()
        );

        // MAX_CONTEXT_ITEMS (32) boundary
        let make_item = |text: String| ContextItem {
            kind: context_item_kinds::REFERENCE.into(),
            role: None,
            label: None,
            language: None,
            text,
        };
        let ok_items = DictationContext {
            items: Some((0..MAX_CONTEXT_ITEMS).map(|_| make_item("x".into())).collect()),
            ..Default::default()
        };
        assert!(validate_dictation_context(&ok_items).is_ok());

        let too_many_items = DictationContext {
            items: Some(
                (0..=MAX_CONTEXT_ITEMS)
                    .map(|_| make_item("x".into()))
                    .collect(),
            ),
            ..Default::default()
        };
        assert!(validate_dictation_context(&too_many_items).is_err());

        // MAX_CONTEXT_TOTAL_BYTES (65536) boundary across summary + cursor fields + items[].text
        // 16 * 4096 = 65536 bytes exact: 4 top-level fields (4 * 4096) + 12 items (12 * 4096) = 65536
        let chunk = "a".repeat(MAX_CONTEXT_TEXT_BYTES);
        let exact_total = DictationContext {
            summary: Some(chunk.clone()),
            before_cursor: Some(chunk.clone()),
            selected: Some(chunk.clone()),
            after_cursor: Some(chunk.clone()),
            items: Some((0..12).map(|_| make_item(chunk.clone())).collect()),
            ..Default::default()
        };
        assert!(validate_dictation_context(&exact_total).is_ok());

        // Adding 1 more byte in an item exceeds MAX_CONTEXT_TOTAL_BYTES
        let mut over_total = exact_total;
        over_total
            .items
            .as_mut()
            .unwrap()
            .push(make_item("b".into()));
        assert!(validate_dictation_context(&over_total).is_err());

        // Multi-byte UTF-8 counts bytes, not chars, toward MAX_CONTEXT_TOTAL_BYTES
        let utf8_chunk = "😀".repeat(1024); // 4096 UTF-8 bytes
        let utf8_over = DictationContext {
            items: Some((0..17).map(|_| make_item(utf8_chunk.clone())).collect()),
            ..Default::default()
        };
        assert!(validate_dictation_context(&utf8_over).is_err());
    }

    #[test]
    fn live_transcript_edit_and_acked_edit_revision() {
        // Consumer live_transcript_edit wire round-trip
        let edit = LiveTranscriptEdit {
            edit_revision: 1,
            base_revision: 0,
            text: "edited text".into(),
        };
        let req = ConsumerRequest::LiveTranscriptEdit {
            session: "s-1".into(),
            edit: edit.clone(),
        };
        let encoded = encode_command(12, &req).unwrap();
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.op, "live_transcript_edit");
        assert_eq!(raw.parse_consumer_request().unwrap(), req);

        // edit_revision must be 1..=MAX_SAFE_INT; base_revision must be 0..=MAX_SAFE_INT
        assert!(validate_live_transcript_edit(&edit).is_ok());
        assert!(
            validate_live_transcript_edit(&LiveTranscriptEdit {
                edit_revision: 0,
                base_revision: 0,
                text: String::new(),
            })
            .is_err()
        );
        assert!(
            validate_live_transcript_edit(&LiveTranscriptEdit {
                edit_revision: MAX_SAFE_INT + 1,
                base_revision: 0,
                text: String::new(),
            })
            .is_err()
        );
        assert!(
            validate_live_transcript_edit(&LiveTranscriptEdit {
                edit_revision: 1,
                base_revision: MAX_SAFE_INT + 1,
                text: String::new(),
            })
            .is_err()
        );

        // NonNegativeSafeInt helper bounds
        assert!(validate_non_negative_safe_int(0, "x").is_ok());
        assert!(validate_non_negative_safe_int(MAX_SAFE_INT, "x").is_ok());
        assert!(validate_non_negative_safe_int(MAX_SAFE_INT + 1, "x").is_err());

        // acked_edit_revision on LiveTranscript and Transcript
        let live_ok = LiveTranscript {
            revision: 3,
            stable: "hello ".into(),
            tentative: "world".into(),
            acked_edit_revision: Some(0),
        };
        assert!(validate_live_transcript(&live_ok).is_ok());
        let live_bad = LiveTranscript {
            acked_edit_revision: Some(MAX_SAFE_INT + 1),
            ..live_ok
        };
        assert!(validate_live_transcript(&live_bad).is_err());

        let tx_ok = Transcript {
            text: "hello".into(),
            submit: false,
            acked_edit_revision: Some(5),
        };
        assert!(validate_transcript(&tx_ok).is_ok());
        let tx_bad = Transcript {
            acked_edit_revision: Some(MAX_SAFE_INT + 1),
            ..tx_ok
        };
        assert!(validate_transcript(&tx_bad).is_err());

        // SessionSnapshot last_edit_revision serialization skips None and preserves Some
        let snap = SessionSnapshot {
            session: "s-1".into(),
            provider: "ASR".into(),
            security_level: None,
            features: vec![FEATURE_LIVE_TRANSCRIPT.into(), FEATURE_LIVE_TRANSCRIPT_EDIT.into()],
            status: SessionStatus::initial_capturing(),
            latest_transcript: None,
            last_edit_revision: None,
        };
        let snap_json = serde_json::to_string(&snap).unwrap();
        assert!(!snap_json.contains("last_edit_revision"));
        let snap_with_rev = SessionSnapshot {
            last_edit_revision: Some(4),
            ..snap
        };
        let snap_with_rev_json = serde_json::to_string(&snap_with_rev).unwrap();
        assert!(snap_with_rev_json.contains(r#""last_edit_revision":4"#));
        assert_eq!(
            serde_json::from_str::<SessionSnapshot>(&snap_with_rev_json).unwrap(),
            snap_with_rev
        );
    }

    #[test]
    fn provider_role_post_process_and_null_rejection() {
        // Default ProviderRole is Capture
        assert_eq!(ProviderRole::default(), ProviderRole::Capture);

        // hello without role -> role is None
        let hello_default = br#"{"id":1,"op":"hello","major":0,"minor":1,"name":"ASR"}"#;
        let raw = parse_raw_command(hello_default).unwrap();
        assert!(matches!(
            raw.parse_provider_request().unwrap(),
            ProviderRequest::Hello { role: None, .. }
        ));

        // hello with role: "capture" and role: "processor"
        let hello_capture =
            br#"{"id":1,"op":"hello","major":0,"minor":1,"name":"ASR","role":"capture"}"#;
        assert!(matches!(
            parse_raw_command(hello_capture)
                .unwrap()
                .parse_provider_request()
                .unwrap(),
            ProviderRequest::Hello {
                role: Some(ProviderRole::Capture),
                ..
            }
        ));

        let hello_processor = br#"{"id":1,"op":"hello","major":0,"minor":1,"name":"LLM","role":"processor","features":["live_transcript","context"]}"#;
        assert!(matches!(
            parse_raw_command(hello_processor)
                .unwrap()
                .parse_provider_request()
                .unwrap(),
            ProviderRequest::Hello {
                role: Some(ProviderRole::Processor),
                ..
            }
        ));

        // Explicit "role": null MUST be rejected (both via parse_provider_request and serde directly)
        let hello_null_role =
            br#"{"id":1,"op":"hello","major":0,"minor":1,"name":"ASR","role":null}"#;
        assert!(matches!(
            parse_raw_command(hello_null_role)
                .unwrap()
                .parse_provider_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));
        assert!(serde_json::from_slice::<ProviderCommand>(hello_null_role).is_err());

        // Unknown role value rejected
        let hello_bad_role =
            br#"{"id":1,"op":"hello","major":0,"minor":1,"name":"ASR","role":"hybrid"}"#;
        assert!(matches!(
            parse_raw_command(hello_bad_role)
                .unwrap()
                .parse_provider_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        // complete without post_process -> post_process is None
        let comp_default =
            br#"{"id":2,"op":"complete","session":"s-1","transcript":{"text":"hi"}}"#;
        assert!(matches!(
            parse_raw_command(comp_default)
                .unwrap()
                .parse_provider_request()
                .unwrap(),
            ProviderRequest::Complete {
                post_process: None,
                ..
            }
        ));

        // complete with post_process: false / true
        let comp_false = br#"{"id":2,"op":"complete","session":"s-1","transcript":{"text":"hi"},"post_process":false}"#;
        assert!(matches!(
            parse_raw_command(comp_false)
                .unwrap()
                .parse_provider_request()
                .unwrap(),
            ProviderRequest::Complete {
                post_process: Some(false),
                ..
            }
        ));

        // Explicit "post_process": null MUST be rejected (both via parse_provider_request and serde directly)
        let comp_null = br#"{"id":2,"op":"complete","session":"s-1","transcript":{"text":"hi"},"post_process":null}"#;
        assert!(matches!(
            parse_raw_command(comp_null)
                .unwrap()
                .parse_provider_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));
        assert!(serde_json::from_slice::<ProviderCommand>(comp_null).is_err());
    }

    #[test]
    fn provider_process_session_live_edit_and_finished_transcript() {
        assert!(ProviderEvent::is_known_event_name("process_session"));
        assert!(ProviderEvent::is_known_event_name("live_transcript_edit"));

        let proc_ev = ProviderEvent::ProcessSession {
            session: "s-42".into(),
            transcript: Transcript {
                text: "um ship the draft".into(),
                submit: false,
                acked_edit_revision: Some(1),
            },
            last_revision: 3,
            captured: true,
            target: Some(ApplicationInfo {
                id: "org.example.editor".into(),
                name: "Editor".into(),
                icon_png: None,
            }),
            context: Some(DictationContext {
                field_kind: Some(field_kinds::PROMPT.into()),
                title: Some("DDP 0.1".into()),
                ..Default::default()
            }),
            latest_edit: Some(LiveTranscriptEdit {
                edit_revision: 1,
                base_revision: 3,
                text: "ship the RFC-Draft".into(),
            }),
            features: vec![
                FEATURE_LIVE_TRANSCRIPT.into(),
                FEATURE_LIVE_TRANSCRIPT_EDIT.into(),
                FEATURE_CONTEXT.into(),
            ],
        };
        assert!(validate_provider_event(&proc_ev).is_ok());

        let encoded = encode_event(&proc_ev).unwrap();
        let decoded: ProviderEvent =
            serde_json::from_slice(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(decoded, proc_ev);

        // latest_edit without live_transcript_edit feature MUST fail validation
        let mut bad_latest_edit = proc_ev.clone();
        if let ProviderEvent::ProcessSession {
            ref mut features, ..
        } = bad_latest_edit
        {
            *features = vec![FEATURE_LIVE_TRANSCRIPT.into(), FEATURE_CONTEXT.into()];
        }
        assert!(validate_provider_event(&bad_latest_edit).is_err());

        // last_revision > MAX_SAFE_INT MUST fail validation
        let mut bad_last_rev = proc_ev.clone();
        if let ProviderEvent::ProcessSession {
            ref mut last_revision,
            ..
        } = bad_last_rev
        {
            *last_revision = MAX_SAFE_INT + 1;
        }
        assert!(validate_provider_event(&bad_last_rev).is_err());

        // Uncaptured process_session with empty features and no target/context/latest_edit succeeds
        let uncaptured_proc = ProviderEvent::ProcessSession {
            session: "s-42".into(),
            transcript: Transcript {
                text: "raw".into(),
                submit: false,
                acked_edit_revision: None,
            },
            last_revision: 0,
            captured: false,
            target: None,
            context: None,
            latest_edit: None,
            features: vec![],
        };
        assert!(validate_provider_event(&uncaptured_proc).is_ok());

        // ProviderEvent::LiveTranscriptEdit round-trip and validation
        let edit_ev = ProviderEvent::LiveTranscriptEdit {
            session: "s-42".into(),
            edit: LiveTranscriptEdit {
                edit_revision: 2,
                base_revision: 3,
                text: "ship it".into(),
            },
        };
        assert!(validate_provider_event(&edit_ev).is_ok());
        let encoded = encode_event(&edit_ev).unwrap();
        let decoded: ProviderEvent =
            serde_json::from_slice(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(decoded, edit_ev);

        // ProviderEvent::Finished with optional transcript validated
        let fin_ok = ProviderEvent::Finished {
            session: "s-42".into(),
            applied: false,
            transcript: Some(Transcript {
                text: "Refined text.".into(),
                submit: false,
                acked_edit_revision: None,
            }),
            message: None,
        };
        assert!(validate_provider_event(&fin_ok).is_ok());
        let encoded = encode_event(&fin_ok).unwrap();
        let decoded: ProviderEvent =
            serde_json::from_slice(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(decoded, fin_ok);

        let fin_bad = ProviderEvent::Finished {
            session: "s-42".into(),
            applied: false,
            transcript: Some(Transcript {
                text: String::new(),
                submit: false,
                acked_edit_revision: None,
            }),
            message: None,
        };
        assert!(validate_provider_event(&fin_bad).is_err());
    }

    #[test]
    fn security_level_list_and_hello_reply_validation() {
        // Valid default and custom ordered lists
        let default_levels: Vec<String> = DEFAULT_SECURITY_LEVELS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert!(validate_security_level_list(&default_levels, "security_levels").is_ok());

        let custom = vec![
            "online".to_string(),
            "self_hosted".to_string(),
            "offline".to_string(),
            "hardware_isolated".to_string(),
        ];
        assert!(validate_security_level_list(&custom, "security_levels").is_ok());

        // Single-entry and exact MAX_SECURITY_LEVELS (64) boundary pass
        assert!(validate_security_level_list(&["offline".into()], "security_levels").is_ok());
        let exact_max: Vec<String> = (0..MAX_SECURITY_LEVELS)
            .map(|i| format!("level_{i}"))
            .collect();
        assert!(validate_security_level_list(&exact_max, "security_levels").is_ok());

        // Empty list fails
        assert!(validate_security_level_list(&[], "security_levels").is_err());

        // Exceeding MAX_SECURITY_LEVELS (65) fails
        let over_max: Vec<String> = (0..=MAX_SECURITY_LEVELS)
            .map(|i| format!("level_{i}"))
            .collect();
        assert!(validate_security_level_list(&over_max, "security_levels").is_err());

        // Duplicate entries fail
        assert!(
            validate_security_level_list(&["online".into(), "online".into()], "security_levels")
                .is_err()
        );

        // Non-OpenCode entries fail
        assert!(validate_security_level_list(&["Offline".into()], "security_levels").is_err());
        assert!(validate_security_level_list(&["off-line".into()], "security_levels").is_err());
        assert!(validate_security_level_list(&["1offline".into()], "security_levels").is_err());

        // HelloReply serialization omits None and validates Some
        let reply_without = HelloReply {
            major: 0,
            minor: 1,
            features: vec![FEATURE_CONTEXT.into()],
            security_levels: None,
        };
        assert!(reply_without.validate().is_ok());
        let json_without = serde_json::to_string(&reply_without).unwrap();
        assert!(!json_without.contains("security_levels"));
        assert_eq!(
            serde_json::from_str::<HelloReply>(&json_without).unwrap(),
            reply_without
        );

        let reply_with = HelloReply {
            major: 0,
            minor: 1,
            features: vec![],
            security_levels: Some(custom),
        };
        assert!(reply_with.validate().is_ok());
        let json_with = serde_json::to_string(&reply_with).unwrap();
        assert!(json_with.contains(r#""security_levels":["online","self_hosted","offline","hardware_isolated"]"#));
        assert_eq!(
            serde_json::from_str::<HelloReply>(&json_with).unwrap(),
            reply_with
        );

        let reply_bad = HelloReply {
            major: 0,
            minor: 1,
            features: vec![],
            security_levels: Some(vec![]),
        };
        assert!(reply_bad.validate().is_err());
    }

    #[test]
    fn consumer_security_requests_and_set_security_required_key() {
        // set_security with value round-trips
        let set_offline = ConsumerRequest::SetSecurity {
            min_security: Some(security_levels::OFFLINE.into()),
        };
        let encoded = encode_command(1, &set_offline).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.contains(r#""min_security":"offline""#), "got: {text}");
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.op, "set_security");
        assert_eq!(raw.parse_consumer_request().unwrap(), set_offline);

        // set_security with None MUST include explicit "min_security": null on the wire
        let clear = ConsumerRequest::SetSecurity { min_security: None };
        let encoded = encode_command(2, &clear).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.contains(r#""min_security":null"#), "got: {text}");
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.parse_consumer_request().unwrap(), clear);

        // set_security missing "min_security" key MUST fail with InvalidArgument
        let missing_key = br#"{"id":3,"op":"set_security"}"#;
        let raw = parse_raw_command(missing_key).unwrap();
        assert!(matches!(
            raw.parse_consumer_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));
        assert!(serde_json::from_slice::<ConsumerCommand>(missing_key).is_err());

        // set_security with invalid OpenCode fails with InvalidArgument
        let bad_code = br#"{"id":4,"op":"set_security","min_security":"Offline!"}"#;
        let raw = parse_raw_command(bad_code).unwrap();
        assert!(matches!(
            raw.parse_consumer_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        // hello, start, decline, claim with min_security round-trip and validate OpenCode
        let hello_req = ConsumerRequest::Hello {
            major: 0,
            minor: 1,
            application: ApplicationInfo {
                id: "org.example.app".into(),
                name: "App".into(),
                icon_png: None,
            },
            features: vec![],
            min_security: Some(security_levels::OFFLINE.into()),
        };
        let encoded = encode_command(5, &hello_req).unwrap();
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.parse_consumer_request().unwrap(), hello_req);

        let hello_null_sec = br#"{"id":5,"op":"hello","major":0,"minor":1,"application":{"id":"app","name":"App"},"min_security":null}"#;
        assert!(matches!(
            parse_raw_command(hello_null_sec)
                .unwrap()
                .parse_consumer_request()
                .unwrap(),
            ConsumerRequest::Hello {
                min_security: None,
                ..
            }
        ));

        let hello_bad_sec = br#"{"id":5,"op":"hello","major":0,"minor":1,"application":{"id":"app","name":"App"},"min_security":"BAD"}"#;
        assert!(matches!(
            parse_raw_command(hello_bad_sec)
                .unwrap()
                .parse_consumer_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        let start_req = ConsumerRequest::Start {
            context: None,
            min_security: Some(security_levels::OFFLINE.into()),
        };
        let encoded = encode_command(6, &start_req).unwrap();
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.parse_consumer_request().unwrap(), start_req);
        let start_bad = br#"{"id":6,"op":"start","min_security":"1bad"}"#;
        assert!(matches!(
            parse_raw_command(start_bad)
                .unwrap()
                .parse_consumer_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        let decline_req = ConsumerRequest::Decline {
            session: "s-1".into(),
            min_security: Some(security_levels::OFFLINE.into()),
        };
        let encoded = encode_command(7, &decline_req).unwrap();
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.parse_consumer_request().unwrap(), decline_req);
        let decline_no_sec = ConsumerRequest::Decline {
            session: "s-1".into(),
            min_security: None,
        };
        let decline_json = serde_json::to_string(&decline_no_sec).unwrap();
        assert!(!decline_json.contains("min_security"));
        let decline_bad = br#"{"id":7,"op":"decline","session":"s-1","min_security":"Bad-Code"}"#;
        assert!(matches!(
            parse_raw_command(decline_bad)
                .unwrap()
                .parse_consumer_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));

        let claim_req = ConsumerRequest::Claim {
            context: None,
            min_security: Some(security_levels::OFFLINE.into()),
        };
        let encoded = encode_command(8, &claim_req).unwrap();
        let raw = parse_raw_command(&encoded[..encoded.len() - 1]).unwrap();
        assert_eq!(raw.parse_consumer_request().unwrap(), claim_req);
        let claim_bad = br#"{"id":8,"op":"claim","min_security":""}"#;
        assert!(matches!(
            parse_raw_command(claim_bad)
                .unwrap()
                .parse_consumer_request(),
            Err(CommandParseError::InvalidArgument(_))
        ));
    }

    #[test]
    fn security_level_on_offer_snapshot_and_start_session_reason() {
        // Offer with security_level
        let offer = ConsumerEvent::Offer {
            session: "s-1".into(),
            provider: "Cloud ASR".into(),
            security_level: Some(security_levels::ONLINE.into()),
            features: vec![FEATURE_LIVE_TRANSCRIPT.into()],
        };
        assert!(validate_consumer_event(&offer).is_ok());
        let encoded = encode_event(&offer).unwrap();
        assert_eq!(
            serde_json::from_slice::<ConsumerEvent>(&encoded[..encoded.len() - 1]).unwrap(),
            offer
        );

        // Offer omitting security_level still deserializes and skips None on serialize
        let offer_legacy = ConsumerEvent::Offer {
            session: "s-1".into(),
            provider: "Cloud ASR".into(),
            security_level: None,
            features: vec![],
        };
        assert!(validate_consumer_event(&offer_legacy).is_ok());
        let legacy_json = serde_json::to_string(&offer_legacy).unwrap();
        assert!(!legacy_json.contains("security_level"));
        assert_eq!(
            serde_json::from_str::<ConsumerEvent>(&legacy_json).unwrap(),
            offer_legacy
        );

        // Offer with invalid security_level fails validation
        let offer_bad = ConsumerEvent::Offer {
            session: "s-1".into(),
            provider: "Cloud ASR".into(),
            security_level: Some("NotValid".into()),
            features: vec![],
        };
        assert!(validate_consumer_event(&offer_bad).is_err());

        // SessionSnapshot with and without security_level
        let snap = SessionSnapshot {
            session: "s-1".into(),
            provider: "Local ASR".into(),
            security_level: Some(security_levels::OFFLINE.into()),
            features: vec![],
            status: SessionStatus::initial_capturing(),
            latest_transcript: None,
            last_edit_revision: None,
        };
        assert!(validate_session_snapshot(&snap).is_ok());
        let snap_json = serde_json::to_string(&snap).unwrap();
        assert!(snap_json.contains(r#""security_level":"offline""#));
        assert_eq!(
            serde_json::from_str::<SessionSnapshot>(&snap_json).unwrap(),
            snap
        );

        let snap_bad = SessionSnapshot {
            security_level: Some("BAD".into()),
            ..snap
        };
        assert!(validate_session_snapshot(&snap_bad).is_err());

        // ProviderEvent::StartSession with reason (including security_switch, null, omitted, invalid)
        let start_switch = ProviderEvent::StartSession {
            session: "s-2".into(),
            captured: false,
            target: None,
            context: None,
            features: vec![],
            reason: Some(start_reasons::SECURITY_SWITCH.into()),
        };
        assert!(validate_provider_event(&start_switch).is_ok());
        let encoded = encode_event(&start_switch).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.contains(r#""reason":"security_switch""#), "got: {text}");
        assert_eq!(
            serde_json::from_slice::<ProviderEvent>(&encoded[..encoded.len() - 1]).unwrap(),
            start_switch
        );

        let start_no_reason = ProviderEvent::StartSession {
            session: "s-2".into(),
            captured: false,
            target: None,
            context: None,
            features: vec![],
            reason: None,
        };
        assert!(validate_provider_event(&start_no_reason).is_ok());
        let no_reason_json = serde_json::to_string(&start_no_reason).unwrap();
        assert!(!no_reason_json.contains("reason"));
        assert_eq!(
            serde_json::from_str::<ProviderEvent>(&no_reason_json).unwrap(),
            start_no_reason
        );

        // Explicit null reason deserializes to None
        let null_reason_json =
            r#"{"event":"start_session","session":"s-2","captured":false,"features":[],"reason":null}"#;
        assert_eq!(
            serde_json::from_str::<ProviderEvent>(null_reason_json).unwrap(),
            start_no_reason
        );

        // Invalid OpenCode reason rejected by validate_provider_event
        let start_bad_reason = ProviderEvent::StartSession {
            session: "s-2".into(),
            captured: false,
            target: None,
            context: None,
            features: vec![],
            reason: Some("Security-Switch".into()),
        };
        assert!(validate_provider_event(&start_bad_reason).is_err());
    }
}
