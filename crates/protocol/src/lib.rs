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
pub use provider::{BeginReply, ProviderCommand, ProviderEvent, ProviderReply, ProviderRequest};
pub use types::{
    ApiError, ApplicationInfo, DictationContext, DisconnectedEvent, EmptyOk, EndedEvent, Endpoint,
    ErrorResponse, HelloReply, LiveTranscript, ProviderStatus, Role, SessionPhase, SessionStatus,
    Transcript, Transport, VisualizationFrame,
};
pub use validation::{
    ValidationError, intersect_features, validate_application_info, validate_consumer_event,
    validate_consumer_request, validate_context_text, validate_diagnostic_message,
    validate_dictation_context, validate_endpoint, validate_extension_id, validate_feature_id,
    validate_feature_list, validate_icon_png, validate_live_transcript,
    validate_non_empty_identifier, validate_normalized_unit, validate_open_code,
    validate_positive_safe_int, validate_provider_event, validate_provider_request,
    validate_provider_status, validate_session_id, validate_session_status, validate_transcript,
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
        SessionPhase::decl(),
        ProviderStatus::decl(),
        SessionStatus::decl(),
        Transcript::decl(),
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
        assert_eq!(MAX_CONTEXT_VOCABULARY, 128);
        assert_eq!(MAX_FEATURES, 64);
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
            ConsumerRequest::Start { context: None }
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
