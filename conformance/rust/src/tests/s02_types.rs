//! RFC-Draft §2 conformance tests: I-JSON, UTF-8 octets, ABNF, FeatureList, ApplicationInfo & PNG.

use serde_json::{json, Value};

use crate::harness::{
    consumer_hello, TestCase, TestEnv, TestOutcome, TestRequirements, SHORT_TIMEOUT,
};
use crate::png::{
    base64_encode, make_exact_size_png, make_png, make_png_bad_ihdr_len,
    make_png_non_ihdr_first_chunk, MAX_ICON_BYTES,
};
use crate::{check, try_fail};

pub fn tests() -> Vec<TestCase> {
    vec![
        TestCase {
            id: "s02_ijson_duplicate_keys_rejected",
            section: "§2.1",
            title: "Reject duplicate JSON object keys (top-level, nested, and Unicode-escaped)",
            rfc_ref: "RFC §2.1 & §9.4: All wire messages MUST be valid I-JSON (RFC 7493) requiring unique object member names.",
            req: TestRequirements::consumer(),
            run: test_ijson_duplicate_keys_rejected,
        },
        TestCase {
            id: "s02_ijson_unpaired_surrogates_rejected",
            section: "§2.1",
            title: "Reject unpaired UTF-16 surrogates in JSON strings",
            rfc_ref: "RFC §2.1: Wire messages MUST be valid I-JSON forbidding unpaired UTF-16 surrogates.",
            req: TestRequirements::consumer(),
            run: test_ijson_unpaired_surrogates_rejected,
        },
        TestCase {
            id: "s02_case_sensitive_keys_and_values",
            section: "§2.1",
            title: "Property names and string values are strictly case sensitive",
            rfc_ref: "RFC §2.1: All property names and string values are case sensitive.",
            req: TestRequirements::consumer(),
            run: test_case_sensitive_keys_and_values,
        },
        TestCase {
            id: "s02_primitive_bounds_uint32_and_identifiers",
            section: "§2.3",
            title: "Enforce UInt32 range and NonEmptyIdentifier control-char and empty bounds",
            rfc_ref: "RFC §2.3: UInt32 in 0..=4294967295; NonEmptyIdentifier 1..=256 octets with no ASCII control chars.",
            req: TestRequirements::consumer(),
            run: test_primitive_bounds,
        },
        TestCase {
            id: "s02_utf8_octet_limits_vs_codepoints",
            section: "§2.4",
            title: "Enforce exact UTF-8 octet limits rather than Unicode code point counts",
            rfc_ref: "RFC §2.3 & §2.4: NonEmptyIdentifier is 1..=256 UTF-8 octets (64 4-byte emoji ok; 65 rejected).",
            req: TestRequirements::both(),
            run: test_utf8_octet_limits_vs_codepoints,
        },
        TestCase {
            id: "s02_abnf_open_code_and_ext_id",
            section: "§2.3",
            title: "Validate ABNF grammar for open-code and ext-id in FeatureList",
            rfc_ref: "RFC §2.3: feature-id = open-code / ext-id with exact length and ABNF grammar.",
            req: TestRequirements::consumer(),
            run: test_abnf_open_code_and_ext_id,
        },
        TestCase {
            id: "s02_feature_list_uniqueness_and_max_64",
            section: "§2.3",
            title: "Enforce FeatureList uniqueness and maximum of 64 entries",
            rfc_ref: "RFC §2.3: FeatureList is an array of at most 64 unique FeatureId entries.",
            req: TestRequirements::consumer(),
            run: test_feature_list_uniqueness_and_max_64,
        },
        TestCase {
            id: "s02_icon_png_valid_boundaries",
            section: "§2.3",
            title: "Accept valid 1x1, 256x256, and exact 65536-octet inline PNG icons",
            rfc_ref: "RFC §2.3: icon_png <= 65536 decoded octets, PNG signature + IHDR width/height in 1..=256 px.",
            req: TestRequirements::consumer(),
            run: test_icon_png_valid_boundaries,
        },
        TestCase {
            id: "s02_icon_png_rejects_oversized_and_bad_dimensions",
            section: "§2.3",
            title: "Reject PNG icons exceeding 65536 octets or outside 1..=256 px dimensions",
            rfc_ref: "RFC §2.3: Reject icon_png > 65536 octets or IHDR width/height outside 1..=256 with invalid_argument.",
            req: TestRequirements::consumer(),
            run: test_icon_png_rejects_oversized_and_bad_dimensions,
        },
        TestCase {
            id: "s02_icon_png_rejects_malformed_and_dangerous_inputs",
            section: "§2.3",
            title: "Reject paths, URLs, SVG, whitespace Base64, bad magic, and corrupt IHDR in icon_png",
            rfc_ref: "RFC §2.3 & §9.4: Paths, URIs, URLs, SVG, non-PNG bytes, and malformed Base64/IHDR MUST fail with invalid_argument.",
            req: TestRequirements::consumer(),
            run: test_icon_png_rejects_malformed_and_dangerous,
        },
    ]
}

fn test_ijson_duplicate_keys_rejected(env: &mut TestEnv) -> TestOutcome {
    let cases = [
        // Top-level duplicate key
        b"{\"id\":1,\"op\":\"hello\",\"op\":\"hello\",\"major\":0,\"minor\":1,\"application\":{\"id\":\"a\",\"name\":\"A\"}}\n".as_slice(),
        // Nested duplicate key
        b"{\"id\":1,\"op\":\"hello\",\"major\":0,\"minor\":1,\"application\":{\"id\":\"a\",\"id\":\"b\",\"name\":\"A\"}}\n".as_slice(),
        // Escaped duplicate key ("op" == "\u006fp")
        b"{\"id\":1,\"op\":\"hello\",\"\\u006fp\":\"hello\",\"major\":0,\"minor\":1,\"application\":{\"id\":\"a\",\"name\":\"A\"}}\n".as_slice(),
    ];
    for (i, payload) in cases.iter().enumerate() {
        let mut c = try_fail!(env.connect_consumer());
        try_fail!(c.write_raw(payload));
        // RFC §3.5: I-JSON parsing failure is a framing error that closes the connection
        // (optionally after disconnected(protocol_error)).
        try_fail!(c.expect_closed(SHORT_TIMEOUT, Some("protocol_error"))
            .map_err(|e| format!("case {i} duplicate key did not close connection: {e}")));
    }
    TestOutcome::Pass
}

fn test_ijson_unpaired_surrogates_rejected(env: &mut TestEnv) -> TestOutcome {
    let cases = [
        b"{\"id\":1,\"op\":\"hello\",\"major\":0,\"minor\":1,\"application\":{\"id\":\"a\",\"name\":\"bad\\uD800\"}}\n".as_slice(),
        b"{\"id\":1,\"op\":\"hello\",\"major\":0,\"minor\":1,\"application\":{\"id\":\"a\",\"name\":\"bad\\uDC00\"}}\n".as_slice(),
    ];
    for (i, payload) in cases.iter().enumerate() {
        let mut c = try_fail!(env.connect_consumer());
        try_fail!(c.write_raw(payload));
        try_fail!(c.expect_closed(SHORT_TIMEOUT, Some("protocol_error"))
            .map_err(|e| format!("case {i} unpaired surrogate did not close connection: {e}")));
    }
    TestOutcome::Pass
}

fn test_case_sensitive_keys_and_values(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    try_fail!(consumer_hello(&mut c, "org.test.case", "Case App", &[]));
    // Uppercase op name must be unrecognized -> unsupported_operation
    try_fail!(c.call_err(json!({ "op": "QUERY_ACTIVE" }), "unsupported_operation", SHORT_TIMEOUT));

    // Wrong-case required field name on hello
    let mut c2 = try_fail!(env.connect_consumer());
    try_fail!(c2.call_err(
        json!({
            "op": "hello",
            "MAJOR": 0,
            "minor": 1,
            "application": { "id": "org.test.case", "name": "Case" }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_primitive_bounds(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    let bad_hellos = [
        json!({"op":"hello","major":0,"minor":-1,"application":{"id":"a","name":"A"}}),
        json!({"op":"hello","major":0,"minor":4294967296_u64,"application":{"id":"a","name":"A"}}),
        json!({"op":"hello","major":0,"minor":1,"application":{"id":"","name":"A"}}),
        json!({"op":"hello","major":0,"minor":1,"application":{"id":"a","name":""}}),
        json!({"op":"hello","major":0,"minor":1,"application":{"id":"a\tb","name":"A"}}),
        json!({"op":"hello","major":0,"minor":1,"application":{"id":"a\nb","name":"A"}}),
        json!({"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"A\u{0000}B"}}),
        json!({"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"A\u{007f}B"}}),
        json!({"op":"hello","major":0,"minor":1,"application":{"id":"a"}}),
    ];
    for (i, cmd) in bad_hellos.iter().enumerate() {
        try_fail!(c.call_err(cmd.clone(), "invalid_argument", SHORT_TIMEOUT)
            .map_err(|e| format!("bad hello #{i} should return invalid_argument: {e}")));
    }
    TestOutcome::Pass
}

fn test_utf8_octet_limits_vs_codepoints(env: &mut TestEnv) -> TestOutcome {
    let ok_256_bytes = "\u{1F980}".repeat(64); // 64 chars, 256 UTF-8 octets
    let too_long_260_bytes = "\u{1F980}".repeat(65); // 65 chars, 260 UTF-8 octets
    check!(ok_256_bytes.len() == 256, "test vector math");
    check!(too_long_260_bytes.len() == 260, "test vector math");

    // Consumer application.name
    let mut c = try_fail!(env.connect_consumer());
    try_fail!(c.call_err(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.utf8", "name": too_long_260_bytes }
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(c.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.utf8", "name": ok_256_bytes }
        }),
        SHORT_TIMEOUT,
    ));

    // Provider name
    let mut p = try_fail!(env.connect_provider());
    try_fail!(p.call_err(
        json!({ "op": "hello", "major": 0, "minor": 1, "name": too_long_260_bytes }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    try_fail!(p.call_ok(
        json!({ "op": "hello", "major": 0, "minor": 1, "name": ok_256_bytes }),
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_abnf_open_code_and_ext_id(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    let open_65 = "a".repeat(65);
    let ext_129 = format!("a.{}.c@1", "b".repeat(123));
    check!(ext_129.len() == 129, "ext_129 len");

    let invalid_features = [
        "",
        "UPPER",
        "1abc",
        "_leading",
        "has-hyphen",
        &open_65,
        "single@1",
        "a.b@0",
        "a.b@01",
        "a.b@1000000000",
        "1a.b@1",
        "a.-b@1",
        "a..b@1",
        "a.b@",
        &ext_129,
    ];
    for feat in invalid_features {
        try_fail!(c.call_err(
            json!({
                "op": "hello", "major": 0, "minor": 1,
                "application": { "id": "org.test.abnf", "name": "ABNF" },
                "features": [feat]
            }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ).map_err(|e| format!("invalid feature {feat:?} was not rejected: {e}")));
    }

    // Valid open-code (1 & 64 bytes) and valid ext-id (mixed case, hyphen/underscore, 9-digit major, 128 bytes)
    let open_64 = "a".repeat(64);
    let ext_128 = format!("a.{}.c@1", "b".repeat(122));
    check!(ext_128.len() == 128, "ext_128 len");
    try_fail!(c.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.abnf", "name": "ABNF" },
            "features": ["a", open_64, "org.Example-1.ext_2@999999999", ext_128]
        }),
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_feature_list_uniqueness_and_max_64(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    // Explicit `features: null` MUST fail invalid_argument (RFC §6.1)
    try_fail!(c.call_err(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.fl", "name": "FL" },
            "features": null
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    // Duplicate entry rejected
    try_fail!(c.call_err(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.fl", "name": "FL" },
            "features": ["visualization", "visualization"]
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    // 65 unique valid entries rejected
    let feats_65: Vec<String> = (0..65).map(|i| format!("feat_{i}")).collect();
    try_fail!(c.call_err(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.fl", "name": "FL" },
            "features": feats_65
        }),
        "invalid_argument",
        SHORT_TIMEOUT,
    ));
    // 64 unique valid entries accepted
    let feats_64: Vec<String> = (0..64).map(|i| format!("feat_{i}")).collect();
    try_fail!(c.call_ok(
        json!({
            "op": "hello", "major": 0, "minor": 1,
            "application": { "id": "org.test.fl", "name": "FL" },
            "features": feats_64
        }),
        SHORT_TIMEOUT,
    ));
    TestOutcome::Pass
}

fn test_icon_png_valid_boundaries(env: &mut TestEnv) -> TestOutcome {
    let png_1x1 = base64_encode(&make_png(1, 1));
    let png_256 = base64_encode(&make_png(256, 256));
    let png_exact_64k = base64_encode(&make_exact_size_png(MAX_ICON_BYTES));
    check!(png_exact_64k.len() == 87_384, "exact 65536-byte base64 len");

    for (label, icon) in [
        ("null", Value::Null),
        ("1x1", Value::String(png_1x1)),
        ("256x256", Value::String(png_256)),
        ("65536B", Value::String(png_exact_64k)),
    ] {
        let mut c = try_fail!(env.connect_consumer());
        try_fail!(c.call_ok(
            json!({
                "op": "hello", "major": 0, "minor": 1,
                "application": { "id": "org.test.icon", "name": "Icon", "icon_png": icon }
            }),
            SHORT_TIMEOUT,
        ).map_err(|e| format!("valid icon ({label}) rejected: {e}")));
    }
    TestOutcome::Pass
}

fn test_icon_png_rejects_oversized_and_bad_dimensions(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    let oversized = base64_encode(&make_exact_size_png(MAX_ICON_BYTES + 1));
    let bad_vectors = [
        ("65537B", oversized),
        ("0x1", base64_encode(&make_png(0, 1))),
        ("1x0", base64_encode(&make_png(1, 0))),
        ("257x1", base64_encode(&make_png(257, 1))),
        ("1x257", base64_encode(&make_png(1, 257))),
    ];
    for (label, b64) in bad_vectors {
        try_fail!(c.call_err(
            json!({
                "op": "hello", "major": 0, "minor": 1,
                "application": { "id": "org.test.icon", "name": "Icon", "icon_png": b64 }
            }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ).map_err(|e| format!("invalid icon ({label}) was not rejected: {e}")));
    }
    TestOutcome::Pass
}

fn test_icon_png_rejects_malformed_and_dangerous(env: &mut TestEnv) -> TestOutcome {
    let mut c = try_fail!(env.connect_consumer());
    let valid_b64 = base64_encode(&make_png(1, 1));
    let with_space = format!("{} {}", &valid_b64[..4], &valid_b64[4..]);
    let with_newline = format!("{}\n{}", &valid_b64[..4], &valid_b64[4..]);
    let bad_magic = base64_encode(&[0u8; 40]);
    let non_ihdr = base64_encode(&make_png_non_ihdr_first_chunk());
    let bad_ihdr_len = base64_encode(&make_png_bad_ihdr_len());
    let truncated = base64_encode(&make_png(1, 1)[..20]);
    let svg_b64 = base64_encode(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>");
    let data_uri = format!("data:image/png;base64,{valid_b64}");

    let vectors = [
        ("path", "/usr/share/icons/app.png"),
        ("url", "https://example.com/icon.png"),
        ("file_uri", "file:///etc/passwd"),
        ("data_uri", &data_uri),
        ("raw_svg", "<svg></svg>"),
        ("b64_svg", &svg_b64),
        ("b64_space", &with_space),
        ("b64_newline", &with_newline),
        ("bad_magic", &bad_magic),
        ("non_ihdr", &non_ihdr),
        ("bad_ihdr_len", &bad_ihdr_len),
        ("truncated", &truncated),
        ("empty_str", ""),
    ];
    for (label, icon) in vectors {
        try_fail!(c.call_err(
            json!({
                "op": "hello", "major": 0, "minor": 1,
                "application": { "id": "org.test.icon", "name": "Icon", "icon_png": icon }
            }),
            "invalid_argument",
            SHORT_TIMEOUT,
        ).map_err(|e| format!("dangerous/malformed icon ({label}) was not rejected: {e}")));
    }
    TestOutcome::Pass
}
