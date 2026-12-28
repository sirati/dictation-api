package ddpconformance

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSec2_IJSON_Validation exercises RFC-DRAFT §2.1 & §3.5 I-JSON (RFC 7493) rules:
// valid UTF-8, unique object member names (including escaped duplicates),
// no unpaired UTF-16 surrogates, no raw CR/LF/control bytes, and single object root.
func TestSec2_IJSON_Validation(t *testing.T) {
	valid := []struct {
		name string
		raw  string
	}{
		{"minimal_object", `{"id":1,"op":"query_active"}`},
		{"valid_surrogate_pair_emoji", `{"id":1,"op":"hello","text":"\uD83D\uDE00"}`},
		{"escaped_whitespace_in_string", `{"id":1,"op":"context","text":"a\tb\nc\rd"}`},
		{"tab_as_json_whitespace", "{\"id\":\t1,\"op\":\"query_active\"}"},
		{"nested_distinct_keys", `{"a":{"x":1,"y":2},"b":{"x":1}}`},
		{"utf8_multibyte", `{"id":1,"op":"hello","name":"日本語🎤"}`},
		{"exact_max_depth_32_empty_obj", strings.Repeat(`{"a":`, 31) + `{}` + strings.Repeat(`}`, 31)},
		{"exact_max_depth_32_with_scalar", strings.Repeat(`{"a":`, 32) + `1` + strings.Repeat(`}`, 32)},
		{"exact_max_depth_32_obj_and_arrays", `{"a":` + strings.Repeat(`[`, 31) + `1` + strings.Repeat(`]`, 31) + `}`},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := ValidateWireFrameBytes([]byte(tc.raw)); err != nil {
				t.Fatalf("expected valid wire bytes, got: %v", err)
			}
			if err := ValidateIJSONObject([]byte(tc.raw)); err != nil {
				t.Fatalf("expected valid I-JSON, got: %v", err)
			}
		})
	}

	invalidIJSON := []struct {
		name string
		raw  []byte
	}{
		{"duplicate_top_key", []byte(`{"id":1,"id":2,"op":"query_active"}`)},
		{"duplicate_escaped_key", []byte(`{"id":1,"\u0069d":2,"op":"query_active"}`)},
		{"duplicate_nested_key", []byte(`{"id":1,"op":"hello","a":{"k":1,"k":2}}`)},
		{"unpaired_high_surrogate", []byte(`{"id":1,"op":"hello","x":"\uD800"}`)},
		{"unpaired_low_surrogate", []byte(`{"id":1,"op":"hello","x":"\uDC00"}`)},
		{"high_surrogate_followed_by_ascii", []byte(`{"id":1,"op":"hello","x":"\uD800A"}`)},
		{"high_surrogate_followed_by_non_low", []byte(`{"id":1,"op":"hello","x":"\uD800\u0041"}`)},
		{"reversed_surrogates", []byte(`{"id":1,"op":"hello","x":"\uDE00\uD83D"}`)},
		{"invalid_utf8", []byte{0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0xfe, 0x22, 0x7d}},
		{"array_root", []byte(`[1,2,3]`)},
		{"string_root", []byte(`"hello"`)},
		{"trailing_garbage", []byte(`{"id":1,"op":"query_active"}{}`)},
		{"leading_zero_number", []byte(`{"id":01,"op":"query_active"}`)},
		{"overflow_inf_number", []byte(`{"id":1,"x":1e500}`)},
		{"raw_cr_in_whitespace", []byte("{\"id\":1}\r")},
		{"raw_nul_in_string", []byte("{\"a\":\"\x00\"}")},
		{"depth_33_empty_obj", []byte(strings.Repeat(`{"a":`, 32) + `{}` + strings.Repeat(`}`, 32))},
		{"depth_33_with_scalar", []byte(strings.Repeat(`{"a":`, 33) + `1` + strings.Repeat(`}`, 33))},
		{"depth_33_obj_and_arrays", []byte(`{"a":` + strings.Repeat(`[`, 32) + `1` + strings.Repeat(`]`, 32) + `}`)},
		{"deep_nesting_200", []byte(strings.Repeat(`{"a":`, 200) + `1` + strings.Repeat(`}`, 200))},
	}
	for _, tc := range invalidIJSON {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			errWire := ValidateWireFrameBytes(tc.raw)
			errJSON := ValidateIJSONObject(tc.raw)
			if errWire == nil && errJSON == nil {
				t.Fatalf("expected rejection for %q, but both wire and I-JSON validators accepted it", tc.name)
			}
		})
	}
}

// TestSec2_ABNF_OpenCode_ExtensionId_FeatureList verifies RFC-DRAFT §2.3 ABNF rules
// and bounds for OpenCode, ExtensionId, FeatureId, and FeatureList.
func TestSec2_ABNF_OpenCode_ExtensionId_FeatureList(t *testing.T) {
	validOpenCodes := []string{
		"a",
		"ok",
		"visualization",
		"live_transcript",
		"live_transcript_edit",
		"end_intent",
		"context",
		"comment",
		"other_dictation_active",
		"x_custom_09",
		strings.Repeat("a", 64),
	}
	for _, s := range validOpenCodes {
		if err := ValidateOpenCode(s); err != nil {
			t.Errorf("ValidateOpenCode(%q) unexpected error: %v", s, err)
		}
		if err := ValidateFeatureID(s); err != nil {
			t.Errorf("ValidateFeatureID(%q) unexpected error: %v", s, err)
		}
	}

	invalidOpenCodes := []string{
		"",
		"A",
		"Ok",
		"1abc",
		"_abc",
		"a-b",
		"a.b",
		"a b",
		strings.Repeat("a", 65),
	}
	for _, s := range invalidOpenCodes {
		if err := ValidateOpenCode(s); err == nil {
			t.Errorf("ValidateOpenCode(%q) expected error, got nil", s)
		}
	}

	// Exact 128-octet ExtensionId: "a." (2) + 122 'b's + "@123" (4) = 128 bytes.
	exact128Ext := "a." + strings.Repeat("b", 122) + "@123"
	if len(exact128Ext) != 128 {
		t.Fatalf("test setup error: len=%d", len(exact128Ext))
	}
	validExtIDs := []string{
		"a.b@1",
		"org.example.word_timestamps@1",
		"Org.Example-App.Feature_2@999999999",
		exact128Ext,
	}
	for _, s := range validExtIDs {
		if err := ValidateExtensionID(s); err != nil {
			t.Errorf("ValidateExtensionID(%q) unexpected error: %v", s, err)
		}
		if err := ValidateFeatureID(s); err != nil {
			t.Errorf("ValidateFeatureID(%q) unexpected error: %v", s, err)
		}
	}

	invalidExtIDs := []string{
		"",
		"single@1",
		"a.b@0",
		"a.b@01",
		"a.b@1000000000", // 10 digits > 999999999
		"a.b@",
		"a.b",
		"1a.b@1",
		"a.1b@1",
		"a..b@1",
		".a.b@1",
		"a.b.@1",
		"a." + strings.Repeat("b", 123) + "@123", // 129 octets
	}
	for _, s := range invalidExtIDs {
		if err := ValidateExtensionID(s); err == nil {
			t.Errorf("ValidateExtensionID(%q) expected error, got nil", s)
		}
	}

	// FeatureList: 64 unique items valid, 65 invalid, duplicates invalid.
	max64 := make([]string, 64)
	for i := range max64 {
		max64[i] = "f_" + strings.Repeat("x", i%10) + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	if err := ValidateFeatureList(max64); err != nil {
		t.Errorf("64 unique features rejected: %v", err)
	}
	if err := ValidateFeatureList(append(append([]string(nil), max64...), "extra_feat")); err == nil {
		t.Errorf("65 features accepted, expected error")
	}
	if err := ValidateFeatureList([]string{"context", "context"}); err == nil {
		t.Errorf("duplicate features accepted, expected error")
	}
}

// TestSec2_UTF8OctetLimits verifies RFC-DRAFT §2.3 & §2.4 distinction between
// UTF-8 octet lengths and Unicode code-point counts.
func TestSec2_UTF8OctetLimits(t *testing.T) {
	// 4-byte UTF-8 emoji: 64 runes = 256 octets (valid); 65 runes = 260 octets (invalid, even though 65 <= 256 runes!).
	emoji64 := strings.Repeat("😀", 64)
	emoji65 := strings.Repeat("😀", 65)
	if len(emoji64) != 256 || len(emoji65) != 260 {
		t.Fatalf("unexpected UTF-8 byte lengths: %d, %d", len(emoji64), len(emoji65))
	}
	if err := ValidateNonEmptyIdentifier(emoji64); err != nil {
		t.Errorf("256-octet identifier rejected: %v", err)
	}
	if err := ValidateNonEmptyIdentifier(emoji65); err == nil {
		t.Errorf("260-octet (65-rune) identifier accepted, expected error")
	}
	if err := ValidateNonEmptyIdentifier(""); err == nil {
		t.Errorf("empty NonEmptyIdentifier accepted")
	}
	for _, ctrl := range []string{"a\x00b", "a\tb", "a\nb", "a\rb", "a\x1bb", "a\x7fb"} {
		if err := ValidateNonEmptyIdentifier(ctrl); err == nil {
			t.Errorf("NonEmptyIdentifier accepted control char in %q", ctrl)
		}
		if err := ValidateDiagnosticMessage(ctrl); err == nil {
			t.Errorf("DiagnosticMessage accepted control char in %q", ctrl)
		}
	}

	// SessionId: 128 octets valid (32x 4-byte emoji), 132 octets (33 emoji) invalid.
	if err := ValidateSessionID(strings.Repeat("😀", 32)); err != nil {
		t.Errorf("128-octet SessionId rejected: %v", err)
	}
	if err := ValidateSessionID(strings.Repeat("😀", 33)); err == nil {
		t.Errorf("132-octet (33-rune) SessionId accepted")
	}
	if err := ValidateSessionID(""); err == nil {
		t.Errorf("empty SessionId accepted")
	}
}

// TestSec2_IconPNG_Validation verifies RFC-DRAFT §2.3 inline PNG constraints including
// the critical 65536 vs 65537 decoded-byte boundary (both encode to 87384 Base64 chars!).
func TestSec2_IconPNG_Validation(t *testing.T) {
	png1x1, err := BuildValidPNG(1, 1)
	if err != nil {
		t.Fatalf("BuildValidPNG(1,1): %v", err)
	}
	png256, err := BuildValidPNG(256, 256)
	if err != nil {
		t.Fatalf("BuildValidPNG(256,256): %v", err)
	}
	png65536, err := BuildSizedPNG(MaxIconBytes)
	if err != nil {
		t.Fatalf("BuildSizedPNG(65536): %v", err)
	}
	png65537, err := BuildSizedPNG(MaxIconBytes + 1)
	if err != nil {
		t.Fatalf("BuildSizedPNG(65537): %v", err)
	}

	// Confirm the subtle Base64 length collision: both 65536 and 65537 encode to 87384 chars.
	b64_65536 := base64.StdEncoding.EncodeToString(png65536)
	b64_65537 := base64.StdEncoding.EncodeToString(png65537)
	if len(b64_65536) != MaxIconBase64Chars || len(b64_65537) != MaxIconBase64Chars {
		t.Fatalf("expected both 65536 and 65537 bytes to encode to %d chars, got %d and %d",
			MaxIconBase64Chars, len(b64_65536), len(b64_65537))
	}

	for _, valid := range []struct {
		name string
		raw  []byte
	}{
		{"1x1", png1x1},
		{"256x256", png256},
		{"exact_65536_bytes", png65536},
	} {
		b64 := base64.StdEncoding.EncodeToString(valid.raw)
		if err := ValidatePngBase64(b64); err != nil {
			t.Errorf("valid PNG %s rejected: %v", valid.name, err)
		}
	}

	badDim0W, _ := BuildCorruptDimensionPNG(0, 16)
	badDim0H, _ := BuildCorruptDimensionPNG(16, 0)
	badDim257W, _ := BuildCorruptDimensionPNG(257, 16)
	badDim257H, _ := BuildCorruptDimensionPNG(16, 257)

	badSig := append([]byte(nil), png1x1...)
	badSig[0] = 0x00

	badChunkType := append([]byte(nil), png1x1...)
	copy(badChunkType[12:16], "tEXt")

	badChunkLen := append([]byte(nil), png1x1...)
	binary.BigEndian.PutUint32(badChunkLen[8:12], 14)

	invalidCases := []struct {
		name string
		b64  string
	}{
		{"65537_bytes_within_87384_b64", b64_65537},
		{"width_0", base64.StdEncoding.EncodeToString(badDim0W)},
		{"height_0", base64.StdEncoding.EncodeToString(badDim0H)},
		{"width_257", base64.StdEncoding.EncodeToString(badDim257W)},
		{"height_257", base64.StdEncoding.EncodeToString(badDim257H)},
		{"bad_signature", base64.StdEncoding.EncodeToString(badSig)},
		{"first_chunk_not_IHDR", base64.StdEncoding.EncodeToString(badChunkType)},
		{"ihdr_len_not_13", base64.StdEncoding.EncodeToString(badChunkLen)},
		{"truncated_20_bytes", base64.StdEncoding.EncodeToString(png1x1[:20])},
		{"svg_encoded", base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`))},
		{"file_path", "/usr/share/icons/app.png"},
		{"https_url", "https://example.com/icon.png"},
		{"whitespace_in_b64", b64WithNewline(png1x1)},
		{"url_safe_b64_no_pad", base64.RawURLEncoding.EncodeToString(png1x1)},
		{"empty_string", ""},
	}
	for _, tc := range invalidCases {
		if err := ValidatePngBase64(tc.b64); err == nil {
			t.Errorf("invalid icon_png %q was accepted", tc.name)
		}
	}
}

func b64WithNewline(raw []byte) string {
	s := base64.StdEncoding.EncodeToString(raw)
	return s[:16] + "\n" + s[16:]
}

// TestSec2_ContextText_And_DictationContext verifies RFC-DRAFT §5.4.5 bounds and control-char rules.
func TestSec2_ContextText_And_DictationContext(t *testing.T) {
	// Exact 4096 UTF-8 octets using 1024 four-byte emoji is valid; 1025 emoji (4100 octets) is invalid.
	if err := ValidateContextText(strings.Repeat("😀", 1024)); err != nil {
		t.Errorf("4096-octet ContextText rejected: %v", err)
	}
	if err := ValidateContextText(strings.Repeat("😀", 1025)); err == nil {
		t.Errorf("4100-octet (1025-rune) ContextText accepted")
	}
	// Empty string and HT/LF/CR are allowed.
	if err := ValidateContextText(""); err != nil {
		t.Errorf("empty ContextText rejected: %v", err)
	}
	if err := ValidateContextText("line1\tcol2\r\nline2\n"); err != nil {
		t.Errorf("HT/LF/CR ContextText rejected: %v", err)
	}
	// Forbidden control chars: NUL, BS, VT, FF, ESC, DEL.
	for _, bad := range []string{"a\x00b", "a\x08b", "a\x0bb", "a\x0cb", "a\x1bb", "a\x7fb"} {
		if err := ValidateContextText(bad); err == nil {
			t.Errorf("ContextText accepted forbidden control char in %q", bad)
		}
	}

	// Structured DictationContext: editor + agentic + open-enum item kind + 32 vs 33 items +
	// 65536 vs 65537 combined UTF-8 bytes + 4096 vs 4097 per-item text + control chars in title/summary/items.
	if err := ValidateDictationContext(map[string]any{
		"field_kind":    "comment",
		"language":      "rust",
		"location":      "Thread: dictation",
		"title":         "DDP 0.1 Protocol Revision",
		"summary":       "Adding typed context entries and post-processor chaining.",
		"before_cursor": "Please clarify ",
		"selected":      "",
		"after_cursor":  nil,
		"items": []any{
			map[string]any{"kind": "surrounding_before", "label": "Lines 1-20", "language": "rust", "text": "fn main() {}\n"},
			map[string]any{"kind": "conversation_turn", "role": "assistant", "text": "One capturing session."},
			map[string]any{"kind": "quoted_excerpt", "role": "assistant", "label": "Quote", "text": "capturing session"},
			map[string]any{"kind": "custom_open_kind", "text": "open-enum kind"},
		},
		"vocabulary": []any{"RFC-Draft", "DictationContext"},
	}); err != nil {
		t.Errorf("valid structured DictationContext rejected: %v", err)
	}

	items32 := make([]any, MaxContextItems)
	for i := range items32 {
		items32[i] = map[string]any{"kind": "reference", "text": "entry"}
	}
	if err := ValidateDictationContext(map[string]any{"items": items32}); err != nil {
		t.Errorf("32 ContextItem entries rejected: %v", err)
	}
	items33 := append(append([]any(nil), items32...), map[string]any{"kind": "reference", "text": "overflow"})
	if err := ValidateDictationContext(map[string]any{"items": items33}); err == nil {
		t.Errorf("33 ContextItem entries accepted")
	}

	// Exact 65536 combined UTF-8 bytes across summary + before_cursor + 15 items * 4096.
	chunk2048 := strings.Repeat("s", 2048)
	chunk4096 := strings.Repeat("x", MaxContextTextBytes)
	items15Full := make([]any, 15)
	for i := range items15Full {
		items15Full[i] = map[string]any{"kind": "reference", "text": chunk4096}
	}
	if err := ValidateDictationContext(map[string]any{
		"summary":       chunk2048,
		"before_cursor": chunk2048,
		"items":         items15Full,
	}); err != nil {
		t.Errorf("exact 65536 combined UTF-8 bytes rejected: %v", err)
	}
	if err := ValidateDictationContext(map[string]any{
		"summary":       chunk2048,
		"before_cursor": chunk2048,
		"after_cursor":  "!",
		"items":         items15Full,
	}); err == nil {
		t.Errorf("65537 combined UTF-8 bytes accepted")
	}
	if err := ValidateDictationContext(map[string]any{
		"items": []any{map[string]any{"kind": "reference", "text": strings.Repeat("x", MaxContextTextBytes+1)}},
	}); err == nil {
		t.Errorf("4097-byte item text accepted")
	}
	for _, badCtx := range []map[string]any{
		{"title": "bad\ttitle"},
		{"title": "bad\ntitle"},
		{"title": ""},
		{"summary": "bad\x00summary"},
		{"summary": "bad\x1bsummary"},
		{"items": []any{map[string]any{"kind": "reference", "label": "bad\nlabel", "text": "ok"}}},
		{"items": []any{map[string]any{"kind": "reference", "text": "bad\x7ftext"}}},
		{"items": []any{map[string]any{"kind": "UPPER", "text": "ok"}}},
		{"language": "Rust"},
	} {
		if err := ValidateDictationContext(badCtx); err == nil {
			t.Errorf("invalid DictationContext %v accepted", badCtx)
		}
	}

	// Vocabulary bounds: 128 unique valid, 129 rejected, duplicates rejected.
	vocab128 := make([]any, 128)
	for i := range vocab128 {
		vocab128[i] = "term_" + strings.Repeat("a", i%16) + string(rune('A'+i/26)) + string(rune('a'+i%26))
	}
	if err := ValidateDictationContext(map[string]any{"vocabulary": vocab128}); err != nil {
		t.Errorf("128 unique vocabulary entries rejected: %v", err)
	}
	if err := ValidateDictationContext(map[string]any{"vocabulary": append(append([]any(nil), vocab128...), "extra")}); err == nil {
		t.Errorf("129 vocabulary entries accepted")
	}
	if err := ValidateDictationContext(map[string]any{"vocabulary": []any{"dup", "dup"}}); err == nil {
		t.Errorf("duplicate vocabulary entries accepted")
	}
}

// TestSec2_RFC_WireExamples verifies every concrete JSON payload example in RFC-DRAFT.md
// passes strict I-JSON and type/schema validators.
func TestSec2_RFC_WireExamples(t *testing.T) {
	// §3.2 Endpoint discovery examples (Unix and Windows Named Pipe).
	endpointExamples := []string{
		`{"major":0,"minor":1,"transport":"unix","consumer":"/run/user/1000/dictation-api/consumer.sock","provider":"/run/user/1000/dictation-api/provider.sock"}`,
		`{"major":0,"minor":1,"transport":"named_pipe","consumer":"\\\\.\\pipe\\dictation-api-S-1-5-21-1234567890-1001-consumer","provider":"\\\\.\\pipe\\dictation-api-S-1-5-21-1234567890-1001-provider"}`,
	}
	for i, raw := range endpointExamples {
		obj := decodeMustIJSON(t, raw)
		if err := ValidateEndpointObject(obj); err != nil {
			t.Errorf("endpoint example %d failed: %v", i, err)
		}
	}
	if err := ValidateEndpointObject(decodeMustIJSON(t, `{"major":1,"minor":0,"transport":"unix","consumer":"/run/user/1000/dictation-api/consumer.sock"}`)); err == nil {
		t.Errorf("ValidateEndpointObject accepted unsupported major=1")
	}

	// §4.1 / §5.5 / §6.1 HelloReply validation (major == 0, optional security_levels).
	if minor, _, err := ValidateHelloReply(decodeMustIJSON(t, `{"major":0,"minor":1,"features":["visualization","live_transcript","end_intent","context"],"security_levels":["online","offline"]}`)); err != nil || minor != 1 {
		t.Errorf("RFC HelloReply example failed: minor=%d err=%v", minor, err)
	}
	if _, _, err := ValidateHelloReply(decodeMustIJSON(t, `{"major":0,"minor":1,"features":[]}`)); err != nil {
		t.Errorf("HelloReply without security_levels failed: %v", err)
	}
	if _, _, err := ValidateHelloReply(decodeMustIJSON(t, `{"major":1,"minor":0,"features":[]}`)); err == nil {
		t.Errorf("ValidateHelloReply accepted unsupported major=1")
	}
	for _, badHR := range []string{
		`{"major":0,"minor":1,"features":[],"security_levels":null}`,
		`{"major":0,"minor":1,"features":[],"security_levels":[]}`,
		`{"major":0,"minor":1,"features":[],"security_levels":["online","online"]}`,
		`{"major":0,"minor":1,"features":[],"security_levels":["Online"]}`,
	} {
		if _, _, err := ValidateHelloReply(decodeMustIJSON(t, badHR)); err == nil {
			t.Errorf("ValidateHelloReply accepted invalid security_levels: %s", badHR)
		}
	}

	// §3.5 Wire envelope examples.
	envelopeExamples := []struct {
		raw  string
		kind EnvelopeKind
	}{
		{`{"id":1,"op":"query_active"}`, EnvelopeCommand},
		{`{"id":1,"ok":{"active":true}}`, EnvelopeOK},
		{`{"id":2,"error":{"code":"other_dictation_active","message":"Another dictation is capturing."}}`, EnvelopeError},
		{`{"event":"active_cleared"}`, EnvelopeEvent},
	}
	for _, tc := range envelopeExamples {
		f, err := ParseFrame([]byte(tc.raw))
		if err != nil {
			t.Fatalf("ParseFrame(%s): %v", tc.raw, err)
		}
		if f.Kind != tc.kind {
			t.Errorf("ParseFrame(%s) kind=%d, want %d", tc.raw, f.Kind, tc.kind)
		}
	}

	// §5.4.1 VisualizationFrame
	if err := ValidateVisualizationFrame(decodeMustIJSON(t, `{"level":0.42,"bands":[0.18,0.35,0.54,0.41,0.22,0.10]}`)); err != nil {
		t.Errorf("RFC visualization example invalid: %v", err)
	}
	// §5.4.2 LiveTranscript & LiveTranscriptEdit
	for _, raw := range []string{
		`{"revision":4,"stable":"We should ship the draft ","tentative":"tonight"}`,
		`{"revision":5,"stable":"We should ship the RFC-Draft tonight.","tentative":"","acked_edit_revision":1}`,
	} {
		if err := ValidateLiveTranscript(decodeMustIJSON(t, raw)); err != nil {
			t.Errorf("RFC live_transcript example invalid: %v", err)
		}
	}
	if err := ValidateLiveTranscriptEdit(decodeMustIJSON(t, `{"edit_revision":1,"base_revision":4,"text":"We should ship the RFC-Draft tonight"}`)); err != nil {
		t.Errorf("RFC live_transcript_edit example invalid: %v", err)
	}
	if err := ValidateLiveTranscriptEdit(decodeMustIJSON(t, `{"edit_revision":0,"base_revision":0,"text":""}`)); err == nil {
		t.Errorf("LiveTranscriptEdit with edit_revision=0 must be invalid")
	}
	// §5.4.3 SessionStatus and ProviderStatus
	if err := ValidateSessionStatus(decodeMustIJSON(t, `{"phase":"processing","state":"retrying","stalled":false,"code":"offline","retry_after_ms":2000,"message":"Offline; retrying upload"}`)); err != nil {
		t.Errorf("RFC SessionStatus example invalid: %v", err)
	}
	if err := ValidateProviderStatus(decodeMustIJSON(t, `{"phase":"processing","state":"ok","code":"uploading"}`)); err != nil {
		t.Errorf("RFC ProviderStatus example invalid: %v", err)
	}
	if err := ValidateProviderStatus(decodeMustIJSON(t, `{"phase":"processing","state":"ok","stalled":false}`)); err == nil {
		t.Errorf("ProviderStatus with stalled=false must be rejected")
	}
	// §5.4.4 Transcript
	if err := ValidateTranscript(decodeMustIJSON(t, `{"text":"Ship the draft.","submit":true,"acked_edit_revision":1}`)); err != nil {
		t.Errorf("RFC Transcript example invalid: %v", err)
	}
	if err := ValidateTranscript(decodeMustIJSON(t, `{"text":"","submit":true}`)); err != nil {
		t.Errorf("empty Transcript with submit=true must be valid: %v", err)
	}
	if err := ValidateTranscript(decodeMustIJSON(t, `{"text":""}`)); err == nil {
		t.Errorf("empty Transcript without submit=true must be invalid")
	}
	if err := ValidateTranscript(decodeMustIJSON(t, `{"text":"","submit":false}`)); err == nil {
		t.Errorf("empty Transcript with submit=false must be invalid")
	}
	// §5.4.5 Revised structured DictationContext example
	if err := ValidateDictationContext(decodeMustIJSON(t, `{"field_kind":"comment","location":"Thread: dictation","title":"DDP 0.1 Protocol Revision","summary":"Adding typed context entries and post-processor chaining.","before_cursor":"Please clarify that ","selected":"","after_cursor":"","items":[{"kind":"conversation_turn","role":"assistant","text":"The Broker enforces at most one capturing session at a time."},{"kind":"quoted_excerpt","role":"assistant","label":"Quoted passage being commented on","text":"at most one capturing session at a time"}],"vocabulary":["RFC-Draft","LiveTranscript","DictationContext"]}`)); err != nil {
		t.Errorf("RFC DictationContext example invalid: %v", err)
	}
	// §6.4 SessionSnapshot (including optional security_level and last_edit_revision)
	snapFrame, err := ParseFrame([]byte(`{"id":3,"ok":{"session":"s-42","provider":"Local ASR","security_level":"offline","features":["visualization","live_transcript","live_transcript_edit","context"],"status":{"phase":"capturing","state":"ok","stalled":false},"latest_transcript":{"revision":2,"stable":"Hello ","tentative":"world","acked_edit_revision":1},"last_edit_revision":1}}`))
	if err != nil {
		t.Fatalf("ParseFrame SessionSnapshot: %v", err)
	}
	if _, _, err := ValidateSessionSnapshot(snapFrame.OK); err != nil {
		t.Errorf("RFC SessionSnapshot example invalid: %v", err)
	}
	badSnapFrame, _ := ParseFrame([]byte(`{"id":3,"ok":{"session":"s-42","provider":"Local ASR","features":[],"status":{"phase":"capturing","state":"ok","stalled":false},"last_edit_revision":null}}`))
	if _, _, err := ValidateSessionSnapshot(badSnapFrame.OK); err == nil {
		t.Errorf("SessionSnapshot with last_edit_revision=null must be rejected")
	}
	badSnapSLNull, _ := ParseFrame([]byte(`{"id":3,"ok":{"session":"s-42","provider":"Local ASR","security_level":null,"features":[],"status":{"phase":"capturing","state":"ok","stalled":false}}}`))
	if _, _, err := ValidateSessionSnapshot(badSnapSLNull.OK); err == nil {
		t.Errorf("SessionSnapshot with security_level=null must be rejected")
	}
	badSnapSLBad, _ := ParseFrame([]byte(`{"id":3,"ok":{"session":"s-42","provider":"Local ASR","security_level":"OFFLINE","features":[],"status":{"phase":"capturing","state":"ok","stalled":false}}}`))
	if _, _, err := ValidateSessionSnapshot(badSnapSLBad.OK); err == nil {
		t.Errorf("SessionSnapshot with invalid OpenCode security_level must be rejected")
	}

	// §6.2 offer & §7.2 start_session (with security_level and reason)
	offerOK, err := ParseFrame([]byte(`{"event":"offer","session":"s-42","provider":"Local ASR","security_level":"offline","features":["context"]}`))
	if err != nil {
		t.Fatalf("ParseFrame offer: %v", err)
	}
	if err := ValidateOfferEvent(offerOK.Obj); err != nil {
		t.Errorf("valid offer with security_level rejected: %v", err)
	}
	for _, badOffer := range []string{
		`{"event":"offer","session":"s-42","provider":"Local ASR","security_level":null,"features":[]}`,
		`{"event":"offer","session":"s-42","provider":"Local ASR","security_level":"BAD","features":[]}`,
	} {
		f, _ := ParseFrame([]byte(badOffer))
		if err := ValidateOfferEvent(f.Obj); err == nil {
			t.Errorf("ValidateOfferEvent accepted invalid frame: %s", badOffer)
		}
	}
	for _, goodSS := range []string{
		`{"event":"start_session","session":"s-42","captured":false,"features":[],"reason":"security_switch"}`,
		`{"event":"start_session","session":"s-42","captured":true,"features":[],"reason":"consumer_start"}`,
		`{"event":"start_session","session":"s-42","captured":false,"features":[],"reason":null}`,
	} {
		f, err := ParseFrame([]byte(goodSS))
		if err != nil {
			t.Fatalf("ParseFrame start_session: %v", err)
		}
		if err := ValidateStartSession(f.Obj); err != nil {
			t.Errorf("ValidateStartSession rejected valid frame %s: %v", goodSS, err)
		}
	}
	badSS, _ := ParseFrame([]byte(`{"event":"start_session","session":"s-42","captured":false,"features":[],"reason":"BAD_REASON"}`))
	if err := ValidateStartSession(badSS.Obj); err == nil {
		t.Errorf("ValidateStartSession accepted invalid reason")
	}

	// §5.5 SecurityLevelList bounds (1..=64 unique OpenCodes)
	max64Levels := make([]string, MaxSecurityLevels)
	for i := range max64Levels {
		max64Levels[i] = "lvl_" + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	if err := ValidateSecurityLevelList(max64Levels); err != nil {
		t.Errorf("64 unique security levels rejected: %v", err)
	}
	if err := ValidateSecurityLevelList([]string{}); err == nil {
		t.Errorf("empty SecurityLevelList accepted")
	}
	if err := ValidateSecurityLevelList(append(append([]string(nil), max64Levels...), "lvl_extra")); err == nil {
		t.Errorf("65 security levels accepted")
	}
	if err := ValidateSecurityLevelList([]string{"online", "online"}); err == nil {
		t.Errorf("duplicate security levels accepted")
	}
	// §7.3 target_updated
	tuFrame, err := ParseFrame([]byte(`{"event":"target_updated","session":"s-42","captured":true,"target":{"id":"org.example.chat","name":"Example Chat"},"context":{"field_kind":"chat","location":"#engineering","before_cursor":"Looks good, "},"features":["visualization","live_transcript","context"]}`))
	if err != nil {
		t.Fatalf("ParseFrame target_updated: %v", err)
	}
	if err := ValidateTargetBinding(tuFrame.Obj); err != nil {
		t.Errorf("RFC target_updated example invalid: %v", err)
	}
	// §7.5 process_session example & negative checks
	psFrame, err := ParseFrame([]byte(`{"event":"process_session","session":"s-42","transcript":{"text":"um ship the rfc draft tonight","submit":false},"last_revision":3,"captured":true,"target":{"id":"org.example.editor","name":"Example Editor"},"context":{"field_kind":"prompt","title":"DDP 0.1"},"latest_edit":{"edit_revision":1,"base_revision":3,"text":"ship the RFC-Draft tonight"},"features":["live_transcript","live_transcript_edit","context"]}`))
	if err != nil {
		t.Fatalf("ParseFrame process_session: %v", err)
	}
	if err := ValidateProcessSession(psFrame.Obj); err != nil {
		t.Errorf("RFC process_session example invalid: %v", err)
	}
	badPsFrame, _ := ParseFrame([]byte(`{"event":"process_session","session":"s-42","transcript":{"text":"raw"},"last_revision":0,"captured":true,"latest_edit":{"edit_revision":1,"base_revision":0,"text":"e"},"features":["live_transcript"]}`))
	if err := ValidateProcessSession(badPsFrame.Obj); err == nil {
		t.Errorf("process_session with latest_edit without live_transcript_edit feature must be invalid")
	}
	// §7.4 finished with refined uncaptured transcript
	finFrame, err := ParseFrame([]byte(`{"event":"finished","session":"s-42","applied":false,"transcript":{"text":"Refined uncaptured."}}`))
	if err != nil {
		t.Fatalf("ParseFrame finished: %v", err)
	}
	if err := ValidateFinishedEvent(finFrame.Obj); err != nil {
		t.Errorf("RFC finished(transcript) example invalid: %v", err)
	}

	// Negative TargetBinding checks from ddp-provider.schema.json conditional rules.
	badBindings := []struct {
		name string
		raw  string
	}{
		{"uncaptured_with_features", `{"event":"target_updated","session":"s-1","captured":false,"features":["context"]}`},
		{"uncaptured_with_target", `{"event":"target_updated","session":"s-1","captured":false,"target":{"id":"a","name":"A"},"features":[]}`},
		{"uncaptured_with_context", `{"event":"target_updated","session":"s-1","captured":false,"context":{"field_kind":"chat"},"features":[]}`},
		{"context_without_feature", `{"event":"target_updated","session":"s-1","captured":true,"context":{"field_kind":"chat"},"features":["visualization"]}`},
	}
	for _, tc := range badBindings {
		f, err := ParseFrame([]byte(tc.raw))
		if err != nil {
			t.Fatalf("ParseFrame(%s): %v", tc.name, err)
		}
		if err := ValidateTargetBinding(f.Obj); err == nil {
			t.Errorf("expected ValidateTargetBinding to reject %s", tc.name)
		}
	}
}

func decodeMustIJSON(t *testing.T, raw string) map[string]any {
	t.Helper()
	if err := ValidateIJSONObject([]byte(raw)); err != nil {
		t.Fatalf("invalid I-JSON %s: %v", raw, err)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return obj
}

// TestSec3_WireClient_And_MultiPIDProxy_Loopback verifies our raw NDJSON framing client,
// MAX_FRAME_BYTES enforcement, and distinct-PID PeerProc proxy over a real AF_UNIX socket.
func TestSec3_WireClient_And_MultiPIDProxy_Loopback(t *testing.T) {
	dir, err := os.MkdirTemp("", "ddp-lb-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "echo.sock")

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	// Minimal echo responder: reads one command frame and replies with ok + optional event.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				srv := NewConn(raw)
				for {
					f, err := srv.ReadFrame(3 * time.Second)
					if err != nil {
						return
					}
					if f.Op == "close_with_notice" {
						_ = srv.WriteJSON(map[string]any{"event": "disconnected", "code": "protocol_error"}, time.Second)
						return
					}
					_ = srv.WriteJSON(map[string]any{"id": f.ID, "ok": map[string]any{"echo": f.Op}}, time.Second)
				}
			}(c)
		}
	}()

	procA := StartPeerProc(t, sock)
	procB := StartPeerProc(t, sock)
	if procA.PID == os.Getpid() || procB.PID == os.Getpid() || procA.PID == procB.PID {
		t.Fatalf("expected distinct peer PIDs: self=%d A=%d B=%d", os.Getpid(), procA.PID, procB.PID)
	}

	// Open two sibling connections from procA and one from procB.
	c1 := procA.Dial(t)
	c2 := procA.Dial(t)
	c3 := procB.Dial(t)

	for _, c := range []*Conn{c1, c2, c3} {
		okObj, _ := mustCallOK(t, c, "ping", nil)
		if okObj["echo"] != "ping" {
			t.Fatalf("expected echo=ping, got %v", okObj["echo"])
		}
	}

	// Verify WaitClosed captures disconnected(protocol_error) followed by EOF.
	if _, err := c1.SendCmd("close_with_notice", nil); err != nil {
		t.Fatalf("send close_with_notice: %v", err)
	}
	code, err := c1.WaitClosed(2 * time.Second)
	if err != nil {
		t.Fatalf("WaitClosed: %v", err)
	}
	if code != "protocol_error" {
		t.Fatalf("expected disconnected code protocol_error, got %q", code)
	}
}
