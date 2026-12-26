package ddpconformance

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestLive_Sec2_ConsumerHello_IconPNG_Valid verifies RFC-DRAFT §2.3 ApplicationInfo.icon_png
// accepts omitted, null, 1x1, 256x256, and exact MAX_ICON_BYTES (65536-byte) inline PNGs.
func TestLive_Sec2_ConsumerHello_IconPNG_Valid(t *testing.T) {
	cfg := requireLiveBroker(t)
	sock := requireConsumerSock(t, cfg)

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

	cases := []struct {
		name    string
		hasKey  bool
		iconVal any
	}{
		{"omitted", false, nil},
		{"null", true, nil},
		{"1x1_png", true, base64.StdEncoding.EncodeToString(png1x1)},
		{"256x256_png", true, base64.StdEncoding.EncodeToString(png256)},
		{"exact_65536_bytes_png", true, base64.StdEncoding.EncodeToString(png65536)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := dialDirect(t, sock)
			app := map[string]any{
				"id":   "org.conformance.icon." + tc.name,
				"name": "Icon Test " + tc.name,
			}
			if tc.hasKey {
				app["icon_png"] = tc.iconVal
			}
			okObj, _ := mustCallOK(t, c, "hello", map[string]any{
				"major":       0,
				"minor":       1,
				"application": app,
			})
			if _, _, err := ValidateHelloReply(okObj); err != nil {
				t.Fatalf("invalid HelloReply: %v", err)
			}
		})
	}
}

// TestLive_Sec2_ConsumerHello_IconPNG_Invalid verifies RFC-DRAFT §2.3 rejects every
// malformed, oversized, non-PNG, path, URL, SVG, or out-of-bounds IHDR icon_png
// with ApiError(invalid_argument) while keeping the connection open for retry (§4.1).
func TestLive_Sec2_ConsumerHello_IconPNG_Invalid(t *testing.T) {
	cfg := requireLiveBroker(t)
	sock := requireConsumerSock(t, cfg)

	png1x1, _ := BuildValidPNG(1, 1)
	png65537, err := BuildSizedPNG(MaxIconBytes + 1)
	if err != nil {
		t.Fatalf("BuildSizedPNG(65537): %v", err)
	}
	dim0W, _ := BuildCorruptDimensionPNG(0, 16)
	dim0H, _ := BuildCorruptDimensionPNG(16, 0)
	dim257W, _ := BuildCorruptDimensionPNG(257, 16)
	dim257H, _ := BuildCorruptDimensionPNG(16, 257)

	badSig := append([]byte(nil), png1x1...)
	badSig[0] = 0x00

	badChunkType := append([]byte(nil), png1x1...)
	copy(badChunkType[12:16], "tEXt")

	badChunkLen12 := append([]byte(nil), png1x1...)
	binary.BigEndian.PutUint32(badChunkLen12[8:12], 12)

	badChunkLen14 := append([]byte(nil), png1x1...)
	binary.BigEndian.PutUint32(badChunkLen14[8:12], 14)

	b64WithWS := base64.StdEncoding.EncodeToString(png1x1)
	b64WithWS = b64WithWS[:8] + " " + b64WithWS[8:]

	cases := []struct {
		name string
		icon string
	}{
		{"65537_bytes_within_87384_b64", base64.StdEncoding.EncodeToString(png65537)},
		{"width_0", base64.StdEncoding.EncodeToString(dim0W)},
		{"height_0", base64.StdEncoding.EncodeToString(dim0H)},
		{"width_257", base64.StdEncoding.EncodeToString(dim257W)},
		{"height_257", base64.StdEncoding.EncodeToString(dim257H)},
		{"bad_png_signature", base64.StdEncoding.EncodeToString(badSig)},
		{"first_chunk_not_IHDR", base64.StdEncoding.EncodeToString(badChunkType)},
		{"ihdr_len_12", base64.StdEncoding.EncodeToString(badChunkLen12)},
		{"ihdr_len_14", base64.StdEncoding.EncodeToString(badChunkLen14)},
		{"truncated_png", base64.StdEncoding.EncodeToString(png1x1[:20])},
		{"jpeg_magic", base64.StdEncoding.EncodeToString([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0})},
		{"svg_base64", base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"/>`))},
		{"filesystem_path", "/usr/share/icons/app.png"},
		{"http_url", "https://example.com/icon.png"},
		{"base64_with_whitespace", b64WithWS},
		{"url_safe_base64", base64.RawURLEncoding.EncodeToString(png1x1)},
		{"empty_string", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := dialDirect(t, sock)
			mustCallError(t, c, "hello", map[string]any{
				"major": 0,
				"minor": 1,
				"application": map[string]any{
					"id":       "org.conformance.badicon",
					"name":     "Bad Icon",
					"icon_png": tc.icon,
				},
			}, "invalid_argument")

			// RFC-DRAFT §4.1: connection MUST stay open after invalid_argument so a valid hello succeeds.
			helloConsumer(t, c, "org.conformance.badicon", "Recovered", nil)
		})
	}
}

// TestLive_Sec2_UTF8OctetBounds_Identifiers verifies RFC-DRAFT §2.3 & §2.4 exact UTF-8 octet
// limits (as distinct from Unicode code-point lengths) and control-character prohibitions.
func TestLive_Sec2_UTF8OctetBounds_Identifiers(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	// 64 four-byte emoji = 256 UTF-8 octets (valid); 65 emoji = 260 octets (< 256 runes, INVALID).
	valid256 := strings.Repeat("😀", 64)
	invalid260 := strings.Repeat("😀", 65)

	t.Run("consumer_256_octets_valid", func(t *testing.T) {
		c := dialDirect(t, consSock)
		helloConsumer(t, c, valid256, valid256, nil)
	})

	t.Run("consumer_260_octets_65_runes_rejected", func(t *testing.T) {
		c := dialDirect(t, consSock)
		mustCallError(t, c, "hello", map[string]any{
			"major": 0, "minor": 1,
			"application": map[string]any{"id": invalid260, "name": "ok"},
		}, "invalid_argument")
		mustCallError(t, c, "hello", map[string]any{
			"major": 0, "minor": 1,
			"application": map[string]any{"id": "ok", "name": invalid260},
		}, "invalid_argument")
	})

	t.Run("consumer_empty_and_control_chars_rejected", func(t *testing.T) {
		c := dialDirect(t, consSock)
		for _, bad := range []string{"", "a\x00b", "a\tb", "a\nb", "a\rb", "a\x1bb", "a\x7fb"} {
			mustCallError(t, c, "hello", map[string]any{
				"major": 0, "minor": 1,
				"application": map[string]any{"id": bad, "name": "ok"},
			}, "invalid_argument")
		}
	})

	t.Run("provider_256_valid_and_260_or_control_rejected", func(t *testing.T) {
		pOK := dialDirect(t, provSock)
		helloProvider(t, pOK, valid256, nil)

		pBad := dialDirect(t, provSock)
		for _, bad := range []string{"", invalid260, "prov\x00", "prov\n", "prov\x7f"} {
			mustCallError(t, pBad, "hello", map[string]any{
				"major": 0, "minor": 1, "name": bad,
			}, "invalid_argument")
		}
	})
}

// TestLive_Sec2_FeatureList_Validation verifies RFC-DRAFT §2.3 ABNF & bounds for FeatureList
// (unique items, max 64, OpenCode/ExtensionId syntax, omitted vs null).
func TestLive_Sec2_FeatureList_Validation(t *testing.T) {
	cfg := requireLiveBroker(t)
	sock := requireConsumerSock(t, cfg)

	t.Run("omitted_features_defaults_empty", func(t *testing.T) {
		c := dialDirect(t, sock)
		_, negotiated := helloConsumer(t, c, "org.conformance.feat", "Feat", nil)
		if len(negotiated) != 0 {
			t.Fatalf("expected empty negotiated features when omitted, got %v", negotiated)
		}
	})

	t.Run("64_unique_valid_features_accepted", func(t *testing.T) {
		feats := make([]string, 64)
		for i := range feats {
			feats[i] = fmt.Sprintf("org.conformance.ext_%02d@1", i)
		}
		c := dialDirect(t, sock)
		_, negotiated := helloConsumer(t, c, "org.conformance.feat64", "Feat64", feats)
		// Broker MUST NOT advertise extensions it does not implement (§4.3).
		for _, f := range negotiated {
			if strings.HasPrefix(f, "org.conformance.ext_") {
				t.Fatalf("Broker advertised unimplemented extension %q", f)
			}
		}
	})

	invalidLists := []struct {
		name  string
		feats any
	}{
		{"null_features", nil},
		{"duplicate_entry", []string{"context", "context"}},
		{"65_entries", func() []string {
			out := make([]string, 65)
			for i := range out {
				out[i] = fmt.Sprintf("org.conformance.ext_%02d@1", i)
			}
			return out
		}()},
		{"uppercase_opencode", []string{"Context"}},
		{"leading_digit_opencode", []string{"1context"}},
		{"hyphen_opencode", []string{"end-intent"}},
		{"65_char_opencode", []string{strings.Repeat("a", 65)}},
		{"single_label_ext", []string{"single@1"}},
		{"ext_major_zero", []string{"org.example.feat@0"}},
		{"ext_major_leading_zero", []string{"org.example.feat@01"}},
		{"ext_major_10_digits", []string{"org.example.feat@1000000000"}},
		{"ext_129_octets", []string{"a." + strings.Repeat("b", 123) + "@123"}},
	}

	for _, tc := range invalidLists {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			c := dialDirect(t, sock)
			mustCallError(t, c, "hello", map[string]any{
				"major": 0, "minor": 1,
				"application": map[string]any{"id": "org.conformance.badfeat", "name": "BadFeat"},
				"features":    tc.feats,
			}, "invalid_argument")
			// Connection stays open for a valid retry (§4.1).
			helloConsumer(t, c, "org.conformance.badfeat", "Recovered", nil)
		})
	}

	if cfg.ProviderSock != "" {
		t.Run("invalid/provider_null_features", func(t *testing.T) {
			p := dialDirect(t, cfg.ProviderSock)
			mustCallError(t, p, "hello", map[string]any{
				"major": 0, "minor": 1,
				"name":     "BadFeat Prov",
				"features": nil,
			}, "invalid_argument")
			helloProvider(t, p, "Recovered Prov", nil)
		})
	}
}

// TestLive_Sec2_NoPIDsOnWire verifies RFC-DRAFT §2.3 & §9.1: the Broker MUST NEVER
// transmit a Consumer's OS PID to a Provider in start_session or target_updated.
func TestLive_Sec2_NoPIDsOnWire(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "PID Audit Provider", allCoreFeatures())
	helloConsumer(t, cons, "org.conformance.pidaudit", "PID Audit App", allCoreFeatures())

	sessID, startEv, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-a", nil)
	assertNoPIDInTarget(t, startEv.Obj, consProc.PID)

	// Clean up session.
	mustCallOK(t, cons, "cancel", map[string]any{"session": sessID})
	_, _ = waitForEvent(t, prov, "ended", 3*time.Second)
}

func assertNoPIDInTarget(t *testing.T, binding map[string]any, forbiddenPID int) {
	t.Helper()
	rawTarget, ok := binding["target"]
	if !ok || rawTarget == nil {
		return // Omitting target is permitted by policy.
	}
	targetObj, ok := rawTarget.(map[string]any)
	if !ok {
		t.Fatalf("target is not an object: %T", rawTarget)
	}
	for k, v := range targetObj {
		kl := strings.ToLower(k)
		if kl == "pid" || kl == "process_id" || kl == "os_pid" || kl == "pidfd" {
			t.Fatalf("Broker leaked forbidden PID field %q=%v in target", k, v)
		}
		if n, err := parseExactInt64(v); err == nil && int(n) == forbiddenPID {
			t.Fatalf("Broker leaked Consumer OS PID %d in target field %q", forbiddenPID, k)
		}
	}
}
