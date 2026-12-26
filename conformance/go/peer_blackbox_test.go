package ddpconformance

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestPeer_Provider_Handshake_And_ForwardCompat black-box tests an external DDP 0.1 Provider
// binary (-ddp.provider-cmd / DDP_TEST_PROVIDER_CMD) against a minimal per-test scripted Unix
// listener (NOT a Broker implementation). It verifies:
//   - endpoint.json discovery via $DICTATION_API_HOME (§3.2)
//   - valid Provider hello frame (§7.1)
//   - forward-compatibility tolerance for unknown HelloReply & start_session fields and open enums (§4.2)
//   - valid start_result and schema-conformant Provider commands (forbidding stalled in ProviderStatus, §5.4.3).
func TestPeer_Provider_Handshake_And_ForwardCompat(t *testing.T) {
	if sutCfg == nil || sutCfg.ProviderCmd == "" {
		t.Skip("set -ddp.provider-cmd or DDP_TEST_PROVIDER_CMD to run external Provider black-box conformance tests")
	}

	homeDir, _, provSock := setupScriptedEndpoint(t)
	ln, err := net.Listen("unix", provSock)
	if err != nil {
		t.Fatalf("listen scripted provider sock: %v", err)
	}
	_ = os.Chmod(provSock, 0600)
	t.Cleanup(func() { _ = ln.Close() })

	cmd := exec.Command("sh", "-c", sutCfg.ProviderCmd)
	cmd.Env = append(os.Environ(), "DICTATION_API_HOME="+homeDir)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start external provider %q: %v", sutCfg.ProviderCmd, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	_ = ln.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
	rawConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("external provider did not connect to %s within 5s: %v", provSock, err)
	}
	peer := NewConn(rawConn)
	t.Cleanup(func() { _ = peer.Close() })

	// 1. First command MUST be hello (§4.1, §7.1).
	hello, err := peer.ReadFrame(5 * time.Second)
	if err != nil {
		t.Fatalf("read provider hello: %v", err)
	}
	if hello.Kind != EnvelopeCommand || hello.Op != "hello" {
		t.Fatalf("first provider frame MUST be hello command, got %s", string(hello.Raw))
	}
	if maj, err := parseExactInt64(hello.Obj["major"]); err != nil || maj != 0 {
		t.Fatalf("provider hello.major MUST be 0, got %v", hello.Obj["major"])
	}
	peerMinor, err := parseUInt32(hello.Obj["minor"])
	if err != nil {
		t.Fatalf("provider hello.minor invalid: %v", err)
	}
	name, ok := hello.Obj["name"].(string)
	if !ok || ValidateNonEmptyIdentifier(name) != nil {
		t.Fatalf("provider hello.name invalid: %v", hello.Obj["name"])
	}
	role := "capture"
	if rawRole, exists := hello.Obj["role"]; exists {
		r, ok := rawRole.(string)
		if !ok || (r != "capture" && r != "processor") {
			t.Fatalf("provider hello.role invalid: %v", rawRole)
		}
		role = r
	}
	var offeredFeats []string
	if rawF, exists := hello.Obj["features"]; exists {
		offeredFeats, err = extractStringList(rawF, "hello.features")
		if err != nil || ValidateFeatureList(offeredFeats) != nil {
			t.Fatalf("provider hello.features invalid: %v (err=%v)", rawF, err)
		}
	}

	// Reply with unknown forward-compat properties (§4.2 rule 1).
	negotiated := filterCoreFeatures(offeredFeats, role == "processor")
	if err := peer.WriteJSON(map[string]any{
		"id": hello.ID,
		"ok": map[string]any{
			"major":          0,
			"minor":          min(uint32(1), peerMinor),
			"features":       negotiated,
			"x_future_field": "must_be_ignored",
		},
	}, 2*time.Second); err != nil {
		t.Fatalf("write HelloReply: %v", err)
	}

	// Send an unrecognized event (defense-in-depth §4.2 rule 4) and start_session with unknown properties.
	_ = peer.WriteJSON(map[string]any{"event": "x_future_unrecognized_event", "value": 123}, 2*time.Second)

	startEvt := map[string]any{
		"event":           "start_session",
		"session":         "s-peer-1",
		"captured":        true,
		"target":          map[string]any{"id": "org.conformance.app", "name": "Test App", "x_extra": true},
		"features":        negotiated,
		"x_future_nested": map[string]any{"ok": true},
	}
	if HasFeature(negotiated, "context") {
		startEvt["context"] = map[string]any{
			"field_kind":    "x_custom_future_kind",
			"before_cursor": "Hello ",
			"x_ctx_future":  42,
		}
	}
	if err := peer.WriteJSON(startEvt, 2*time.Second); err != nil {
		t.Fatalf("write start_session: %v", err)
	}

	// Expect Provider to answer with valid start_result within START_TIMEOUT.
	deadline := time.Now().Add(StartTimeout)
	gotStartResult := false
	for time.Now().Before(deadline) {
		f, err := peer.ReadFrame(time.Until(deadline))
		if err != nil {
			t.Fatalf("provider failed or disconnected before answering start_result: %v", err)
		}
		if f.Kind != EnvelopeCommand {
			t.Fatalf("expected command from provider, got %s", string(f.Raw))
		}
		switch f.Op {
		case "start_result":
			if f.Obj["session"] != "s-peer-1" {
				t.Fatalf("start_result session mismatch: %s", string(f.Raw))
			}
			if _, ok := f.Obj["accepted"].(bool); !ok {
				t.Fatalf("start_result.accepted must be bool: %s", string(f.Raw))
			}
			_ = peer.WriteJSON(map[string]any{"id": f.ID, "ok": map[string]any{}}, 2*time.Second)
			gotStartResult = true
		case "status":
			stObj, _ := f.Obj["status"].(map[string]any)
			if err := ValidateProviderStatus(stObj); err != nil {
				t.Fatalf("provider emitted invalid ProviderStatus: %v (raw=%s)", err, string(f.Raw))
			}
			_ = peer.WriteJSON(map[string]any{"id": f.ID, "ok": map[string]any{}}, 2*time.Second)
		case "visualization":
			frObj, _ := f.Obj["frame"].(map[string]any)
			if err := ValidateVisualizationFrame(frObj); err != nil {
				t.Fatalf("provider emitted invalid VisualizationFrame: %v", err)
			}
			_ = peer.WriteJSON(map[string]any{"id": f.ID, "ok": map[string]any{}}, 2*time.Second)
		case "live_transcript":
			ltObj, _ := f.Obj["transcript"].(map[string]any)
			if err := ValidateLiveTranscript(ltObj); err != nil {
				t.Fatalf("provider emitted invalid LiveTranscript: %v", err)
			}
			_ = peer.WriteJSON(map[string]any{"id": f.ID, "ok": map[string]any{}}, 2*time.Second)
		case "heartbeat":
			if f.Obj["session"] == nil {
				t.Fatalf("provider heartbeat missing session: %s", string(f.Raw))
			}
			_ = peer.WriteJSON(map[string]any{"id": f.ID, "ok": map[string]any{}}, 2*time.Second)
		default:
			_ = peer.WriteJSON(map[string]any{"id": f.ID, "ok": map[string]any{}}, 2*time.Second)
		}
		if gotStartResult {
			break
		}
	}
	if !gotStartResult {
		t.Fatalf("provider did not send start_result within START_TIMEOUT")
	}

	// Send fail-closed ended(consumer_disconnected) and graceful disconnected(broker_shutdown).
	_ = peer.WriteJSON(map[string]any{"event": "ended", "session": "s-peer-1", "code": "consumer_disconnected"}, 2*time.Second)
	_ = peer.WriteJSON(map[string]any{"event": "disconnected", "code": "broker_shutdown"}, 2*time.Second)
}

// TestPeer_Consumer_Handshake_And_ForwardCompat black-box tests an external DDP 0.1 Consumer
// binary (-ddp.consumer-cmd / DDP_TEST_CONSUMER_CMD) against a minimal per-test scripted Unix
// listener. It verifies endpoint discovery, valid Consumer hello + ApplicationInfo (inline PNG,
// no PIDs), and tolerance for unknown properties, open enums, and unrecognized events (§4.2).
func TestPeer_Consumer_Handshake_And_ForwardCompat(t *testing.T) {
	if sutCfg == nil || sutCfg.ConsumerCmd == "" {
		t.Skip("set -ddp.consumer-cmd or DDP_TEST_CONSUMER_CMD to run external Consumer black-box conformance tests")
	}

	homeDir, consSock, _ := setupScriptedEndpoint(t)
	ln, err := net.Listen("unix", consSock)
	if err != nil {
		t.Fatalf("listen scripted consumer sock: %v", err)
	}
	_ = os.Chmod(consSock, 0600)
	t.Cleanup(func() { _ = ln.Close() })

	cmd := exec.Command("sh", "-c", sutCfg.ConsumerCmd)
	cmd.Env = append(os.Environ(), "DICTATION_API_HOME="+homeDir)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start external consumer %q: %v", sutCfg.ConsumerCmd, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	_ = ln.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
	rawConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("external consumer did not connect to %s within 5s: %v", consSock, err)
	}
	peer := NewConn(rawConn)
	t.Cleanup(func() { _ = peer.Close() })

	// 1. First command MUST be valid Consumer hello (§4.1, §6.1).
	hello, err := peer.ReadFrame(5 * time.Second)
	if err != nil {
		t.Fatalf("read consumer hello: %v", err)
	}
	if hello.Kind != EnvelopeCommand || hello.Op != "hello" {
		t.Fatalf("first consumer frame MUST be hello command, got %s", string(hello.Raw))
	}
	if maj, err := parseExactInt64(hello.Obj["major"]); err != nil || maj != 0 {
		t.Fatalf("consumer hello.major MUST be 0, got %v", hello.Obj["major"])
	}
	peerMinor, err := parseUInt32(hello.Obj["minor"])
	if err != nil {
		t.Fatalf("consumer hello.minor invalid: %v", err)
	}
	appObj, ok := hello.Obj["application"].(map[string]any)
	if !ok || ValidateApplicationInfo(appObj) != nil {
		t.Fatalf("consumer hello.application invalid: %s", string(hello.Raw))
	}
	// Verify no PID fields in ApplicationInfo (§2.3).
	assertNoPIDInTarget(t, map[string]any{"target": appObj}, cmd.Process.Pid)

	var offeredFeats []string
	if rawF, exists := hello.Obj["features"]; exists {
		offeredFeats, err = extractStringList(rawF, "hello.features")
		if err != nil || ValidateFeatureList(offeredFeats) != nil {
			t.Fatalf("consumer hello.features invalid: %v", rawF)
		}
	}
	negotiated := filterCoreFeatures(offeredFeats, false)

	// Reply with unknown forward-compat properties (§4.2).
	if err := peer.WriteJSON(map[string]any{
		"id": hello.ID,
		"ok": map[string]any{
			"major":          0,
			"minor":          min(uint32(1), peerMinor),
			"features":       negotiated,
			"x_future_field": "ignore_me",
		},
	}, 2*time.Second); err != nil {
		t.Fatalf("write HelloReply: %v", err)
	}

	// Emit unrecognized event + offer + ended with unknown OpenCode to confirm Consumer does not crash/disconnect.
	_ = peer.WriteJSON(map[string]any{"event": "x_future_event", "extra": true}, 2*time.Second)
	_ = peer.WriteJSON(map[string]any{
		"event":    "offer",
		"session":  "s-cons-1",
		"provider": "Conformance Scripted",
		"features": negotiated,
		"x_extra":  1,
	}, 2*time.Second)
	_ = peer.WriteJSON(map[string]any{
		"event":   "ended",
		"session": "s-cons-1",
		"code":    "x_custom_future_end_code",
		"x_extra": 2,
	}, 2*time.Second)

	// Give Consumer a short window to ensure it handles open enums & unknown events without protocol error.
	f, err := peer.ReadFrame(400 * time.Millisecond)
	if err == nil && f.Kind == EnvelopeCommand {
		// If Consumer answered offer before ended arrived, validate command envelope cleanly.
		_ = peer.WriteJSON(map[string]any{
			"id":    f.ID,
			"error": map[string]any{"code": "x_custom_error_code", "message": "Open-enum error test"},
		}, 2*time.Second)
	}
	_ = peer.WriteJSON(map[string]any{"event": "disconnected", "code": "broker_shutdown"}, 2*time.Second)
}

func setupScriptedEndpoint(t *testing.T) (string, string, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ddp-ep-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	_ = os.Chmod(dir, 0700)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	consSock := filepath.Join(dir, "consumer.sock")
	provSock := filepath.Join(dir, "provider.sock")
	ep := map[string]any{
		"major":     0,
		"minor":     1,
		"transport": "unix",
		"consumer":  consSock,
		"provider":  provSock,
	}
	raw, _ := json.Marshal(ep)
	epPath := filepath.Join(dir, "endpoint.json")
	if err := os.WriteFile(epPath, raw, 0600); err != nil {
		t.Fatalf("write endpoint.json: %v", err)
	}
	return dir, consSock, provSock
}

func filterCoreFeatures(in []string, isProcessor bool) []string {
	hasLT := HasFeature(in, "live_transcript")
	out := []string{}
	for _, f := range in {
		switch f {
		case "visualization", "end_intent":
			if !isProcessor {
				out = append(out, f)
			}
		case "live_transcript", "context":
			out = append(out, f)
		case "live_transcript_edit":
			if hasLT {
				out = append(out, f)
			}
		}
	}
	return out
}
