package ddpconformance

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

var (
	sutCfg    *SUTConfig
	sutCfgErr error
)

func TestMain(m *testing.M) {
	// If re-exec'd as a distinct-PID peer proxy, run the proxy loop and exit.
	MaybeRunProxyHelper()

	flag.Parse()
	sutCfg, sutCfgErr = LoadSUTConfig()
	if sutCfgErr != nil {
		fmt.Fprintf(os.Stderr, "ddp conformance SUT configuration error: %v\n", sutCfgErr)
		os.Exit(2)
	}
	os.Exit(m.Run())
}

// requireLiveBroker skips the test cleanly in offline mode when no Broker endpoint is set.
// In live mode it also registers a final settle cleanup (runs after all test PeerProcs close)
// so sequential tests never race against Broker EOF reaping.
func requireLiveBroker(t *testing.T) *SUTConfig {
	t.Helper()
	if sutCfg == nil || !sutCfg.HasBroker() {
		t.Skip("offline mode: set -ddp.endpoint / DDP_ENDPOINT / DICTATION_API_HOME (or DDP_CONSUMER_SOCK + DDP_PROVIDER_SOCK) to run live Broker tests")
	}
	t.Cleanup(func() {
		if sutCfg.FocusCmd != "" {
			cmd := exec.Command("sh", "-c", sutCfg.FocusCmd)
			cmd.Env = append(os.Environ(), "DDP_FOCUS_ACTION=clear", "DDP_FOCUS_PID=", "DDP_FOCUS_APP=")
			_ = cmd.Run()
		}
		time.Sleep(30 * time.Millisecond)
	})
	return sutCfg
}

func requireConsumerSock(t *testing.T, cfg *SUTConfig) string {
	t.Helper()
	if cfg.ConsumerSock == "" {
		t.Skip("SUT endpoint.json does not expose a consumer socket")
	}
	return cfg.ConsumerSock
}

func requireProviderSock(t *testing.T, cfg *SUTConfig) string {
	t.Helper()
	if cfg.ProviderSock == "" {
		t.Skip("SUT endpoint.json does not expose a provider socket")
	}
	return cfg.ProviderSock
}

func requireBothSocks(t *testing.T, cfg *SUTConfig) (string, string) {
	t.Helper()
	return requireConsumerSock(t, cfg), requireProviderSock(t, cfg)
}

func requireSlowTimeouts(t *testing.T, cfg *SUTConfig, reason string) {
	t.Helper()
	if !cfg.SlowTimeouts {
		t.Skipf("slow timeout test (%s): enable with -ddp.slow-timeouts or DDP_TEST_SLOW_TIMEOUTS=1", reason)
	}
}

func skipIfShortTimeout(t *testing.T, reason string) {
	t.Helper()
	if testing.Short() {
		t.Skipf("skipping %s in -short mode", reason)
	}
}

func dialDirect(t *testing.T, sockPath string) *Conn {
	t.Helper()
	raw, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		t.Fatalf("dial unix %s: %v", sockPath, err)
	}
	c := NewConn(raw)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func allCoreFeatures() []string {
	return []string{"visualization", "live_transcript", "live_transcript_edit", "end_intent", "context"}
}

func helloConsumer(t *testing.T, c *Conn, appID, appName string, features []string) (uint32, []string) {
	t.Helper()
	minor, negotiated, _, _ := helloConsumerWithSecurity(t, c, appID, appName, features, "")
	return minor, negotiated
}

func helloConsumerWithSecurity(t *testing.T, c *Conn, appID, appName string, features []string, minSecurity string) (uint32, []string, []string, bool) {
	t.Helper()
	fields := map[string]any{
		"major": 0,
		"minor": 1,
		"application": map[string]any{
			"id":   appID,
			"name": appName,
		},
	}
	if features != nil {
		fields["features"] = features
	}
	if minSecurity != "" {
		fields["min_security"] = minSecurity
	}
	f, evs, err := c.Call("hello", fields, 3*time.Second)
	if err != nil {
		t.Fatalf("consumer hello failed: %v", err)
	}
	if len(evs) != 0 {
		t.Fatalf("unexpected events before consumer hello reply: %d", len(evs))
	}
	okObj := expectOK(t, f)
	minor, negotiated, err := ValidateHelloReply(okObj)
	if err != nil {
		t.Fatalf("invalid consumer HelloReply: %v (raw=%s)", err, string(f.Raw))
	}
	secLevels, hasSecLevels, err := ExtractSecurityLevels(okObj)
	if err != nil {
		t.Fatalf("invalid consumer HelloReply.security_levels: %v (raw=%s)", err, string(f.Raw))
	}
	return minor, negotiated, secLevels, hasSecLevels
}

func helloProvider(t *testing.T, c *Conn, name string, features []string) (uint32, []string) {
	t.Helper()
	return helloProviderWithRole(t, c, name, "", features)
}

func helloProviderWithRole(t *testing.T, c *Conn, name, role string, features []string) (uint32, []string) {
	t.Helper()
	fields := map[string]any{
		"major": 0,
		"minor": 1,
		"name":  name,
	}
	if role != "" {
		fields["role"] = role
	}
	if features != nil {
		fields["features"] = features
	}
	f, evs, err := c.Call("hello", fields, 3*time.Second)
	if err != nil {
		t.Fatalf("provider hello failed: %v", err)
	}
	if len(evs) != 0 {
		t.Fatalf("unexpected events before provider hello reply: %d", len(evs))
	}
	okObj := expectOK(t, f)
	minor, negotiated, err := ValidateHelloReply(okObj)
	if err != nil {
		t.Fatalf("invalid provider HelloReply: %v (raw=%s)", err, string(f.Raw))
	}
	return minor, negotiated
}

func expectOK(t *testing.T, f *Frame) map[string]any {
	t.Helper()
	if f == nil {
		t.Fatalf("expected ok frame, got nil")
	}
	if f.Kind != EnvelopeOK {
		t.Fatalf("expected ok reply, got kind=%d raw=%s", f.Kind, string(f.Raw))
	}
	return f.OK
}

func expectError(t *testing.T, f *Frame, wantCode string) {
	t.Helper()
	if f == nil {
		t.Fatalf("expected ApiError(%q), got nil", wantCode)
	}
	if f.Kind != EnvelopeError {
		t.Fatalf("expected ApiError(%q), got kind=%d raw=%s", wantCode, f.Kind, string(f.Raw))
	}
	if f.Err.Code != wantCode {
		t.Fatalf("expected ApiError code %q, got %q (message=%q)", wantCode, f.Err.Code, f.Err.Message)
	}
}

func mustCallOK(t *testing.T, c *Conn, op string, fields map[string]any) (map[string]any, []*Frame) {
	t.Helper()
	f, evs, err := c.Call(op, fields, 3*time.Second)
	if err != nil {
		t.Fatalf("%s call failed: %v", op, err)
	}
	return expectOK(t, f), evs
}

func mustCallError(t *testing.T, c *Conn, op string, fields map[string]any, wantCode string) []*Frame {
	t.Helper()
	f, evs, err := c.Call(op, fields, 3*time.Second)
	if err != nil {
		t.Fatalf("%s call failed waiting for error %q: %v", op, wantCode, err)
	}
	expectError(t, f, wantCode)
	return evs
}

func readNextEvent(t *testing.T, c *Conn, timeout time.Duration) *Frame {
	t.Helper()
	f, err := c.ReadFrame(timeout)
	if err != nil {
		t.Fatalf("read next event: %v", err)
	}
	if f.Kind != EnvelopeEvent {
		t.Fatalf("expected event frame, got kind=%d raw=%s", f.Kind, string(f.Raw))
	}
	return f
}

func waitForEvent(t *testing.T, c *Conn, wantEvent string, timeout time.Duration) (*Frame, []*Frame) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var skipped []*Frame
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out after %v waiting for event %q (skipped %d earlier events)", timeout, wantEvent, len(skipped))
		}
		f, err := c.ReadFrame(rem)
		if err != nil {
			t.Fatalf("error waiting for event %q: %v", wantEvent, err)
		}
		if f.Kind != EnvelopeEvent {
			t.Fatalf("expected event %q, got non-event frame: %s", wantEvent, string(f.Raw))
		}
		if f.Event == wantEvent {
			return f, skipped
		}
		skipped = append(skipped, f)
	}
}

// startCapturedSession runs the RFC-DRAFT §5.3 Figure 3 flow (Consumer start ->
// Provider start_session -> Provider start_result(true) -> Consumer SessionSnapshot)
// and validates both wire messages.
func startCapturedSession(t *testing.T, cfg *SUTConfig, prov, cons *Conn, consPID int, appLabel string, ctxObj map[string]any) (string, *Frame, map[string]any) {
	t.Helper()
	cfg.FocusSet(t, consPID, appLabel)

	fields := map[string]any{}
	if ctxObj != nil {
		fields["context"] = ctxObj
	}
	startID, err := cons.SendCmd("start", fields)
	if err != nil {
		t.Fatalf("send start: %v", err)
	}

	startEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
	if err := ValidateStartSession(startEv.Obj); err != nil {
		t.Fatalf("invalid start_session event: %v (raw=%s)", err, string(startEv.Raw))
	}
	if startEv.Obj["captured"] != true {
		t.Fatalf("expected start_session captured=true, got %v", startEv.Obj["captured"])
	}
	sessID := startEv.Obj["session"].(string)

	mustCallOK(t, prov, "start_result", map[string]any{
		"session":  sessID,
		"accepted": true,
	})

	reply, _, err := cons.ReadReply(startID, 3*time.Second)
	if err != nil {
		t.Fatalf("read start reply: %v", err)
	}
	snap := expectOK(t, reply)
	gotSess, _, err := ValidateSessionSnapshot(snap)
	if err != nil {
		t.Fatalf("invalid SessionSnapshot on start: %v (raw=%s)", err, string(reply.Raw))
	}
	if gotSess != sessID {
		t.Fatalf("session mismatch: start_session=%q vs SessionSnapshot=%q", sessID, gotSess)
	}
	return sessID, startEv, snap
}
