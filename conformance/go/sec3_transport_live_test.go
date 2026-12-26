package ddpconformance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestLive_Sec3_EndpointDiscovery_And_Permissions verifies RFC-DRAFT §3.1 & §3.2:
// endpoint.json validity, split consumer/provider endpoints, directory mode 0700
// owned by current UID, endpoint.json mode 0600, and socket mode 0600.
func TestLive_Sec3_EndpointDiscovery_And_Permissions(t *testing.T) {
	cfg := requireLiveBroker(t)

	if cfg.ConsumerSock != "" && cfg.ProviderSock != "" && cfg.ConsumerSock == cfg.ProviderSock {
		t.Fatalf("consumer and provider endpoints MUST be separate sockets, both are %q", cfg.ConsumerSock)
	}

	uid := uint32(os.Getuid())

	if cfg.HomeDir != "" {
		info, err := os.Stat(cfg.HomeDir)
		if err != nil {
			t.Fatalf("stat home dir %s: %v", cfg.HomeDir, err)
		}
		if perm := info.Mode().Perm(); perm != 0700 {
			t.Errorf("runtime dir %s mode is %#o, MUST be 0700 (RFC-DRAFT §3.2)", cfg.HomeDir, perm)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uid {
			t.Errorf("runtime dir %s owner UID %d != current UID %d", cfg.HomeDir, st.Uid, uid)
		}
	}

	if cfg.EndpointFile != "" {
		info, err := os.Stat(cfg.EndpointFile)
		if err != nil {
			t.Fatalf("stat endpoint.json %s: %v", cfg.EndpointFile, err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Errorf("endpoint.json %s mode is %#o, MUST be 0600 (RFC-DRAFT §3.2)", cfg.EndpointFile, perm)
		}
		data, err := os.ReadFile(cfg.EndpointFile)
		if err != nil {
			t.Fatalf("read endpoint.json: %v", err)
		}
		trimmed := bytes.TrimSpace(data)
		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			t.Fatalf("parse endpoint.json: %v", err)
		}
		if err := ValidateEndpointObject(obj); err != nil {
			t.Fatalf("endpoint.json violates §3.2 schema: %v", err)
		}
	}

	for _, sock := range []struct {
		label string
		path  string
	}{
		{"consumer", cfg.ConsumerSock},
		{"provider", cfg.ProviderSock},
	} {
		if sock.path == "" {
			continue
		}
		info, err := os.Stat(sock.path)
		if err != nil {
			t.Fatalf("stat %s socket %s: %v", sock.label, sock.path, err)
		}
		if info.Mode()&os.ModeSocket == 0 {
			t.Errorf("%s endpoint %s is not a Unix domain socket (mode=%v)", sock.label, sock.path, info.Mode())
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Errorf("%s socket %s mode is %#o, MUST be 0600 (RFC-DRAFT §3.1)", sock.label, sock.path, perm)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uid {
			t.Errorf("%s socket %s owner UID %d != current UID %d", sock.label, sock.path, st.Uid, uid)
		}
	}
}

// TestLive_Sec3_Framing_MalformedClosesConnection verifies RFC-DRAFT §3.5 & §9.4:
// raw CR, empty line, raw control octets, invalid UTF-8, malformed JSON, non-object JSON,
// duplicate object keys, and unpaired UTF-16 surrogates MUST close the connection immediately.
func TestLive_Sec3_Framing_MalformedClosesConnection(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock := requireConsumerSock(t, cfg)

	validHelloPrefix := `{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"org.x.a","name":"A"}}`

	cases := []struct {
		name    string
		payload []byte
	}{
		{"raw_cr_crlf", []byte(validHelloPrefix + "\r\n")},
		{"raw_cr_embedded", []byte("{\"id\":1,\"op\":\"hello\",\r\"major\":0,\"minor\":1,\"application\":{\"id\":\"a\",\"name\":\"a\"}}\n")},
		{"empty_line_bare_lf", []byte("\n")},
		{"raw_nul_byte", []byte("{\"id\":1,\"op\":\"hello\x00\"}\n")},
		{"raw_ctrl_0x01", []byte("{\"id\":1,\"op\":\"hello\x01\"}\n")},
		{"invalid_utf8", []byte{0x7b, 0x22, 0x69, 0x64, 0x22, 0x3a, 0x31, 0x2c, 0x22, 0x6f, 0x70, 0x22, 0x3a, 0x22, 0xff, 0xfe, 0x22, 0x7d, '\n'}},
		{"malformed_json", []byte("{not valid json}\n")},
		{"json_array_root", []byte("[1,2,3]\n")},
		{"json_string_root", []byte("\"hello\"\n")},
		{"json_number_root", []byte("42\n")},
		{"trailing_tokens_same_line", []byte(validHelloPrefix + "{}\n")},
		{"duplicate_top_level_key", []byte(`{"id":1,"id":2,"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"a"}}` + "\n")},
		{"duplicate_escaped_key", []byte(`{"id":1,"\u0069d":2,"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"a"}}` + "\n")},
		{"duplicate_nested_key", []byte(`{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"a","id":"b","name":"a"}}` + "\n")},
		{"unpaired_high_surrogate", []byte(`{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"\uD800"}}` + "\n")},
		{"unpaired_low_surrogate", []byte(`{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"\uDC00"}}` + "\n")},
		{"high_surrogate_non_low", []byte(`{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"\uD800\u0041"}}` + "\n")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := dialDirect(t, consSock)
			if err := c.WriteRaw(tc.payload, 2*time.Second); err != nil {
				t.Fatalf("write raw payload: %v", err)
			}
			code, err := c.WaitClosed(2 * time.Second)
			if err != nil {
				t.Fatalf("Broker failed to close connection on framing violation %q: %v", tc.name, err)
			}
			if code != "" && code != "protocol_error" {
				t.Fatalf("unexpected disconnected code %q (expected protocol_error or bare EOF)", code)
			}
		})
	}

	// §8.3 & §9.4: Broker MUST enforce MAX_JSON_DEPTH (32 nested JSON containers).
	t.Run("exact_max_json_depth_32_objects_accepted", func(t *testing.T) {
		c := dialDirect(t, consSock)
		ok32 := `{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"org.conformance.d32","name":"D32"},"x_deep":` +
			strings.Repeat(`{"a":`, MaxJSONDepth-1) + `1` + strings.Repeat(`}`, MaxJSONDepth-1) + "}\n"
		if err := c.WriteRaw([]byte(ok32), 2*time.Second); err != nil {
			t.Fatalf("write depth 32 objects: %v", err)
		}
		reply, _, err := c.ReadReply(1, 3*time.Second)
		if err != nil {
			t.Fatalf("expected depth %d objects accepted, got error: %v", MaxJSONDepth, err)
		}
		expectOK(t, reply)
	})

	t.Run("exact_max_json_depth_32_arrays_accepted", func(t *testing.T) {
		c := dialDirect(t, consSock)
		ok32 := `{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"org.conformance.d32a","name":"D32A"},"x_deep":` +
			strings.Repeat(`[`, MaxJSONDepth-1) + `1` + strings.Repeat(`]`, MaxJSONDepth-1) + "}\n"
		if err := c.WriteRaw([]byte(ok32), 2*time.Second); err != nil {
			t.Fatalf("write depth 32 arrays: %v", err)
		}
		reply, _, err := c.ReadReply(1, 3*time.Second)
		if err != nil {
			t.Fatalf("expected depth %d arrays accepted, got error: %v", MaxJSONDepth, err)
		}
		expectOK(t, reply)
	})

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{
			"depth_33_objects_closes",
			`{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"a"},"x_deep":` +
				strings.Repeat(`{"a":`, MaxJSONDepth) + `1` + strings.Repeat(`}`, MaxJSONDepth) + "}\n",
		},
		{
			"depth_33_arrays_closes",
			`{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"a"},"x_deep":` +
				strings.Repeat(`[`, MaxJSONDepth) + `1` + strings.Repeat(`]`, MaxJSONDepth) + "}\n",
		},
		{
			"excessive_json_nesting_depth_512",
			`{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"a"},"x_deep":` +
				strings.Repeat(`{"a":`, 512) + `1` + strings.Repeat(`}`, 512) + "}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dialDirect(t, consSock)
			_ = c.WriteRaw([]byte(tc.payload), 2*time.Second)
			code, err := c.WaitClosed(2 * time.Second)
			if err != nil {
				t.Fatalf("Broker failed to close connection on %s: %v", tc.name, err)
			}
			if code != "" && code != "protocol_error" {
				t.Fatalf("unexpected disconnected code %q", code)
			}
		})
	}

	// Verify Broker is still alive and healthy after adversarial nesting.
	probe := dialDirect(t, consSock)
	helloConsumer(t, probe, "org.conformance.afterdeep", "After Deep", nil)
}

// TestLive_Sec3_Framing_MaxFrameBytes verifies RFC-DRAFT §3.5 & §8.3 MAX_FRAME_BYTES
// (1048576 octets including LF), enforced BEFORE UTF-8 decoding or JSON parsing.
func TestLive_Sec3_Framing_MaxFrameBytes(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock := requireConsumerSock(t, cfg)

	// Exact MAX_FRAME_BYTES (1048576 including '\n') valid hello frame using ignored unknown field (§4.2).
	t.Run("exact_1048576_bytes_accepted", func(t *testing.T) {
		c := dialDirect(t, consSock)
		prefix := `{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"org.conformance.maxframe","name":"MaxFrame"},"x_pad":"`
		suffix := "\"}\n"
		padLen := MaxFrameBytes - len(prefix) - len(suffix)
		frame := make([]byte, 0, MaxFrameBytes)
		frame = append(frame, prefix...)
		frame = append(frame, bytes.Repeat([]byte("a"), padLen)...)
		frame = append(frame, suffix...)
		if len(frame) != MaxFrameBytes {
			t.Fatalf("internal error: frame len=%d", len(frame))
		}
		if err := c.WriteRaw(frame, 5*time.Second); err != nil {
			t.Fatalf("write exact MAX_FRAME_BYTES frame: %v", err)
		}
		reply, _, err := c.ReadReply(1, 5*time.Second)
		if err != nil {
			t.Fatalf("expected valid reply for exact MAX_FRAME_BYTES frame, got error: %v", err)
		}
		expectOK(t, reply)
	})

	// MAX_FRAME_BYTES + 1 (1048577 including '\n') MUST close connection.
	t.Run("1048577_bytes_closes_connection", func(t *testing.T) {
		c := dialDirect(t, consSock)
		prefix := `{"id":1,"op":"hello","major":0,"minor":1,"application":{"id":"org.conformance.over","name":"Over"},"x_pad":"`
		suffix := "\"}\n"
		padLen := (MaxFrameBytes + 1) - len(prefix) - len(suffix)
		frame := make([]byte, 0, MaxFrameBytes+1)
		frame = append(frame, prefix...)
		frame = append(frame, bytes.Repeat([]byte("a"), padLen)...)
		frame = append(frame, suffix...)
		_ = c.WriteRaw(frame, 5*time.Second)
		code, err := c.WaitClosed(3 * time.Second)
		if err != nil {
			t.Fatalf("Broker did not close connection on MAX_FRAME_BYTES+1 frame: %v", err)
		}
		if code != "" && code != "protocol_error" {
			t.Fatalf("unexpected disconnected code %q", code)
		}
	})

	// Unterminated stream > MAX_FRAME_BYTES without '\n' MUST close without waiting indefinitely.
	t.Run("unterminated_over_limit_closes_without_lf", func(t *testing.T) {
		c := dialDirect(t, consSock)
		chunk := bytes.Repeat([]byte("a"), 65536)
		// Send 17 * 64 KiB = 1,114,112 bytes (> 1 MiB) with NO '\n'.
		for i := 0; i < 17; i++ {
			if err := c.WriteRaw(chunk, 2*time.Second); err != nil {
				break // Broker already closed mid-write.
			}
		}
		code, err := c.WaitClosed(3 * time.Second)
		if err != nil {
			t.Fatalf("Broker did not close connection on >1 MiB unterminated stream: %v", err)
		}
		if code != "" && code != "protocol_error" {
			t.Fatalf("unexpected disconnected code %q", code)
		}
	})

	// Invalid UTF-8 bytes exceeding MAX_FRAME_BYTES before LF MUST close cleanly.
	t.Run("over_limit_invalid_utf8_closes", func(t *testing.T) {
		c := dialDirect(t, consSock)
		bad := append(bytes.Repeat([]byte{0xFF}, MaxFrameBytes+16), '\n')
		_ = c.WriteRaw(bad, 5*time.Second)
		if _, err := c.WaitClosed(3 * time.Second); err != nil {
			t.Fatalf("Broker did not close on over-limit invalid UTF-8 frame: %v", err)
		}
	})
}

// TestLive_Sec3_Envelope_MutualExclusivity_And_IDBounds verifies RFC-DRAFT §3.5:
// any peer-sent frame lacking a UInt32 id or String op, or including response/event
// envelope keys (ok, error, event), is a protocol error and closes the connection
// immediately (optionally preceded by disconnected(code: "protocol_error")).
func TestLive_Sec3_Envelope_MutualExclusivity_And_IDBounds(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock := requireConsumerSock(t, cfg)

	preHelloCases := []struct {
		name string
		raw  string
	}{
		{"missing_id", `{"op":"hello","major":0,"minor":1,"application":{"id":"a","name":"A"}}`},
		{"op_and_ok", `{"id":1,"op":"hello","ok":{}}`},
	}
	for _, tc := range preHelloCases {
		t.Run("pre_hello/"+tc.name, func(t *testing.T) {
			c := dialDirect(t, consSock)
			if err := c.WriteLine([]byte(tc.raw), 2*time.Second); err != nil {
				t.Fatalf("write: %v", err)
			}
			code, err := c.WaitClosed(2 * time.Second)
			if err != nil {
				t.Fatalf("expected Broker to close connection on pre-hello %s: %v", tc.name, err)
			}
			if code != "" && code != "protocol_error" {
				t.Fatalf("expected disconnected code protocol_error or bare EOF on %s, got %q", tc.name, code)
			}
		})
	}

	mustCloseCases := []struct {
		name string
		raw  string
	}{
		{"missing_id", `{"op":"query_active"}`},
		{"negative_id", `{"id":-1,"op":"query_active"}`},
		{"id_exceeds_uint32", `{"id":4294967296,"op":"query_active"}`},
		{"float_id", `{"id":1.5,"op":"query_active"}`},
		{"string_id", `{"id":"1","op":"query_active"}`},
		{"null_id", `{"id":null,"op":"query_active"}`},
		{"missing_op", `{"id":99}`},
		{"int_op", `{"id":99,"op":123}`},
		{"null_op", `{"id":99,"op":null}`},
		{"event_from_peer", `{"event":"active_cleared"}`},
		{"ok_from_peer", `{"id":99,"ok":{}}`},
		{"error_from_peer", `{"id":99,"error":{"code":"error","message":"x"}}`},
		{"op_and_ok", `{"id":99,"op":"query_active","ok":{}}`},
		{"op_and_error", `{"id":99,"op":"query_active","error":{"code":"error","message":"x"}}`},
		{"op_and_event", `{"id":99,"op":"query_active","event":"active_cleared"}`},
	}
	for _, tc := range mustCloseCases {
		t.Run("must_close/"+tc.name, func(t *testing.T) {
			c := dialDirect(t, consSock)
			helloConsumer(t, c, "org.conformance.env", "Env", nil)
			if err := c.WriteLine([]byte(tc.raw), 2*time.Second); err != nil {
				t.Fatalf("write: %v", err)
			}
			code, err := c.WaitClosed(2 * time.Second)
			if err != nil {
				t.Fatalf("expected Broker to close connection on %s: %v", tc.name, err)
			}
			if code != "" && code != "protocol_error" {
				t.Fatalf("expected disconnected code protocol_error or bare EOF on %s, got %q", tc.name, code)
			}
		})
	}
}

// TestLive_Sec3_DuplicateInFlightID_And_IDReuseAfterReply verifies RFC-DRAFT §3.5:
// reusing an id AFTER reply completes is allowed, while reusing an id while a reply
// is still in flight is a protocol error and closes the connection.
func TestLive_Sec3_DuplicateInFlightID_And_IDReuseAfterReply(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "DupID Provider", allCoreFeatures())
	// Reuse id=1 after hello completes (send hello with id=1, then unknown op with id=1).
	if err := cons.SendCmdWithID(1, "hello", map[string]any{
		"major": 0, "minor": 1,
		"application": map[string]any{"id": "org.conformance.dupid", "name": "DupID"},
		"features":    allCoreFeatures(),
	}); err != nil {
		t.Fatalf("send hello id=1: %v", err)
	}
	f1, _, err := cons.ReadReply(1, 3*time.Second)
	if err != nil {
		t.Fatalf("read hello reply: %v", err)
	}
	expectOK(t, f1)

	// Reusing id=1 AFTER reply completed MUST work (returns unsupported_operation, stays open).
	if err := cons.SendCmdWithID(1, "x_noop_probe", nil); err != nil {
		t.Fatalf("send reused id=1: %v", err)
	}
	f2, _, err := cons.ReadReply(1, 3*time.Second)
	if err != nil {
		t.Fatalf("read reused id=1 reply: %v", err)
	}
	expectError(t, f2, "unsupported_operation")

	// Now start an async `start` with id=42 while Provider holds `start_result`.
	cfg.FocusSet(t, consProc.PID, "app-dupid")
	if err := cons.SendCmdWithID(42, "start", nil); err != nil {
		t.Fatalf("send start id=42: %v", err)
	}
	// Wait until Provider receives start_session so we know id=42 is definitely in flight.
	_, _ = waitForEvent(t, prov, "start_session", 3*time.Second)

	// Send a second command reusing in-flight id=42 -> Broker MUST close connection.
	if err := cons.SendCmdWithID(42, "query_active", nil); err != nil {
		t.Fatalf("send duplicate in-flight id=42: %v", err)
	}
	code, err := cons.WaitClosed(2 * time.Second)
	if err != nil {
		t.Fatalf("Broker failed to close connection on duplicate in-flight id=42: %v", err)
	}
	if code != "" && code != "protocol_error" {
		t.Fatalf("expected disconnected code protocol_error or bare EOF, got %q", code)
	}
	// Provider should observe ended(consumer_disconnected) for the Starting session (§5.2).
	ended, _ := waitForEvent(t, prov, "ended", 3*time.Second)
	if err := ValidateEndedEvent(ended.Obj); err != nil {
		t.Fatalf("invalid ended event: %v", err)
	}
	if ended.Obj["code"] != "consumer_disconnected" {
		t.Fatalf("expected ended(consumer_disconnected), got %v", ended.Obj["code"])
	}
}

// TestLive_Sec3_AsyncOutOfOrderReplies verifies RFC-DRAFT §3.5: while async `start`
// waits on the Provider, pipelined commands on the same connection may complete out
// of order and correlate by `id`.
func TestLive_Sec3_AsyncOutOfOrderReplies(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "OOO Provider", allCoreFeatures())
	helloConsumer(t, cons, "org.conformance.ooo", "OOO App", allCoreFeatures())
	cfg.FocusSet(t, consProc.PID, "app-ooo")

	// Pipeline id=10 (start, waits on Provider) followed immediately by id=11 (cancel unknown).
	if err := cons.SendCmdWithID(10, "start", nil); err != nil {
		t.Fatalf("send start: %v", err)
	}
	if err := cons.SendCmdWithID(11, "cancel", map[string]any{"session": "nonexistent-session-id"}); err != nil {
		t.Fatalf("send pipelined cancel: %v", err)
	}

	startEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
	sessID := startEv.Obj["session"].(string)

	// Reply to id=11 MUST arrive before Provider has even sent start_result for id=10.
	firstReply, err := cons.ReadFrame(2 * time.Second)
	if err != nil {
		t.Fatalf("expected pipelined id=11 reply before start_result: %v", err)
	}
	if firstReply.ID != 11 {
		t.Fatalf("expected out-of-order reply id=11 first, got id=%d raw=%s", firstReply.ID, string(firstReply.Raw))
	}
	expectError(t, firstReply, "unknown_session")

	// Now let Provider accept start_session -> id=10 completes.
	mustCallOK(t, prov, "start_result", map[string]any{"session": sessID, "accepted": true})
	secondReply, _, err := cons.ReadReply(10, 3*time.Second)
	if err != nil {
		t.Fatalf("read start reply id=10: %v", err)
	}
	expectOK(t, secondReply)

	// Also verify out-of-order reply while async `end` waits for Provider resolve_end (§3.5).
	if err := cons.SendCmdWithID(20, "end", map[string]any{"session": sessID}); err != nil {
		t.Fatalf("send end id=20: %v", err)
	}
	if err := cons.SendCmdWithID(21, "cancel", map[string]any{"session": "nonexistent-session-id"}); err != nil {
		t.Fatalf("send pipelined cancel id=21: %v", err)
	}
	endReq, _ := waitForEvent(t, prov, "end_requested", 3*time.Second)
	oooReply, err := cons.ReadFrame(2 * time.Second)
	if err != nil {
		t.Fatalf("expected pipelined id=21 reply before resolve_end: %v", err)
	}
	if oooReply.ID != 21 {
		t.Fatalf("expected out-of-order reply id=21 first, got id=%d raw=%s", oooReply.ID, string(oooReply.Raw))
	}
	expectError(t, oooReply, "unknown_session")

	mustCallOK(t, prov, "resolve_end", map[string]any{
		"session":    sessID,
		"request_id": endReq.Obj["request_id"],
		"accepted":   true,
	})
	endReply, _, err := cons.ReadReply(20, 3*time.Second)
	if err != nil {
		t.Fatalf("read end reply id=20: %v", err)
	}
	if expectOK(t, endReply)["accepted"] != true {
		t.Fatalf("expected accepted:true for end id=20, got %s", string(endReply.Raw))
	}
}

// TestLive_Sec3_ResponseBeforeCausedEvent_Ordering verifies RFC-DRAFT §3.5:
// the response to any state-mutating request MUST be enqueued before events caused
// by that request on the same connection.
func TestLive_Sec3_ResponseBeforeCausedEvent_Ordering(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("provider_begin_ok_before_target_updated", func(t *testing.T) {
		cfg.FocusClear(t)
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "Order Prov", allCoreFeatures())

		beginID, err := prov.SendCmd("begin", nil)
		if err != nil {
			t.Fatalf("send begin: %v", err)
		}
		first, err := prov.ReadFrame(3 * time.Second)
		if err != nil {
			t.Fatalf("read first frame after begin: %v", err)
		}
		if first.Kind != EnvelopeOK || first.ID != beginID {
			t.Fatalf("expected begin ok reply BEFORE target_updated event, got: %s", string(first.Raw))
		}
		sessID, _ := first.OK["session"].(string)

		second := readNextEvent(t, prov, 3*time.Second)
		if second.Event != "target_updated" || second.Obj["session"] != sessID || second.Obj["captured"] != false {
			t.Fatalf("expected immediate target_updated(captured:false) after begin reply, got: %s", string(second.Raw))
		}
		if err := ValidateTargetBinding(second.Obj); err != nil {
			t.Fatalf("invalid target_updated: %v", err)
		}
	})

	t.Run("consumer_accept_ok_before_buffered_transcript", func(t *testing.T) {
		provProc := StartPeerProc(t, provSock)
		consProc := StartPeerProc(t, consSock)
		prov := provProc.Dial(t)
		cons := consProc.Dial(t)

		helloProvider(t, prov, "Order Prov 2", allCoreFeatures())
		helloConsumer(t, cons, "org.conformance.order", "Order App", allCoreFeatures())
		cfg.FocusSet(t, consProc.PID, "app-order")

		beginOK, _ := mustCallOK(t, prov, "begin", nil)
		sessID := beginOK["session"].(string)
		offerEv, _ := waitForEvent(t, cons, "offer", 3*time.Second)
		if offerEv.Obj["session"] != sessID {
			t.Fatalf("offer session mismatch: %v vs %s", offerEv.Obj["session"], sessID)
		}

		// Provider completes before Consumer accepts -> transcript buffered in Delivering.
		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Fast dictation"},
		})

		acceptID, err := cons.SendCmd("accept", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send accept: %v", err)
		}
		// Exact first frame MUST be ok: SessionSnapshot, BEFORE event: transcript!
		first, err := cons.ReadFrame(3 * time.Second)
		if err != nil {
			t.Fatalf("read first frame after accept: %v", err)
		}
		if first.Kind != EnvelopeOK || first.ID != acceptID {
			t.Fatalf("expected accept ok reply BEFORE buffered transcript event, got: %s", string(first.Raw))
		}
		second := readNextEvent(t, cons, 3*time.Second)
		if second.Event != "transcript" || second.Obj["session"] != sessID {
			t.Fatalf("expected immediate transcript event after accept reply, got: %s", string(second.Raw))
		}
	})
}

// TestLive_Sec3_SlowConsumer_BoundedQueue_Disconnect verifies RFC-DRAFT §3.5:
// control and lifecycle events are never dropped; if a peer stops draining its socket,
// the Broker bounds its outbound queue and disconnects the slow peer (optionally sending
// disconnected(slow_consumer)) without stalling the Provider.
func TestLive_Sec3_SlowConsumer_BoundedQueue_Disconnect(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "SlowTest Prov", allCoreFeatures())
	helloConsumer(t, cons, "org.conformance.slow", "Slow Consumer", allCoreFeatures())

	sessID, _, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-slow", nil)

	// Consumer now deliberately stops reading while Provider floods non-droppable `status` events.
	msg240 := strings.Repeat("x", 240)
	disconnected := false
	for i := 0; i < 12000; i++ {
		f, evs, err := prov.Call("status", map[string]any{
			"session": sessID,
			"status": map[string]any{
				"phase":   "capturing",
				"state":   "ok",
				"message": fmt.Sprintf("%05d %s", i, msg240),
			},
		}, 3*time.Second)
		if err != nil {
			t.Fatalf("Provider stalled or failed at iteration %d while Consumer stopped reading: %v", i, err)
		}
		for _, ev := range evs {
			if ev.Event == "ended" && ev.Obj["session"] == sessID && ev.Obj["code"] == "consumer_disconnected" {
				disconnected = true
			}
		}
		if f.Kind == EnvelopeError && f.Err.Code == "unknown_session" {
			disconnected = true
		}
		if disconnected {
			break
		}
	}

	if !disconnected {
		// Check if ended(consumer_disconnected) arrived just after the final status call.
		f, err := prov.ReadFrame(2 * time.Second)
		if err == nil && f.Kind == EnvelopeEvent && f.Event == "ended" && f.Obj["code"] == "consumer_disconnected" {
			disconnected = true
		}
	}
	if !disconnected {
		t.Fatalf("Broker did not disconnect a stalled Consumer after 12000 non-droppable status events (~3 MB)")
	}

	// Drain Consumer until EOF to verify it was indeed closed (and optional disconnected code was slow_consumer).
	var sawSlowCode string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f, err := cons.ReadFrame(time.Until(deadline))
		if err != nil {
			if isConnClosedErr(err) {
				break
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("slow Consumer socket did not close after Provider observed consumer_disconnected")
			}
			break
		}
		if f.Kind == EnvelopeEvent && f.Event == "disconnected" {
			sawSlowCode, _ = f.Obj["code"].(string)
		}
	}
	if sawSlowCode != "" && sawSlowCode != "slow_consumer" {
		t.Fatalf("expected disconnected code slow_consumer (or bare EOF), got %q", sawSlowCode)
	}
}

// TestLive_Sec3_GracefulShutdown_Disconnected verifies RFC-DRAFT §3.5 & §8.2:
// during graceful shutdown the Broker emits disconnected(code: "broker_shutdown")
// and closes the stream cleanly. Requires -ddp.broker-cmd supporting graceful_shutdown.
func TestLive_Sec3_GracefulShutdown_Disconnected(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock := requireConsumerSock(t, cfg)

	c := dialDirect(t, consSock)
	helloConsumer(t, c, "org.conformance.shutdown", "Shutdown Listener", nil)

	cfg.BrokerAction(t, "graceful_shutdown")

	code, err := c.WaitClosed(5 * time.Second)
	if err != nil {
		t.Fatalf("connection did not close on graceful_shutdown: %v", err)
	}
	if code != "broker_shutdown" {
		t.Fatalf("expected disconnected(code: broker_shutdown) on graceful shutdown, got %q", code)
	}
}
