package ddpconformance

import (
	"testing"
	"time"
)

// TestLive_Sec4_PreHello_NotAuthorized_And_Recovery verifies RFC-DRAFT §4.1:
// any non-hello command before a successful hello fails with not_authorized,
// leaving the connection open so a subsequent valid hello succeeds.
func TestLive_Sec4_PreHello_NotAuthorized_And_Recovery(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("consumer", func(t *testing.T) {
		c := dialDirect(t, consSock)
		mustCallError(t, c, "query_active", nil, "not_authorized")
		mustCallError(t, c, "start", nil, "not_authorized")
		// Even an unknown op before hello MUST return not_authorized (§4.1 vs §4.2 rule 3).
		mustCallError(t, c, "org.conformance.unknown_pre_hello", nil, "not_authorized")
		// Connection remains open: valid hello now succeeds.
		helloConsumer(t, c, "org.conformance.prehello", "PreHello", nil)
	})

	t.Run("provider", func(t *testing.T) {
		p := dialDirect(t, provSock)
		mustCallError(t, p, "begin", nil, "not_authorized")
		mustCallError(t, p, "org.conformance.unknown_pre_hello", nil, "not_authorized")
		helloProvider(t, p, "PreHello Prov", nil)
	})
}

// TestLive_Sec4_DuplicateHello_InvalidState verifies RFC-DRAFT §4.1:
// a second hello after handshake succeeds fails with invalid_state BEFORE inspecting
// its payload (including unsupported major) and keeps the connection open.
func TestLive_Sec4_DuplicateHello_InvalidState(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("consumer", func(t *testing.T) {
		c := dialDirect(t, consSock)
		helloConsumer(t, c, "org.conformance.duphello", "DupHello", nil)
		mustCallError(t, c, "hello", map[string]any{
			"major": 0, "minor": 1,
			"application": map[string]any{"id": "org.conformance.duphello", "name": "DupHello"},
		}, "invalid_state")
		// Even with unsupported major or missing payload, duplicate hello MUST fail invalid_state
		// before inspecting major and keep the connection open (§4.1).
		mustCallError(t, c, "hello", map[string]any{"major": 1, "minor": 0}, "invalid_state")
		mustCallError(t, c, "hello", map[string]any{"major": 2, "minor": 0}, "invalid_state")
		mustCallError(t, c, "hello", map[string]any{}, "invalid_state")
		// Connection stays open.
		mustCallError(t, c, "org.conformance.ping", nil, "unsupported_operation")
	})

	t.Run("provider", func(t *testing.T) {
		p := dialDirect(t, provSock)
		helloProvider(t, p, "DupHello Prov", nil)
		mustCallError(t, p, "hello", map[string]any{
			"major": 0, "minor": 1, "name": "DupHello Prov",
		}, "invalid_state")
		mustCallError(t, p, "hello", map[string]any{"major": 1, "minor": 0}, "invalid_state")
		mustCallError(t, p, "hello", map[string]any{"major": 2, "minor": 0}, "invalid_state")
		mustCallError(t, p, "hello", map[string]any{}, "invalid_state")
		mustCallError(t, p, "org.conformance.ping", nil, "unsupported_operation")
	})
}

// TestLive_Sec4_HelloTimeout_ClosesConnection verifies RFC-DRAFT §4.1 & §8.3:
// failing to complete hello within HELLO_TIMEOUT (5 s) causes the Broker to close the connection.
func TestLive_Sec4_HelloTimeout_ClosesConnection(t *testing.T) {
	cfg := requireLiveBroker(t)
	skipIfShortTimeout(t, "HELLO_TIMEOUT (5 s)")
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("silent_consumer", func(t *testing.T) {
		c := dialDirect(t, consSock)
		start := time.Now()
		if _, err := c.WaitClosed(HelloTimeout + 3*time.Second); err != nil {
			t.Fatalf("silent Consumer not closed after HELLO_TIMEOUT: %v", err)
		}
		if elapsed := time.Since(start); elapsed < 3500*time.Millisecond {
			t.Fatalf("closed too early (%v) before HELLO_TIMEOUT (5 s)", elapsed)
		}
	})

	t.Run("invalid_argument_retry_still_subject_to_hello_timeout", func(t *testing.T) {
		p := dialDirect(t, provSock)
		mustCallError(t, p, "hello", map[string]any{"major": 0, "minor": 1, "name": ""}, "invalid_argument")
		if _, err := p.WaitClosed(HelloTimeout + 3*time.Second); err != nil {
			t.Fatalf("Provider after invalid hello not closed when HELLO_TIMEOUT elapsed: %v", err)
		}
	})
}

// TestLive_Sec4_UnsupportedVersion_BeforeSchemaCheck verifies RFC-DRAFT §4.1:
// before applying the 0.1 schema to an initial hello, the Broker MUST inspect hello.major:
// - missing or non-UInt32 major replies invalid_argument and keeps the connection open for retry;
// - UInt32 major != 0 replies unsupported_version (even if 0.1 fields are absent) and closes.
func TestLive_Sec4_UnsupportedVersion_BeforeSchemaCheck(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("consumer_major_1_without_0_1_fields", func(t *testing.T) {
		c := dialDirect(t, consSock)
		mustCallError(t, c, "hello", map[string]any{"major": 1, "minor": 0}, "unsupported_version")
		if _, err := c.WaitClosed(2 * time.Second); err != nil {
			t.Fatalf("Broker did not close connection after major=1 unsupported_version: %v", err)
		}
	})

	t.Run("consumer_major_1_with_0_1_fields", func(t *testing.T) {
		c := dialDirect(t, consSock)
		mustCallError(t, c, "hello", map[string]any{
			"major": 1, "minor": 0,
			"application": map[string]any{"id": "org.x.a", "name": "A"},
		}, "unsupported_version")
		if _, err := c.WaitClosed(2 * time.Second); err != nil {
			t.Fatalf("Broker did not close connection after major=1 unsupported_version: %v", err)
		}
	})

	t.Run("consumer_major_2_without_0_1_fields", func(t *testing.T) {
		c := dialDirect(t, consSock)
		mustCallError(t, c, "hello", map[string]any{"major": 2, "minor": 0}, "unsupported_version")
		if _, err := c.WaitClosed(2 * time.Second); err != nil {
			t.Fatalf("Broker did not close connection after major=2 unsupported_version: %v", err)
		}
	})

	t.Run("provider_major_1_without_0_1_name", func(t *testing.T) {
		p := dialDirect(t, provSock)
		mustCallError(t, p, "hello", map[string]any{"major": 1, "minor": 0}, "unsupported_version")
		if _, err := p.WaitClosed(2 * time.Second); err != nil {
			t.Fatalf("Broker did not close provider connection after major=1 unsupported_version: %v", err)
		}
	})

	t.Run("provider_major_2_without_0_1_name", func(t *testing.T) {
		p := dialDirect(t, provSock)
		mustCallError(t, p, "hello", map[string]any{"major": 2, "minor": 5}, "unsupported_version")
		if _, err := p.WaitClosed(2 * time.Second); err != nil {
			t.Fatalf("Broker did not close provider connection after major=2 unsupported_version: %v", err)
		}
	})

	t.Run("consumer_missing_or_non_uint32_major_invalid_argument_and_retry", func(t *testing.T) {
		c := dialDirect(t, consSock)
		badMajors := []map[string]any{
			{"minor": 1, "application": map[string]any{"id": "org.x.a", "name": "A"}},
			{"major": nil, "minor": 1, "application": map[string]any{"id": "org.x.a", "name": "A"}},
			{"major": "0", "minor": 1, "application": map[string]any{"id": "org.x.a", "name": "A"}},
			{"major": -1, "minor": 1, "application": map[string]any{"id": "org.x.a", "name": "A"}},
			{"major": 0.5, "minor": 1, "application": map[string]any{"id": "org.x.a", "name": "A"}},
			{"major": uint64(4294967296), "minor": 1, "application": map[string]any{"id": "org.x.a", "name": "A"}},
			{"major": true, "minor": 1, "application": map[string]any{"id": "org.x.a", "name": "A"}},
		}
		for _, fields := range badMajors {
			mustCallError(t, c, "hello", fields, "invalid_argument")
		}
		// Connection MUST remain open so a valid 0.1 hello succeeds.
		helloConsumer(t, c, "org.conformance.retry", "Retry App", nil)
	})

	t.Run("provider_missing_or_non_uint32_major_invalid_argument_and_retry", func(t *testing.T) {
		p := dialDirect(t, provSock)
		badMajors := []map[string]any{
			{"minor": 1, "name": "Retry Prov"},
			{"major": nil, "minor": 1, "name": "Retry Prov"},
			{"major": "0", "minor": 1, "name": "Retry Prov"},
			{"major": -1, "minor": 1, "name": "Retry Prov"},
			{"major": 0.5, "minor": 1, "name": "Retry Prov"},
			{"major": uint64(4294967296), "minor": 1, "name": "Retry Prov"},
		}
		for _, fields := range badMajors {
			mustCallError(t, p, "hello", fields, "invalid_argument")
		}
		helloProvider(t, p, "Retry Prov", nil)
	})
}

// TestLive_Sec4_MinorVersionNegotiation verifies RFC-DRAFT §4.1:
// effective_minor = min(broker_minor, peer_minor) within major == 0.
func TestLive_Sec4_MinorVersionNegotiation(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock := requireConsumerSock(t, cfg)

	c0 := dialDirect(t, consSock)
	ok0, _ := mustCallOK(t, c0, "hello", map[string]any{
		"major": 0, "minor": 0,
		"application": map[string]any{"id": "org.conformance.m0", "name": "M0"},
	})
	minor0, _, err := ValidateHelloReply(ok0)
	if err != nil {
		t.Fatalf("invalid HelloReply: %v", err)
	}
	if minor0 != 0 {
		t.Fatalf("peer minor=0 MUST negotiate effective_minor=0, got %d", minor0)
	}

	c1 := dialDirect(t, consSock)
	ok1, _ := mustCallOK(t, c1, "hello", map[string]any{
		"major": 0, "minor": 1,
		"application": map[string]any{"id": "org.conformance.m1", "name": "M1"},
	})
	minor1, _, err := ValidateHelloReply(ok1)
	if err != nil {
		t.Fatalf("invalid HelloReply: %v", err)
	}
	if minor1 > 1 {
		t.Fatalf("peer minor=1 MUST negotiate effective_minor <= 1, got %d", minor1)
	}

	c99 := dialDirect(t, consSock)
	ok99, _ := mustCallOK(t, c99, "hello", map[string]any{
		"major": 0, "minor": 99,
		"application": map[string]any{"id": "org.conformance.m99", "name": "M99"},
	})
	minor99, _, err := ValidateHelloReply(ok99)
	if err != nil {
		t.Fatalf("invalid HelloReply: %v", err)
	}
	if minor99 < 1 || minor99 > 99 {
		t.Fatalf("peer minor=99 MUST negotiate effective_minor in 1..=99, got %d", minor99)
	}
	if want1 := min(minor99, uint32(1)); minor1 != want1 {
		t.Fatalf("peer minor=1 effective_minor=%d, want min(broker_minor=%d, 1)=%d", minor1, minor99, want1)
	}
	if cfg.HasBrokerMinor {
		if want99 := min(cfg.BrokerMinor, uint32(99)); minor99 != want99 {
			t.Fatalf("peer minor=99 effective_minor=%d != min(endpoint.json minor=%d, 99)=%d", minor99, cfg.BrokerMinor, want99)
		}
		if want1 := min(cfg.BrokerMinor, uint32(1)); minor1 != want1 {
			t.Fatalf("peer minor=1 effective_minor=%d != min(endpoint.json minor=%d, 1)=%d", minor1, cfg.BrokerMinor, want1)
		}
	}
}

// TestLive_Sec4_ForwardCompat_UnknownProps_OpenEnums_UnknownOp verifies RFC-DRAFT §4.2:
// (1) unknown properties ignored on every JSON object,
// (2) open enumerations accept unknown OpenCode values,
// (3) unknown op after hello returns unsupported_operation and leaves connection open.
func TestLive_Sec4_ForwardCompat_UnknownProps_OpenEnums_UnknownOp(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	// Rule 1: unknown properties on Provider and Consumer hello & nested ApplicationInfo.
	okP, _ := mustCallOK(t, prov, "hello", map[string]any{
		"major": 0, "minor": 1, "name": "FC Provider",
		"features":      allCoreFeatures(),
		"future_prop_1": map[string]any{"nested": true},
	})
	_, provFeats, err := ValidateHelloReply(okP)
	if err != nil {
		t.Fatalf("provider HelloReply: %v", err)
	}

	okC, _ := mustCallOK(t, cons, "hello", map[string]any{
		"major": 0, "minor": 1,
		"application": map[string]any{
			"id":            "org.conformance.fc",
			"name":          "FC App",
			"future_app_v2": 12345,
		},
		"features":      allCoreFeatures(),
		"future_prop_2": []any{"a", "b"},
	})
	_, consFeats, err := ValidateHelloReply(okC)
	if err != nil {
		t.Fatalf("consumer HelloReply: %v", err)
	}

	// Rule 3: unknown op after hello -> unsupported_operation, connection stays open.
	mustCallError(t, cons, "org.conformance.future_consumer_op", map[string]any{"x": 1}, "unsupported_operation")
	mustCallError(t, prov, "org.conformance.future_provider_op", map[string]any{"y": 2}, "unsupported_operation")

	// Start session with unknown properties and (when negotiated) unknown open-enum field_kind.
	cfg.FocusSet(t, consProc.PID, "app-fc")
	startFields := map[string]any{"future_start_prop": true}
	if HasFeature(consFeats, "context") {
		startFields["context"] = map[string]any{
			"field_kind":         "x_custom_canvas",
			"language":           "x_custom_dsl",
			"before_cursor":      "hello ",
			"items":              []any{map[string]any{"kind": "x_custom_item_kind", "text": "ref", "future_item_prop": 1}},
			"future_context_tag": "ignored",
		}
	}
	startID, err := cons.SendCmd("start", startFields)
	if err != nil {
		t.Fatalf("send start: %v", err)
	}
	startEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
	sessID := startEv.Obj["session"].(string)
	if HasFeature(consFeats, "context") && HasFeature(provFeats, "context") {
		ctxMap, ok := startEv.Obj["context"].(map[string]any)
		items, _ := ctxMap["items"].([]any)
		var item0Kind any
		if len(items) > 0 {
			if m, ok := items[0].(map[string]any); ok {
				item0Kind = m["kind"]
			}
		}
		if !ok || ctxMap["field_kind"] != "x_custom_canvas" || ctxMap["language"] != "x_custom_dsl" || item0Kind != "x_custom_item_kind" {
			t.Fatalf("expected unknown open-enum field_kind/language/item.kind relayed verbatim, got %v", startEv.Obj["context"])
		}
	}

	mustCallOK(t, prov, "start_result", map[string]any{
		"session": sessID, "accepted": true, "future_sr": "ok",
	})
	startReply, _, err := cons.ReadReply(startID, 3*time.Second)
	if err != nil {
		t.Fatalf("read start reply: %v", err)
	}
	expectOK(t, startReply)

	// Rule 2: unknown StatusState and status.code + unknown properties on visualization/live_transcript/status.
	if HasFeature(provFeats, "visualization") {
		mustCallOK(t, prov, "visualization", map[string]any{
			"session": sessID,
			"frame":   map[string]any{"level": 0.5, "future_vis_metric": 99},
		})
	}
	if HasFeature(provFeats, "live_transcript") {
		mustCallOK(t, prov, "live_transcript", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"revision": 1, "stable": "hi", "tentative": "", "future_lt": true},
		})
	}
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessID,
		"status": map[string]any{
			"phase":         "capturing",
			"state":         "x_custom_state",
			"code":          "x_custom_detail",
			"future_status": 42,
		},
	})
	statusEv, _ := waitForEvent(t, cons, "status", 3*time.Second)
	stObj := statusEv.Obj["status"].(map[string]any)
	if stObj["state"] != "x_custom_state" || stObj["code"] != "x_custom_detail" {
		t.Fatalf("expected custom open-enum state/code relayed, got %v", stObj)
	}

	// Rule 2: unknown EndReply.code via resolve_end (when end_intent negotiated).
	if HasFeature(provFeats, "end_intent") && HasFeature(consFeats, "end_intent") {
		endID, err := cons.SendCmd("end", map[string]any{"session": sessID, "future_end": 1})
		if err != nil {
			t.Fatalf("send end: %v", err)
		}
		endReq, _ := waitForEvent(t, prov, "end_requested", 3*time.Second)
		mustCallOK(t, prov, "resolve_end", map[string]any{
			"session":    sessID,
			"request_id": endReq.Obj["request_id"],
			"accepted":   false,
			"code":       "x_custom_reject_reason",
			"future_re":  true,
		})
		endReply, _, err := cons.ReadReply(endID, 3*time.Second)
		if err != nil {
			t.Fatalf("read end reply: %v", err)
		}
		endOK := expectOK(t, endReply)
		if endOK["accepted"] != false || endOK["code"] != "x_custom_reject_reason" {
			t.Fatalf("expected custom EndReply.code relayed, got %v", endOK)
		}
	}

	// Rule 2: unknown EndedEvent.code via cancel.
	mustCallOK(t, cons, "cancel", map[string]any{
		"session": sessID, "code": "x_custom_cancel", "future_cancel": true,
	})
	endedEv, _ := waitForEvent(t, prov, "ended", 3*time.Second)
	if endedEv.Obj["code"] != "x_custom_cancel" {
		t.Fatalf("expected custom cancel code relayed in ended, got %v", endedEv.Obj["code"])
	}
}

// TestLive_Sec4_FeatureIntersection_And_EventSuppression verifies RFC-DRAFT §4.2 rule 4,
// §4.3, and §5.4.6: active session features equal provider_features ∩ consumer_features,
// unimplemented extensions are never advertised, and unnegotiated events are suppressed.
func TestLive_Sec4_FeatureIntersection_And_EventSuppression(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	// Provider supports visualization, live_transcript, context (NO end_intent) + nonexistent ext.
	_, provFeats := helloProvider(t, prov, "Intersect Prov", []string{
		"visualization", "live_transcript", "context", "org.conformance.no_such_ext@1",
	})
	if HasFeature(provFeats, "org.conformance.no_such_ext@1") {
		t.Fatalf("Broker advertised unimplemented extension to Provider")
	}

	// Consumer supports ONLY end_intent and context (NO visualization, NO live_transcript) + nonexistent ext.
	_, consFeats := helloConsumer(t, cons, "org.conformance.intersect", "Intersect App", []string{
		"end_intent", "context", "org.conformance.no_such_ext@1",
	})
	if HasFeature(consFeats, "org.conformance.no_such_ext@1") {
		t.Fatalf("Broker advertised unimplemented extension to Consumer")
	}

	// Compute expected intersection from actually negotiated hello feature sets.
	var wantIntersect []string
	for _, f := range provFeats {
		if HasFeature(consFeats, f) {
			wantIntersect = append(wantIntersect, f)
		}
	}

	sessID, startEv, snap := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-intersect", nil)
	startFeats, _ := extractStringList(startEv.Obj["features"], "start_session.features")
	snapFeats, _ := extractStringList(snap["features"], "SessionSnapshot.features")
	if !SameFeatureSet(startFeats, wantIntersect) {
		t.Fatalf("start_session.features=%v, want intersection %v", startFeats, wantIntersect)
	}
	if !SameFeatureSet(snapFeats, wantIntersect) {
		t.Fatalf("SessionSnapshot.features=%v, want intersection %v", snapFeats, wantIntersect)
	}

	// Provider sends visualization and live_transcript: MUST succeed on Provider (§5.4.6)
	// because both are in provider_features, yet MUST NOT be emitted to Consumer (§4.2 rule 4).
	if HasFeature(provFeats, "visualization") {
		mustCallOK(t, prov, "visualization", map[string]any{
			"session": sessID,
			"frame":   map[string]any{"level": 0.75, "bands": []float64{0.5, 0.5}},
		})
	}
	if HasFeature(provFeats, "live_transcript") {
		mustCallOK(t, prov, "live_transcript", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"revision": 1, "stable": "secret preview", "tentative": "..."},
		})
	}

	// Send a marker status event so we can verify no visualization/live_transcript arrived before it.
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessID,
		"status":  map[string]any{"phase": "capturing", "state": "ok", "code": "queued"},
	})
	nextEv := readNextEvent(t, cons, 3*time.Second)
	if nextEv.Event != "status" {
		t.Fatalf("Broker emitted capability-gated event %q to Consumer that did not negotiate it (raw=%s)",
			nextEv.Event, string(nextEv.Raw))
	}

	// Also verify Consumer `end` fails with unsupported_feature since Provider omitted end_intent (§6.4).
	mustCallError(t, cons, "end", map[string]any{"session": sessID}, "unsupported_feature")

	// Clean up.
	mustCallOK(t, cons, "cancel", map[string]any{"session": sessID})
	_, _ = waitForEvent(t, prov, "ended", 3*time.Second)
}

// TestLive_Sec4_LiveTranscriptEdit_FeatureDependency verifies RFC-DRAFT §4.3:
// advertising ["live_transcript_edit"] WITHOUT "live_transcript" MUST NOT negotiate
// "live_transcript_edit" in HelloReply.features on Consumer, Capture Provider, or Processor.
func TestLive_Sec4_LiveTranscriptEdit_FeatureDependency(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("consumer", func(t *testing.T) {
		c := dialDirect(t, consSock)
		_, negotiated := helloConsumer(t, c, "org.conformance.ltedep", "LTEDep", []string{"live_transcript_edit", "context"})
		if HasFeature(negotiated, "live_transcript_edit") {
			t.Fatalf("Broker negotiated live_transcript_edit on Consumer without live_transcript: %v", negotiated)
		}
	})

	t.Run("capture_provider", func(t *testing.T) {
		p := dialDirect(t, provSock)
		_, negotiated := helloProviderWithRole(t, p, "LTEDep Cap", "capture", []string{"live_transcript_edit", "visualization"})
		if HasFeature(negotiated, "live_transcript_edit") {
			t.Fatalf("Broker negotiated live_transcript_edit on Capture Provider without live_transcript: %v", negotiated)
		}
	})

	t.Run("processor_provider", func(t *testing.T) {
		p := dialDirect(t, provSock)
		_, negotiated := helloProviderWithRole(t, p, "LTEDep Proc", "processor", []string{"live_transcript_edit", "context"})
		if HasFeature(negotiated, "live_transcript_edit") {
			t.Fatalf("Broker negotiated live_transcript_edit on Processor Provider without live_transcript: %v", negotiated)
		}
	})
}
