package ddpconformance

import (
	"testing"
	"time"
)

// TestLive_Sec7_Begin_Conflicts_And_UncapturedFlow verifies RFC-DRAFT §7.2 & §7.4:
// begin with no focused Consumer immediately emits target_updated(captured: false, features: []),
// same Provider second begin -> invalid_state, second Provider begin -> other_dictation_active,
// Processing frees begin, and uncaptured complete terminates immediately with finished(applied: false).
func TestLive_Sec7_Begin_Conflicts_And_UncapturedFlow(t *testing.T) {
	cfg := requireLiveBroker(t)
	provSock := requireProviderSock(t, cfg)
	cfg.FocusClear(t)

	p1 := dialDirect(t, provSock)
	p2 := dialDirect(t, provSock)
	helloProvider(t, p1, "Provider 1", allCoreFeatures())
	helloProvider(t, p2, "Provider 2", allCoreFeatures())

	// 1. p1 begin -> immediate target_updated(captured: false, features: []).
	b1, _ := mustCallOK(t, p1, "begin", nil)
	s1 := b1["session"].(string)
	if err := ValidateSessionID(s1); err != nil {
		t.Fatalf("invalid SessionId: %v", err)
	}
	tu := readNextEvent(t, p1, 3*time.Second)
	if tu.Event != "target_updated" || tu.Obj["session"] != s1 || tu.Obj["captured"] != false {
		t.Fatalf("expected immediate target_updated(captured:false), got %s", string(tu.Raw))
	}
	if err := ValidateTargetBinding(tu.Obj); err != nil {
		t.Fatalf("invalid target_updated: %v", err)
	}

	// 2. Same Provider calling begin while Capturing -> invalid_state (§7.2).
	mustCallError(t, p1, "begin", nil, "invalid_state")
	// 3. Another Provider calling begin while p1 is Capturing -> other_dictation_active (§7.2).
	mustCallError(t, p2, "begin", nil, "other_dictation_active")

	// 4. Moving s1 to Processing frees begin for p2!
	mustCallOK(t, p1, "status", map[string]any{
		"session": s1,
		"status":  map[string]any{"phase": "processing", "state": "ok"},
	})
	b2, _ := mustCallOK(t, p2, "begin", nil)
	s2 := b2["session"].(string)
	_, _ = waitForEvent(t, p2, "target_updated", 3*time.Second)

	// 5. Uncaptured complete (target==null, pending_offers empty) -> terminates immediately with finished(applied: false).
	mustCallOK(t, p1, "complete", map[string]any{
		"session":    s1,
		"transcript": map[string]any{"text": "Uncaptured final"},
	})
	fin1 := readNextEvent(t, p1, 3*time.Second)
	if fin1.Event != "finished" || fin1.Obj["session"] != s1 || fin1.Obj["applied"] != false {
		t.Fatalf("expected immediate finished(applied:false) on uncaptured complete, got %s", string(fin1.Raw))
	}
	mustCallError(t, p1, "heartbeat", map[string]any{"session": s1}, "unknown_session")

	// 6. Uncaptured cancel terminates cleanly.
	mustCallOK(t, p2, "cancel", map[string]any{"session": s2})
	mustCallError(t, p2, "heartbeat", map[string]any{"session": s2}, "unknown_session")
}

// TestLive_Sec7_StartSession_And_StartResult_Validation verifies RFC-DRAFT §7.2:
// start_result outside Starting fails invalid_state, unknown session fails unknown_session,
// start_result(accepted:true, message) ignores message, and optional Broker-triggered
// start_session(captured: false) obeys TargetBinding invariants.
func TestLive_Sec7_StartSession_And_StartResult_Validation(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	helloProvider(t, prov, "SR Prov", allCoreFeatures())

	// Unknown session -> unknown_session.
	mustCallError(t, prov, "start_result", map[string]any{
		"session":  "does-not-exist",
		"accepted": true,
	}, "unknown_session")

	// start_result(accepted: true, message: "ignored") succeeds; calling again in Capturing -> invalid_state.
	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)
	helloConsumer(t, cons, "org.conformance.sr", "SR App", allCoreFeatures())
	cfg.FocusSet(t, app.PID, "app-sr")

	startID, err := cons.SendCmd("start", nil)
	if err != nil {
		t.Fatalf("send start: %v", err)
	}
	ev, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
	sessID := ev.Obj["session"].(string)

	mustCallOK(t, prov, "start_result", map[string]any{
		"session":  sessID,
		"accepted": true,
		"message":  "Ignored diagnostic when accepted=true",
	})
	reply, _, err := cons.ReadReply(startID, 3*time.Second)
	if err != nil {
		t.Fatalf("read start reply: %v", err)
	}
	expectOK(t, reply)

	// Calling start_result outside Starting -> invalid_state.
	mustCallError(t, prov, "start_result", map[string]any{
		"session":  sessID,
		"accepted": true,
	}, "invalid_state")
	mustCallOK(t, prov, "cancel", map[string]any{"session": sessID})

	// Optional Broker-triggered start_session(captured: false) via -ddp.broker-cmd.
	t.Run("broker_triggered_start_session_uncaptured", func(t *testing.T) {
		cfg.FocusClear(t)
		cfg.BrokerAction(t, "trigger_start")

		trigEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
		if err := ValidateTargetBinding(trigEv.Obj); err != nil {
			t.Fatalf("invalid Broker-triggered start_session: %v", err)
		}
		if trigEv.Obj["captured"] != false {
			t.Fatalf("expected captured:false on Broker-triggered start_session, got %s", string(trigEv.Raw))
		}
		tSess := trigEv.Obj["session"].(string)
		mustCallOK(t, prov, "start_result", map[string]any{"session": tSess, "accepted": true})
		tu, _ := waitForEvent(t, prov, "target_updated", 3*time.Second)
		if tu.Obj["session"] != tSess || tu.Obj["captured"] != false {
			t.Fatalf("expected target_updated(captured:false), got %s", string(tu.Raw))
		}
		mustCallOK(t, prov, "cancel", map[string]any{"session": tSess})
	})
}

// TestLive_Sec7_ResolveEnd_Unissued_And_Stale_Rules verifies every normative branch of
// RFC-DRAFT §7.4 resolve_end:
// - in Starting -> invalid_state (phase checked before request_id)
// - request_id > last_request_id -> invalid_argument
// - stale request_id <= last_request_id in Capturing with accepted=true -> invalid_state
// - stale request_id <= last_request_id in Capturing with accepted=false -> no-op {}
// - stale request_id <= last_request_id in Processing or Delivering (true OR false) -> no-op {}.
func TestLive_Sec7_ResolveEnd_Unissued_And_Stale_Rules(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	_, pf := helloProvider(t, prov, "ResolveEnd Prov", allCoreFeatures())
	appA := StartPeerProc(t, consSock)
	appB := StartPeerProc(t, consSock)
	cA := appA.Dial(t)
	cB := appB.Dial(t)
	_, cfA := helloConsumer(t, cA, "org.conformance.reA", "RE App A", allCoreFeatures())
	helloConsumer(t, cB, "org.conformance.reB", "RE App B", allCoreFeatures())
	if !HasFeature(pf, "end_intent") || !HasFeature(cfA, "end_intent") {
		t.Skip("Broker declined end_intent feature")
	}

	// 0. In Starting, resolve_end MUST fail with invalid_state (phase checked before request_id, §7.4).
	cfg.FocusSet(t, appA.PID, "app-reA")
	startID, err := cA.SendCmd("start", nil)
	if err != nil {
		t.Fatalf("send start: %v", err)
	}
	startEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
	sessID := startEv.Obj["session"].(string)

	mustCallError(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": 1, "accepted": true,
	}, "invalid_state")
	mustCallError(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": 1, "accepted": false,
	}, "invalid_state")

	mustCallOK(t, prov, "start_result", map[string]any{"session": sessID, "accepted": true})
	startReply, _, err := cA.ReadReply(startID, 3*time.Second)
	if err != nil {
		t.Fatalf("read start reply: %v", err)
	}
	expectOK(t, startReply)

	// 1. In Capturing, unissued request_id (1 > last_request_id=0) MUST fail invalid_argument.
	mustCallError(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": 1, "accepted": true,
	}, "invalid_argument")
	mustCallError(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": 1, "accepted": false,
	}, "invalid_argument")

	// 2. App A sends `end` (issues request_id=1), then App B claims session -> target_updated
	// supersedes request_id=1 while session STAYS in Capturing!
	endID, err := cA.SendCmd("end", map[string]any{"session": sessID})
	if err != nil {
		t.Fatalf("send end: %v", err)
	}
	req1, _ := waitForEvent(t, prov, "end_requested", 3*time.Second)
	rid1, _ := parsePositiveSafeInt(req1.Obj["request_id"])

	cfg.FocusSet(t, appB.PID, "app-reB")
	mustCallOK(t, cB, "claim", nil)
	_, _ = waitForEvent(t, prov, "target_updated", 3*time.Second)
	endReplyA, _, err := cA.ReadReply(endID, 3*time.Second)
	if err != nil {
		t.Fatalf("read A interrupted end reply: %v", err)
	}
	expectError(t, endReplyA, "invalid_state")

	// Unissued rid1+1 MUST still fail invalid_argument.
	mustCallError(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": rid1 + 1, "accepted": false,
	}, "invalid_argument")

	// Stale rid1 in Capturing with accepted=true MUST fail invalid_state (mic safety rule §7.4!).
	mustCallError(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": rid1, "accepted": true,
	}, "invalid_state")
	// Verify session truly stayed in Capturing (visualization still succeeds).
	mustCallOK(t, prov, "visualization", map[string]any{
		"session": sessID, "frame": map[string]any{"level": 0.4},
	})

	// Stale rid1 in Capturing with accepted=false MUST succeed as no-op {}.
	mustCallOK(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": rid1, "accepted": false, "code": "user_continuing",
	})

	// 3. Move session to Processing -> stale rid1 with BOTH accepted=true AND accepted=false MUST succeed as no-op {}!
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessID,
		"status":  map[string]any{"phase": "processing", "state": "ok"},
	})
	mustCallOK(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": rid1, "accepted": true,
	})
	mustCallOK(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": rid1, "accepted": false,
	})

	// 4. Move session to Delivering -> stale rid1 with BOTH accepted=true AND accepted=false MUST succeed as no-op {}!
	mustCallOK(t, prov, "complete", map[string]any{
		"session":    sessID,
		"transcript": map[string]any{"text": "Stale resolve_end test"},
	})
	_, _ = waitForEvent(t, cB, "transcript", 3*time.Second)
	mustCallOK(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": rid1, "accepted": true,
	})
	mustCallOK(t, prov, "resolve_end", map[string]any{
		"session": sessID, "request_id": rid1, "accepted": false,
	})

	mustCallOK(t, cB, "ack", map[string]any{"session": sessID, "applied": true})
	_, _ = waitForEvent(t, prov, "finished", 3*time.Second)

	// 5. Stale resolve_end after END_INTENT_TIMEOUT in Capturing.
	t.Run("stale_after_end_intent_timeout", func(t *testing.T) {
		skipIfShortTimeout(t, "END_INTENT_TIMEOUT (5 s) stale resolve_end")
		s2, _, _ := startCapturedSession(t, cfg, prov, cB, appB.PID, "app-reB", nil)
		eID, err := cB.SendCmd("end", map[string]any{"session": s2})
		if err != nil {
			t.Fatalf("send end: %v", err)
		}
		req, _ := waitForEvent(t, prov, "end_requested", 3*time.Second)
		rid, _ := parsePositiveSafeInt(req.Obj["request_id"])

		r, _, err := cB.ReadReply(eID, EndIntentTimeout+3*time.Second)
		if err != nil {
			t.Fatalf("wait END_INTENT_TIMEOUT: %v", err)
		}
		if expectOK(t, r)["code"] != "timeout" {
			t.Fatalf("expected timeout EndReply, got %s", string(r.Raw))
		}
		// Now stale in Capturing: accepted=true -> invalid_state; accepted=false -> {}.
		mustCallError(t, prov, "resolve_end", map[string]any{
			"session": s2, "request_id": rid, "accepted": true,
		}, "invalid_state")
		mustCallOK(t, prov, "resolve_end", map[string]any{
			"session": s2, "request_id": rid, "accepted": false,
		})
		mustCallOK(t, prov, "cancel", map[string]any{"session": s2})
	})
}

// TestLive_Sec7_SessionOwnership_Isolation verifies RFC-DRAFT §7:
// every session-scoped Provider command targeting another Provider's session
// MUST fail with unknown_session without disturbing the owning Provider's session.
func TestLive_Sec7_SessionOwnership_Isolation(t *testing.T) {
	cfg := requireLiveBroker(t)
	provSock := requireProviderSock(t, cfg)
	cfg.FocusClear(t)

	p1 := dialDirect(t, provSock)
	p2 := dialDirect(t, provSock)
	helloProvider(t, p1, "Owner Prov", allCoreFeatures())
	helloProvider(t, p2, "Intruder Prov", allCoreFeatures())

	b1, _ := mustCallOK(t, p1, "begin", nil)
	s1 := b1["session"].(string)
	_, _ = waitForEvent(t, p1, "target_updated", 3*time.Second)

	intruderOps := []struct {
		op     string
		fields map[string]any
	}{
		{"start_result", map[string]any{"session": s1, "accepted": true}},
		{"visualization", map[string]any{"session": s1, "frame": map[string]any{"level": 0.5}}},
		{"live_transcript", map[string]any{"session": s1, "transcript": map[string]any{"revision": 1, "stable": "x", "tentative": ""}}},
		{"status", map[string]any{"session": s1, "status": map[string]any{"phase": "processing", "state": "ok"}}},
		{"heartbeat", map[string]any{"session": s1}},
		{"resolve_end", map[string]any{"session": s1, "request_id": 1, "accepted": false}},
		{"complete", map[string]any{"session": s1, "transcript": map[string]any{"text": "hijack"}}},
		{"cancel", map[string]any{"session": s1}},
	}
	for _, tc := range intruderOps {
		mustCallError(t, p2, tc.op, tc.fields, "unknown_session")
	}

	// Owner p1's session is completely unaffected.
	mustCallOK(t, p1, "heartbeat", map[string]any{"session": s1})
	mustCallOK(t, p1, "cancel", map[string]any{"session": s1})
}
