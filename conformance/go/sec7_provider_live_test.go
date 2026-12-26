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

// TestLive_Sec7_ProviderRole_Hello_FeatureFiltering_And_CaptureOnlyRejection verifies
// RFC-DRAFT §4.3, §7.1, §7.2, and §7.4: role capture/processor/omitted default/invalid,
// processor feature filtering (omits visualization and end_intent), and capture-only
// command rejection (begin, visualization, resolve_end -> invalid_state).
func TestLive_Sec7_ProviderRole_Hello_FeatureFiltering_And_CaptureOnlyRejection(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	// 1. Invalid role values -> invalid_argument (connection stays open for valid retry).
	pBad := dialDirect(t, provSock)
	for _, badRole := range []any{nil, "unknown", "", "CAPTURE", 123} {
		mustCallError(t, pBad, "hello", map[string]any{
			"major": 0, "minor": 1, "name": "BadRole", "role": badRole,
		}, "invalid_argument")
	}
	// Retry with omitted role (defaults to "capture") -> begin succeeds.
	helloProvider(t, pBad, "DefaultCap", nil)
	cfg.FocusClear(t)
	bDef, _ := mustCallOK(t, pBad, "begin", nil)
	mustCallOK(t, pBad, "cancel", map[string]any{"session": bDef["session"]})
	_ = pBad.Close()

	// 2. Explicit role: "capture" + role: "processor" feature filtering.
	p0 := dialDirect(t, provSock)
	helloProviderWithRole(t, p0, "ExplicitCap", "capture", allCoreFeatures())

	p1 := dialDirect(t, provSock)
	_, p1Feats := helloProviderWithRole(t, p1, "RoleProc", "processor", allCoreFeatures())
	if HasFeature(p1Feats, "visualization") || HasFeature(p1Feats, "end_intent") {
		t.Fatalf("processor HelloReply MUST omit visualization and end_intent, got %v", p1Feats)
	}

	// 3. Capture-only begin on processor -> invalid_state.
	mustCallError(t, p1, "begin", nil, "invalid_state")

	// 4. Capture-only visualization and resolve_end on active processor -> invalid_state.
	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)
	helloConsumer(t, cons, "org.conformance.procrej", "ProcRej", allCoreFeatures())

	sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-procrej", nil)
	mustCallOK(t, p0, "complete", map[string]any{
		"session":    sessID,
		"transcript": map[string]any{"text": "raw"},
	})
	psEv, _ := waitForEvent(t, p1, "process_session", 3*time.Second)
	if err := ValidateProcessSession(psEv.Obj); err != nil {
		t.Fatalf("invalid process_session: %v", err)
	}

	mustCallError(t, p1, "visualization", map[string]any{
		"session": sessID, "frame": map[string]any{"level": 0.5},
	}, "invalid_state")
	mustCallError(t, p1, "resolve_end", map[string]any{
		"session": sessID, "request_id": 1, "accepted": true,
	}, "invalid_state")

	mustCallOK(t, p1, "complete", map[string]any{
		"session":    sessID,
		"transcript": map[string]any{"text": "clean"},
	})
	_, _ = waitForEvent(t, cons, "transcript", 3*time.Second)
	mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
	_, _ = waitForEvent(t, p0, "finished", 3*time.Second)
}

// TestLive_Sec7_Processor_SingleAndChainedPipeline verifies RFC-DRAFT §7.4 & §7.5:
// single and chained (P0 -> P1 -> P2 -> Consumer) post-processing pipeline, status(formatting),
// P0 lockout after handoff, monotonic live_transcript revisions, mid-session context and
// live_transcript_edit routing to active processor, and finished delivered only to P0.
func TestLive_Sec7_Processor_SingleAndChainedPipeline(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("single_stage", func(t *testing.T) {
		p0 := dialDirect(t, provSock)
		p1 := dialDirect(t, provSock)
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)

		helloProviderWithRole(t, p0, "Pipe1 Cap", "capture", allCoreFeatures())
		_, p1f := helloProviderWithRole(t, p1, "Pipe1 Proc", "processor", []string{"live_transcript", "live_transcript_edit", "context"})
		_, cf := helloConsumer(t, cons, "org.conformance.pipe1", "Pipe1", allCoreFeatures())

		var initCtx map[string]any
		if HasFeature(cf, "context") {
			initCtx = map[string]any{"field_kind": "comment", "title": "Single Stage"}
		}
		sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-pipe1", initCtx)

		mustCallOK(t, p0, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "um single raw"},
		})

		stEv, _ := waitForEvent(t, cons, "status", 3*time.Second)
		stObj := stEv.Obj["status"].(map[string]any)
		if stObj["phase"] != "processing" || stObj["state"] != "ok" || stObj["code"] != "formatting" || stObj["stalled"] != false {
			t.Fatalf("expected status(processing, ok, formatting, stalled=false), got %s", string(stEv.Raw))
		}

		psEv, _ := waitForEvent(t, p1, "process_session", 3*time.Second)
		if err := ValidateProcessSession(psEv.Obj); err != nil {
			t.Fatalf("invalid process_session: %v (raw=%s)", err, string(psEv.Raw))
		}
		if psEv.Obj["session"] != sessID || psEv.Obj["captured"] != true || psEv.Obj["transcript"].(map[string]any)["text"] != "um single raw" {
			t.Fatalf("unexpected process_session: %s", string(psEv.Raw))
		}
		if HasFeature(cf, "context") && HasFeature(p1f, "context") {
			if ctxMap, ok := psEv.Obj["context"].(map[string]any); !ok || ctxMap["title"] != "Single Stage" {
				t.Fatalf("process_session missing context: %s", string(psEv.Raw))
			}
		}

		mustCallOK(t, p1, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Single clean."},
		})
		trEv, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
		if trEv.Obj["transcript"].(map[string]any)["text"] != "Single clean." {
			t.Fatalf("unexpected final transcript: %s", string(trEv.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
		finEv, _ := waitForEvent(t, p0, "finished", 3*time.Second)
		if err := ValidateFinishedEvent(finEv.Obj); err != nil || finEv.Obj["applied"] != true {
			t.Fatalf("unexpected finished on P0: %s (err=%v)", string(finEv.Raw), err)
		}
		if err := p1.ExpectNoFrame(120 * time.Millisecond); err != nil {
			t.Fatalf("processor P1 must not receive finished: %v", err)
		}
	})

	t.Run("chained_p0_p1_p2_consumer", func(t *testing.T) {
		p0 := dialDirect(t, provSock)
		pa := dialDirect(t, provSock)
		pb := dialDirect(t, provSock)
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)

		_, p0f := helloProviderWithRole(t, p0, "Chain Cap", "capture", allCoreFeatures())
		_, paf := helloProviderWithRole(t, pa, "Chain Proc A", "processor", []string{"live_transcript", "live_transcript_edit", "context"})
		_, pbf := helloProviderWithRole(t, pb, "Chain Proc B", "processor", []string{"live_transcript", "live_transcript_edit", "context"})
		_, cf := helloConsumer(t, cons, "org.conformance.chain", "Chain", allCoreFeatures())

		var initCtx map[string]any
		if HasFeature(cf, "context") {
			initCtx = map[string]any{"field_kind": "prompt", "title": "Chain Init"}
		}
		sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-chain", initCtx)

		var expectedRev int64
		if HasFeature(p0f, "live_transcript") {
			mustCallOK(t, p0, "live_transcript", map[string]any{
				"session":    sessID,
				"transcript": map[string]any{"revision": 2, "stable": "um chain ", "tentative": "raw"},
			})
			expectedRev = 2
			if HasFeature(cf, "live_transcript") {
				_, _ = waitForEvent(t, cons, "live_transcript", 3*time.Second)
			}
		}
		hasEditChain := HasFeature(cf, "live_transcript_edit") && HasFeature(paf, "live_transcript_edit") && HasFeature(pbf, "live_transcript_edit")
		if hasEditChain {
			mustCallOK(t, cons, "live_transcript_edit", map[string]any{
				"session": sessID,
				"edit":    map[string]any{"edit_revision": 1, "base_revision": expectedRev, "text": "chain edit 1"},
			})
			if HasFeature(p0f, "live_transcript_edit") {
				_, _ = waitForEvent(t, p0, "live_transcript_edit", 3*time.Second)
			}
		}

		// P0 hands off to processor chain.
		mustCallOK(t, p0, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "um chain raw"},
		})
		st1, _ := waitForEvent(t, cons, "status", 3*time.Second)
		if st1.Obj["status"].(map[string]any)["code"] != "formatting" {
			t.Fatalf("expected status(code:formatting) on stage 1 dispatch, got %s", string(st1.Raw))
		}

		var stage1, stage2 *Conn
		var pe1 *Frame
		if f, err := pa.ReadFrame(500 * time.Millisecond); err == nil && f.Kind == EnvelopeEvent && f.Event == "process_session" {
			stage1, stage2, pe1 = pa, pb, f
		} else {
			pe1, _ = waitForEvent(t, pb, "process_session", 3*time.Second)
			stage1, stage2 = pb, pa
		}
		if err := ValidateProcessSession(pe1.Obj); err != nil {
			t.Fatalf("invalid stage 1 process_session: %v", err)
		}
		if lr, _ := parseNonNegativeSafeInt(pe1.Obj["last_revision"]); lr != expectedRev {
			t.Fatalf("stage 1 last_revision=%d, want %d", lr, expectedRev)
		}
		if hasEditChain {
			if editMap, ok := pe1.Obj["latest_edit"].(map[string]any); !ok || editMap["text"] != "chain edit 1" {
				t.Fatalf("stage 1 missing latest_edit: %s", string(pe1.Raw))
			}
		}

		// After handoff to stage 1, P0 MUST fail status/heartbeat/complete/cancel with invalid_state!
		mustCallError(t, p0, "status", map[string]any{
			"session": sessID, "status": map[string]any{"phase": "processing", "state": "ok"},
		}, "invalid_state")
		mustCallError(t, p0, "heartbeat", map[string]any{"session": sessID}, "invalid_state")
		mustCallError(t, p0, "complete", map[string]any{
			"session": sessID, "transcript": map[string]any{"text": "hijack"},
		}, "invalid_state")
		mustCallError(t, p0, "cancel", map[string]any{"session": sessID}, "invalid_state")

		// Stage 1 streams live_transcript: <= last_revision fails invalid_argument; last_revision + 1 succeeds.
		if HasFeature(paf, "live_transcript") && HasFeature(pbf, "live_transcript") {
			if expectedRev > 0 {
				mustCallError(t, stage1, "live_transcript", map[string]any{
					"session":    sessID,
					"transcript": map[string]any{"revision": expectedRev, "stable": "dup", "tentative": ""},
				}, "invalid_argument")
			}
			expectedRev++
			mustCallOK(t, stage1, "live_transcript", map[string]any{
				"session":    sessID,
				"transcript": map[string]any{"revision": expectedRev, "stable": "Stage 1 preview", "tentative": ""},
			})
			if HasFeature(cf, "live_transcript") {
				ltS1, _ := waitForEvent(t, cons, "live_transcript", 3*time.Second)
				if r, _ := parsePositiveSafeInt(ltS1.Obj["transcript"].(map[string]any)["revision"]); r != expectedRev {
					t.Fatalf("stage 1 live_transcript rev=%d, want %d", r, expectedRev)
				}
			}
		}

		// Stage 1 receives mid-session context and live_transcript_edit (P0 does not).
		if HasFeature(cf, "context") && HasFeature(paf, "context") && HasFeature(pbf, "context") {
			mustCallOK(t, cons, "context", map[string]any{
				"session": sessID,
				"context": map[string]any{"field_kind": "code", "title": "Chain Mid-Session"},
			})
			ce, _ := waitForEvent(t, stage1, "context", 3*time.Second)
			if ce.Obj["context"].(map[string]any)["title"] != "Chain Mid-Session" {
				t.Fatalf("stage 1 did not receive updated context: %s", string(ce.Raw))
			}
		}
		if hasEditChain {
			mustCallOK(t, cons, "live_transcript_edit", map[string]any{
				"session": sessID,
				"edit":    map[string]any{"edit_revision": 2, "base_revision": expectedRev, "text": "chain edit 2"},
			})
			ee, _ := waitForEvent(t, stage1, "live_transcript_edit", 3*time.Second)
			if er, _ := parsePositiveSafeInt(ee.Obj["edit"].(map[string]any)["edit_revision"]); er != 2 {
				t.Fatalf("stage 1 did not receive mid-session edit: %s", string(ee.Raw))
			}
		}
		if err := p0.ExpectNoFrame(80 * time.Millisecond); err != nil {
			t.Fatalf("P0 unexpectedly received event during stage 1 processing: %v", err)
		}

		// Stage 1 completes (post_process: false is ignored on processors per §7.4) -> dispatches to Stage 2.
		mustCallOK(t, stage1, "complete", map[string]any{
			"session":      sessID,
			"transcript":   map[string]any{"text": "refined stage 1"},
			"post_process": false,
		})
		st2, _ := waitForEvent(t, cons, "status", 3*time.Second)
		if st2.Obj["status"].(map[string]any)["code"] != "formatting" {
			t.Fatalf("expected status(code:formatting) on stage 2 dispatch, got %s", string(st2.Raw))
		}
		pe2, _ := waitForEvent(t, stage2, "process_session", 3*time.Second)
		if err := ValidateProcessSession(pe2.Obj); err != nil {
			t.Fatalf("invalid stage 2 process_session: %v", err)
		}
		if pe2.Obj["transcript"].(map[string]any)["text"] != "refined stage 1" {
			t.Fatalf("stage 2 did not receive stage 1 transcript: %s", string(pe2.Raw))
		}
		if lr2, _ := parseNonNegativeSafeInt(pe2.Obj["last_revision"]); lr2 != expectedRev {
			t.Fatalf("stage 2 last_revision=%d, want %d", lr2, expectedRev)
		}
		if HasFeature(cf, "context") && HasFeature(paf, "context") && HasFeature(pbf, "context") {
			if pe2.Obj["context"].(map[string]any)["title"] != "Chain Mid-Session" {
				t.Fatalf("stage 2 missing updated context: %s", string(pe2.Raw))
			}
		}
		if hasEditChain {
			if er2, _ := parsePositiveSafeInt(pe2.Obj["latest_edit"].(map[string]any)["edit_revision"]); er2 != 2 {
				t.Fatalf("stage 2 missing updated latest_edit: %s", string(pe2.Raw))
			}
		}

		// Stage 2 completes -> Consumer receives refined2 -> ack(true) -> ONLY P0 receives finished!
		mustCallOK(t, stage2, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Refined stage 2!"},
		})
		tr, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
		if tr.Obj["transcript"].(map[string]any)["text"] != "Refined stage 2!" {
			t.Fatalf("unexpected final transcript: %s", string(tr.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
		fin, _ := waitForEvent(t, p0, "finished", 3*time.Second)
		if err := ValidateFinishedEvent(fin.Obj); err != nil || fin.Obj["applied"] != true {
			t.Fatalf("unexpected finished on P0: %s (err=%v)", string(fin.Raw), err)
		}
		if err := stage1.ExpectNoFrame(120 * time.Millisecond); err != nil {
			t.Fatalf("stage 1 processor must not receive finished: %v", err)
		}
		if err := stage2.ExpectNoFrame(120 * time.Millisecond); err != nil {
			t.Fatalf("stage 2 processor must not receive finished: %v", err)
		}
	})
}

// TestLive_Sec7_Processor_BypassRules verifies RFC-DRAFT §7.4 bypass rules:
// explicit post_process: null -> invalid_argument; post_process: false bypasses connected processor;
// empty submit command { text: "", submit: true } bypasses connected processor.
func TestLive_Sec7_Processor_BypassRules(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	p0 := dialDirect(t, provSock)
	p1 := dialDirect(t, provSock)
	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)

	helloProviderWithRole(t, p0, "Bypass Cap", "capture", allCoreFeatures())
	helloProviderWithRole(t, p1, "Bypass Proc", "processor", []string{"live_transcript", "context"})
	helloConsumer(t, cons, "org.conformance.bypass", "Bypass", allCoreFeatures())

	// 1. post_process: null -> invalid_argument; post_process: false -> direct delivery.
	s1, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-bypass", nil)
	mustCallError(t, p0, "complete", map[string]any{
		"session":      s1,
		"transcript":   map[string]any{"text": "bad"},
		"post_process": nil,
	}, "invalid_argument")

	mustCallOK(t, p0, "complete", map[string]any{
		"session":      s1,
		"transcript":   map[string]any{"text": "already formatted"},
		"post_process": false,
	})
	tr1 := readNextEvent(t, cons, 3*time.Second)
	if tr1.Event != "transcript" || tr1.Obj["transcript"].(map[string]any)["text"] != "already formatted" {
		t.Fatalf("expected direct transcript without processor dispatch, got %s", string(tr1.Raw))
	}
	if err := p1.ExpectNoFrame(120 * time.Millisecond); err != nil {
		t.Fatalf("processor should have been bypassed on post_process=false: %v", err)
	}
	mustCallOK(t, cons, "ack", map[string]any{"session": s1, "applied": true})
	_, _ = waitForEvent(t, p0, "finished", 3*time.Second)

	// 2. Empty submit command { text: "", submit: true } -> bypasses processor directly!
	s2, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-bypass", nil)
	mustCallOK(t, p0, "complete", map[string]any{
		"session":    s2,
		"transcript": map[string]any{"text": "", "submit": true},
	})
	tr2 := readNextEvent(t, cons, 3*time.Second)
	if tr2.Event != "transcript" || tr2.Obj["transcript"].(map[string]any)["text"] != "" || tr2.Obj["transcript"].(map[string]any)["submit"] != true {
		t.Fatalf("expected direct empty submit transcript without processor dispatch, got %s", string(tr2.Raw))
	}
	if err := p1.ExpectNoFrame(120 * time.Millisecond); err != nil {
		t.Fatalf("processor should have been bypassed on empty submit=true: %v", err)
	}
	mustCallOK(t, cons, "ack", map[string]any{"session": s2, "applied": true})
	_, _ = waitForEvent(t, p0, "finished", 3*time.Second)
}

// TestLive_Sec7_Processor_UncapturedFlow verifies RFC-DRAFT §7.4 & §7.5:
// unfocused begin -> target_updated(captured: false, features: []) -> P0 complete(raw) ->
// P1 process_session(captured: false, features: []) -> P1 complete(refined) ->
// P0 receives finished(applied: false, transcript: refined).
func TestLive_Sec7_Processor_UncapturedFlow(t *testing.T) {
	cfg := requireLiveBroker(t)
	provSock := requireProviderSock(t, cfg)
	cfg.FocusClear(t)

	p0 := dialDirect(t, provSock)
	p1 := dialDirect(t, provSock)
	helloProviderWithRole(t, p0, "Uncap Cap", "capture", allCoreFeatures())
	helloProviderWithRole(t, p1, "Uncap Proc", "processor", []string{"live_transcript", "live_transcript_edit", "context"})

	bOK, _ := mustCallOK(t, p0, "begin", nil)
	sessID := bOK["session"].(string)
	tu, _ := waitForEvent(t, p0, "target_updated", 3*time.Second)
	if err := ValidateTargetBinding(tu.Obj); err != nil || tu.Obj["captured"] != false {
		t.Fatalf("expected uncaptured target_updated(false, []), got %s (err=%v)", string(tu.Raw), err)
	}

	mustCallOK(t, p0, "complete", map[string]any{
		"session":    sessID,
		"transcript": map[string]any{"text": "um raw uncaptured"},
	})
	psEv, _ := waitForEvent(t, p1, "process_session", 3*time.Second)
	if err := ValidateProcessSession(psEv.Obj); err != nil {
		t.Fatalf("invalid uncaptured process_session: %v (raw=%s)", err, string(psEv.Raw))
	}
	if psEv.Obj["captured"] != false || psEv.Obj["target"] != nil || psEv.Obj["context"] != nil || psEv.Obj["latest_edit"] != nil {
		t.Fatalf("uncaptured process_session must omit target/context/latest_edit and have captured=false: %s", string(psEv.Raw))
	}

	mustCallOK(t, p1, "complete", map[string]any{
		"session":    sessID,
		"transcript": map[string]any{"text": "Refined uncaptured."},
	})
	fin, _ := waitForEvent(t, p0, "finished", 3*time.Second)
	if err := ValidateFinishedEvent(fin.Obj); err != nil {
		t.Fatalf("invalid uncaptured finished: %v (raw=%s)", err, string(fin.Raw))
	}
	trObj, ok := fin.Obj["transcript"].(map[string]any)
	if fin.Obj["applied"] != false || !ok || trObj["text"] != "Refined uncaptured." {
		t.Fatalf("expected finished(applied:false, transcript:Refined uncaptured.), got %s", string(fin.Raw))
	}
	if err := p1.ExpectNoFrame(120 * time.Millisecond); err != nil {
		t.Fatalf("processor P1 must not receive finished: %v", err)
	}
}

// TestLive_Sec7_Processor_Fallback_Abort_And_Disconnects verifies RFC-DRAFT §5.2, §7.4, and §7.5:
// P1 disconnect or cancel(error) falls back to stage_transcript; P1 cancel(user_cancelled/no_speech)
// terminates with ended to Consumer AND P0; P0 disconnect during captured P1 keeps session alive;
// P0 disconnect during uncaptured P1 ends P1; Consumer cancel/disconnect emits ended to P1 AND P0.
func TestLive_Sec7_Processor_Fallback_Abort_And_Disconnects(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("p1_disconnect_fallback", func(t *testing.T) {
		p0 := dialDirect(t, provSock)
		p1 := dialDirect(t, provSock)
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)

		helloProviderWithRole(t, p0, "FB1 Cap", "capture", allCoreFeatures())
		helloProviderWithRole(t, p1, "FB1 Proc", "processor", []string{"context"})
		helloConsumer(t, cons, "org.conformance.fb1", "FB1", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-fb1", nil)
		mustCallOK(t, p0, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "raw fallback disconnect"},
		})
		_, _ = waitForEvent(t, p1, "process_session", 3*time.Second)
		_ = p1.Close()

		tr, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
		if tr.Obj["transcript"].(map[string]any)["text"] != "raw fallback disconnect" {
			t.Fatalf("P1 disconnect did not fall back to stage_transcript: %s", string(tr.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
		fin, _ := waitForEvent(t, p0, "finished", 3*time.Second)
		if fin.Obj["applied"] != true {
			t.Fatalf("expected finished(applied:true), got %s", string(fin.Raw))
		}
	})

	t.Run("p1_cancel_error_fallback", func(t *testing.T) {
		p0 := dialDirect(t, provSock)
		p1 := dialDirect(t, provSock)
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)

		helloProviderWithRole(t, p0, "FB2 Cap", "capture", allCoreFeatures())
		helloProviderWithRole(t, p1, "FB2 Proc", "processor", []string{"context"})
		helloConsumer(t, cons, "org.conformance.fb2", "FB2", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-fb2", nil)
		mustCallOK(t, p0, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "raw fallback error"},
		})
		_, _ = waitForEvent(t, p1, "process_session", 3*time.Second)
		mustCallOK(t, p1, "cancel", map[string]any{
			"session": sessID, "code": "error", "message": "LLM OOM",
		})

		tr, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
		if tr.Obj["transcript"].(map[string]any)["text"] != "raw fallback error" {
			t.Fatalf("P1 cancel(error) did not fall back to stage_transcript: %s", string(tr.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
		fin, _ := waitForEvent(t, p0, "finished", 3*time.Second)
		if fin.Obj["applied"] != true {
			t.Fatalf("expected finished(applied:true), got %s", string(fin.Raw))
		}
	})

	for _, abortCode := range []string{"user_cancelled", "no_speech"} {
		t.Run("p1_cancel_semantic_abort_"+abortCode, func(t *testing.T) {
			p0 := dialDirect(t, provSock)
			p1 := dialDirect(t, provSock)
			app := StartPeerProc(t, consSock)
			cons := app.Dial(t)

			helloProviderWithRole(t, p0, "Abort Cap", "capture", allCoreFeatures())
			helloProviderWithRole(t, p1, "Abort Proc", "processor", []string{"context"})
			helloConsumer(t, cons, "org.conformance.pabort", "PAbort", allCoreFeatures())

			sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-pabort", nil)
			mustCallOK(t, p0, "complete", map[string]any{
				"session":    sessID,
				"transcript": map[string]any{"text": "abort me"},
			})
			_, _ = waitForEvent(t, p1, "process_session", 3*time.Second)
			mustCallOK(t, p1, "cancel", map[string]any{"session": sessID, "code": abortCode})

			ce, _ := waitForEvent(t, cons, "ended", 3*time.Second)
			if ce.Obj["session"] != sessID || ce.Obj["code"] != abortCode {
				t.Fatalf("Consumer expected ended(%s), got %s", abortCode, string(ce.Raw))
			}
			pe, _ := waitForEvent(t, p0, "ended", 3*time.Second)
			if pe.Obj["session"] != sessID || pe.Obj["code"] != abortCode {
				t.Fatalf("Capture Provider P0 expected ended(%s), got %s", abortCode, string(pe.Raw))
			}
		})
	}

	t.Run("p0_disconnect_captured_survives", func(t *testing.T) {
		p0 := dialDirect(t, provSock)
		p1 := dialDirect(t, provSock)
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)

		helloProviderWithRole(t, p0, "P0Drop Cap", "capture", allCoreFeatures())
		helloProviderWithRole(t, p1, "P0Drop Proc", "processor", []string{"context"})
		helloConsumer(t, cons, "org.conformance.p0drop", "P0Drop", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-p0drop", nil)
		mustCallOK(t, p0, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "raw before p0 drop"},
		})
		_, _ = waitForEvent(t, cons, "status", 3*time.Second)
		_, _ = waitForEvent(t, p1, "process_session", 3*time.Second)

		_ = p0.Close()
		if err := cons.ExpectNoFrame(120 * time.Millisecond); err != nil {
			t.Fatalf("Consumer unexpectedly received event on captured P0 drop: %v", err)
		}
		if err := p1.ExpectNoFrame(120 * time.Millisecond); err != nil {
			t.Fatalf("Processor P1 unexpectedly received event on captured P0 drop: %v", err)
		}

		mustCallOK(t, p1, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Refined after P0 drop."},
		})
		tr, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
		if tr.Obj["transcript"].(map[string]any)["text"] != "Refined after P0 drop." {
			t.Fatalf("unexpected transcript after P0 drop: %s", string(tr.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
	})

	t.Run("p0_disconnect_uncaptured_aborts_p1", func(t *testing.T) {
		cfg.FocusClear(t)
		p0 := dialDirect(t, provSock)
		p1 := dialDirect(t, provSock)
		helloProviderWithRole(t, p0, "P0Uncap Cap", "capture", allCoreFeatures())
		helloProviderWithRole(t, p1, "P0Uncap Proc", "processor", []string{})

		bOK, _ := mustCallOK(t, p0, "begin", nil)
		sessID := bOK["session"].(string)
		_, _ = waitForEvent(t, p0, "target_updated", 3*time.Second)
		mustCallOK(t, p0, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "raw uncap"},
		})
		_, _ = waitForEvent(t, p1, "process_session", 3*time.Second)

		_ = p0.Close()
		pe, _ := waitForEvent(t, p1, "ended", 3*time.Second)
		if pe.Obj["session"] != sessID || pe.Obj["code"] != "provider_disconnected" {
			t.Fatalf("expected P1 ended(provider_disconnected) on uncaptured P0 drop, got %s", string(pe.Raw))
		}
	})

	t.Run("consumer_cancel_emits_ended_to_p1_and_p0", func(t *testing.T) {
		p0 := dialDirect(t, provSock)
		p1 := dialDirect(t, provSock)
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)

		helloProviderWithRole(t, p0, "CCanc Cap", "capture", allCoreFeatures())
		helloProviderWithRole(t, p1, "CCanc Proc", "processor", []string{"context"})
		helloConsumer(t, cons, "org.conformance.ccanc", "CCanc", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-ccanc", nil)
		mustCallOK(t, p0, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "raw"},
		})
		_, _ = waitForEvent(t, p1, "process_session", 3*time.Second)

		mustCallOK(t, cons, "cancel", map[string]any{"session": sessID})
		e1, _ := waitForEvent(t, p1, "ended", 3*time.Second)
		e0, _ := waitForEvent(t, p0, "ended", 3*time.Second)
		if e1.Obj["code"] != "user_cancelled" || e0.Obj["code"] != "user_cancelled" {
			t.Fatalf("expected ended(user_cancelled) on both P1 and P0, got p1=%s p0=%s", string(e1.Raw), string(e0.Raw))
		}
	})

	t.Run("consumer_disconnect_emits_ended_to_p1_and_p0", func(t *testing.T) {
		p0 := dialDirect(t, provSock)
		p1 := dialDirect(t, provSock)
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)

		helloProviderWithRole(t, p0, "CDrop Cap", "capture", allCoreFeatures())
		helloProviderWithRole(t, p1, "CDrop Proc", "processor", []string{"context"})
		helloConsumer(t, cons, "org.conformance.cdrop", "CDrop", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, p0, cons, app.PID, "app-cdrop", nil)
		mustCallOK(t, p0, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "raw"},
		})
		_, _ = waitForEvent(t, p1, "process_session", 3*time.Second)

		_ = cons.Close()
		e1, _ := waitForEvent(t, p1, "ended", 3*time.Second)
		e0, _ := waitForEvent(t, p0, "ended", 3*time.Second)
		if e1.Obj["code"] != "consumer_disconnected" || e0.Obj["code"] != "consumer_disconnected" {
			t.Fatalf("expected ended(consumer_disconnected) on both P1 and P0, got p1=%s p0=%s", string(e1.Raw), string(e0.Raw))
		}
	})
}
