package ddpconformance

import (
	"testing"
	"time"
)

// TestLive_Sec6_Start_FocusBeforeSessionState_And_ConflictCodes verifies RFC-DRAFT §6.2 & §9.2:
// focus is checked BEFORE session state (preventing background session snooping),
// another app or uncaptured session returns other_dictation_active (never transferring),
// own app returns invalid_state, Processing does NOT block start, and no Provider returns provider_unavailable.
func TestLive_Sec6_Start_FocusBeforeSessionState_And_ConflictCodes(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	appA := StartPeerProc(t, consSock)
	appB := StartPeerProc(t, consSock)
	consA := appA.Dial(t)
	consB := appB.Dial(t)
	helloConsumer(t, consA, "org.conformance.appA", "App A", allCoreFeatures())
	helloConsumer(t, consB, "org.conformance.appB", "App B", allCoreFeatures())

	// 1. No Provider connected: unfocused -> not_focused; focused -> provider_unavailable.
	cfg.FocusClear(t)
	mustCallError(t, consA, "start", nil, "not_focused")
	cfg.FocusSet(t, appA.PID, "app-a")
	mustCallError(t, consA, "start", nil, "provider_unavailable")

	// Connect Provider and start session owned by App A.
	prov := dialDirect(t, provSock)
	helloProvider(t, prov, "StartTest Prov", allCoreFeatures())
	sessA, _, _ := startCapturedSession(t, cfg, prov, consA, appA.PID, "app-a", nil)

	// 2. Unfocused App B calling start while App A captures MUST get not_focused (NOT other_dictation_active!).
	mustCallError(t, consB, "start", nil, "not_focused")

	// 3. Focused App A calling start while App A owns Capturing session -> invalid_state.
	mustCallError(t, consA, "start", nil, "invalid_state")

	// 4. Focused App B calling start while App A owns Capturing session -> other_dictation_active (no transfer!).
	cfg.FocusSet(t, appB.PID, "app-b")
	mustCallError(t, consB, "start", nil, "other_dictation_active")
	if err := consA.ExpectNoFrame(150 * time.Millisecond); err != nil {
		t.Fatalf("start conflict unexpectedly affected owning App A: %v", err)
	}

	// 5. Move sessA to Processing -> App B calling start NOW SUCCEEDS!
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessA,
		"status":  map[string]any{"phase": "processing", "state": "ok"},
	})
	_, _ = waitForEvent(t, consA, "status", 3*time.Second)

	sessB, _, _ := startCapturedSession(t, cfg, prov, consB, appB.PID, "app-b", nil)
	mustCallOK(t, consB, "cancel", map[string]any{"session": sessB})
	_, _ = waitForEvent(t, prov, "ended", 3*time.Second)
	mustCallOK(t, consA, "cancel", map[string]any{"session": sessA})
	_, _ = waitForEvent(t, prov, "ended", 3*time.Second)

	// 6. Uncaptured session active -> focused Consumer `start` MUST return other_dictation_active.
	cfg.FocusClear(t)
	beginOK, _ := mustCallOK(t, prov, "begin", nil)
	uncapSess := beginOK["session"].(string)
	_, _ = waitForEvent(t, prov, "target_updated", 3*time.Second)

	cfg.FocusSet(t, appA.PID, "app-a")
	mustCallError(t, consA, "start", nil, "other_dictation_active")
	mustCallOK(t, prov, "cancel", map[string]any{"session": uncapSess})
}

// TestLive_Sec6_Start_TargetRetention_ProviderReject_And_Timeout verifies RFC-DRAFT §6.2 & §8.3:
// target retention across focus shift during Starting, Provider start_result(false) -> provider_unavailable,
// and START_TIMEOUT (5 s) -> Provider ended(timeout) + Consumer provider_unavailable.
func TestLive_Sec6_Start_TargetRetention_ProviderReject_And_Timeout(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	helloProvider(t, prov, "StartEdge Prov", allCoreFeatures())

	appA := StartPeerProc(t, consSock)
	consA := appA.Dial(t)
	helloConsumer(t, consA, "org.conformance.retain", "Retain App", allCoreFeatures())

	// 1. Target retention across focus shift during Starting.
	cfg.FocusSet(t, appA.PID, "app-retain")
	startID, err := consA.SendCmd("start", nil)
	if err != nil {
		t.Fatalf("send start: %v", err)
	}
	startEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
	sessID := startEv.Obj["session"].(string)

	// Shift focus away BEFORE Provider replies start_result(true)!
	cfg.FocusClear(t)
	mustCallOK(t, prov, "start_result", map[string]any{"session": sessID, "accepted": true})
	reply, _, err := consA.ReadReply(startID, 3*time.Second)
	if err != nil {
		t.Fatalf("read start reply after focus shift: %v", err)
	}
	expectOK(t, reply)
	mustCallOK(t, consA, "cancel", map[string]any{"session": sessID})
	_, _ = waitForEvent(t, prov, "ended", 3*time.Second)

	// 2. Provider rejects start_result(accepted: false) -> Consumer receives provider_unavailable.
	cfg.FocusSet(t, appA.PID, "app-retain")
	startID2, err := consA.SendCmd("start", nil)
	if err != nil {
		t.Fatalf("send start 2: %v", err)
	}
	startEv2, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
	mustCallOK(t, prov, "start_result", map[string]any{
		"session":  startEv2.Obj["session"],
		"accepted": false,
		"message":  "Microphone busy",
	})
	reply2, _, err := consA.ReadReply(startID2, 3*time.Second)
	if err != nil {
		t.Fatalf("read start 2 reply: %v", err)
	}
	expectError(t, reply2, "provider_unavailable")

	// 3. START_TIMEOUT (5 s) when Provider never sends start_result.
	t.Run("start_timeout_5s", func(t *testing.T) {
		skipIfShortTimeout(t, "START_TIMEOUT (5 s)")
		cfg.FocusSet(t, appA.PID, "app-retain")
		startID3, err := consA.SendCmd("start", nil)
		if err != nil {
			t.Fatalf("send start 3: %v", err)
		}
		startEv3, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
		sess3 := startEv3.Obj["session"].(string)

		reply3, _, err := consA.ReadReply(startID3, StartTimeout+3*time.Second)
		if err != nil {
			t.Fatalf("read start 3 reply on START_TIMEOUT: %v", err)
		}
		expectError(t, reply3, "provider_unavailable")

		ended, _ := waitForEvent(t, prov, "ended", 3*time.Second)
		if ended.Obj["session"] != sess3 || ended.Obj["code"] != "timeout" {
			t.Fatalf("expected Provider ended(timeout) on START_TIMEOUT, got %s", string(ended.Raw))
		}
	})
}

// TestLive_Sec6_Offer_Accept_Decline_Siblings_And_Timeout verifies RFC-DRAFT §6.2:
// initial offer with per-connection features, focus shift NOT expiring offer,
// sibling connection offer_expired on accept, duplicate accept -> invalid_state,
// decline -> target_updated(captured: false, features: []), and OFFER_TIMEOUT (5 s).
func TestLive_Sec6_Offer_Accept_Decline_Siblings_And_Timeout(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	helloProvider(t, prov, "Offer Prov", allCoreFeatures())

	// Same PeerProc -> same PID / Application Instance -> two sibling Consumer connections.
	appA := StartPeerProc(t, consSock)
	c1 := appA.Dial(t)
	c2 := appA.Dial(t)
	_, c1Feats := helloConsumer(t, c1, "org.conformance.sib", "Sibling App", []string{"visualization", "context"})
	_, c2Feats := helloConsumer(t, c2, "org.conformance.sib", "Sibling App", []string{"live_transcript"})

	appB := StartPeerProc(t, consSock)
	cB := appB.Dial(t)
	helloConsumer(t, cB, "org.conformance.other", "Other App", allCoreFeatures())

	// 1. Focus App A -> Provider begin -> offer issued -> focus shift does NOT expire offer.
	cfg.FocusSet(t, appA.PID, "app-sib")
	beginOK, _ := mustCallOK(t, prov, "begin", nil)
	sess1 := beginOK["session"].(string)

	offer1, _ := waitForEvent(t, c1, "offer", 3*time.Second)
	if offer1.Obj["session"] != sess1 {
		t.Fatalf("c1 offer session mismatch: %s", string(offer1.Raw))
	}
	offer1Feats, _ := extractStringList(offer1.Obj["features"], "offer.features")
	if !SameFeatureSet(offer1Feats, c1Feats) {
		t.Fatalf("c1 offer features=%v, want %v", offer1Feats, c1Feats)
	}

	// Check whether Broker fanned out offer to sibling c2 (MAY per §6.2).
	var c2GotOffer bool
	if f2, err := c2.ReadFrame(250 * time.Millisecond); err == nil && f2.Kind == EnvelopeEvent && f2.Event == "offer" {
		c2GotOffer = true
		f2Feats, _ := extractStringList(f2.Obj["features"], "c2 offer.features")
		if !SameFeatureSet(f2Feats, c2Feats) {
			t.Fatalf("c2 offer features=%v, want %v", f2Feats, c2Feats)
		}
	}

	// Shift focus away to App B -> offer MUST NOT expire, and App B MUST NOT receive offer (§6.2).
	cfg.FocusSet(t, appB.PID, "app-other")
	if err := cB.ExpectNoFrame(200 * time.Millisecond); err != nil {
		t.Fatalf("offer must never be re-issued on later focus change: %v", err)
	}
	// Non-offered App B calling accept/decline MUST fail unknown_session.
	mustCallError(t, cB, "accept", map[string]any{"session": sess1}, "unknown_session")
	mustCallError(t, cB, "decline", map[string]any{"session": sess1}, "unknown_session")

	// c1 accepts even after focus shifted away!
	snap, _ := mustCallOK(t, c1, "accept", map[string]any{"session": sess1})
	if _, _, err := ValidateSessionSnapshot(snap); err != nil {
		t.Fatalf("invalid SessionSnapshot on accept: %v", err)
	}
	// Duplicate accept or decline by owner -> invalid_state (§6.2).
	mustCallError(t, c1, "accept", map[string]any{"session": sess1}, "invalid_state")
	mustCallError(t, c1, "decline", map[string]any{"session": sess1}, "invalid_state")

	// Sibling c2 (if offered) MUST receive ended(offer_expired).
	if c2GotOffer {
		exp, _ := waitForEvent(t, c2, "ended", 3*time.Second)
		if exp.Obj["session"] != sess1 || exp.Obj["code"] != "offer_expired" {
			t.Fatalf("expected sibling c2 ended(offer_expired), got %s", string(exp.Raw))
		}
		mustCallError(t, c2, "accept", map[string]any{"session": sess1}, "unknown_session")
	}

	tu, _ := waitForEvent(t, prov, "target_updated", 3*time.Second)
	if err := ValidateTargetBinding(tu.Obj); err != nil {
		t.Fatalf("invalid target_updated on accept: %v", err)
	}
	if tu.Obj["session"] != sess1 || tu.Obj["captured"] != true {
		t.Fatalf("expected target_updated(captured:true), got %s", string(tu.Raw))
	}
	mustCallOK(t, prov, "cancel", map[string]any{"session": sess1})
	_, _ = waitForEvent(t, c1, "ended", 3*time.Second)

	// 2. Single Consumer declines -> Provider receives target_updated(captured: false, features: []).
	cfg.FocusSet(t, appB.PID, "app-other")
	beginOK2, _ := mustCallOK(t, prov, "begin", nil)
	sess2 := beginOK2["session"].(string)
	_, _ = waitForEvent(t, cB, "offer", 3*time.Second)
	mustCallOK(t, cB, "decline", map[string]any{"session": sess2})
	tu2, _ := waitForEvent(t, prov, "target_updated", 3*time.Second)
	if err := ValidateTargetBinding(tu2.Obj); err != nil {
		t.Fatalf("invalid target_updated on decline: %v", err)
	}
	if tu2.Obj["captured"] != false {
		t.Fatalf("expected target_updated(captured:false, features:[]), got %s", string(tu2.Raw))
	}
	mustCallOK(t, prov, "cancel", map[string]any{"session": sess2})

	// 3. OFFER_TIMEOUT (5 s): unanswered offer expires cleanly.
	t.Run("offer_timeout_5s", func(t *testing.T) {
		skipIfShortTimeout(t, "OFFER_TIMEOUT (5 s)")
		cfg.FocusSet(t, appB.PID, "app-other")
		beginOK3, _ := mustCallOK(t, prov, "begin", nil)
		sess3 := beginOK3["session"].(string)
		_, _ = waitForEvent(t, cB, "offer", 3*time.Second)

		exp, _ := waitForEvent(t, cB, "ended", OfferTimeout+3*time.Second)
		if exp.Obj["session"] != sess3 || exp.Obj["code"] != "offer_expired" {
			t.Fatalf("expected ended(offer_expired), got %s", string(exp.Raw))
		}
		tu3, _ := waitForEvent(t, prov, "target_updated", 3*time.Second)
		if err := ValidateTargetBinding(tu3.Obj); err != nil {
			t.Fatalf("invalid target_updated on OFFER_TIMEOUT: %v", err)
		}
		if tu3.Obj["session"] != sess3 || tu3.Obj["captured"] != false {
			t.Fatalf("expected target_updated(captured:false), got %s", string(tu3.Raw))
		}
		mustCallOK(t, prov, "cancel", map[string]any{"session": sess3})
	})
}

// TestLive_Sec6_Offer_FastComplete_BufferedTranscript verifies RFC-DRAFT §6.2 & §7.4:
// when complete arrives while pending_offers is non-empty, Broker buffers pending_transcript
// in Delivering; accept omits context on target_updated, reports status.phase="processing",
// and immediately delivers transcript; decline/timeout emits finished(applied: false).
func TestLive_Sec6_Offer_FastComplete_BufferedTranscript(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	helloProvider(t, prov, "FastComplete Prov", allCoreFeatures())

	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)
	_, consFeats := helloConsumer(t, cons, "org.conformance.fast", "Fast App", allCoreFeatures())

	t.Run("accept_omits_context_and_delivers_transcript", func(t *testing.T) {
		cfg.FocusSet(t, app.PID, "app-fast")
		beginOK, _ := mustCallOK(t, prov, "begin", nil)
		sessID := beginOK["session"].(string)
		_, _ = waitForEvent(t, cons, "offer", 3*time.Second)

		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Fast buffered text"},
		})

		acceptFields := map[string]any{"session": sessID}
		if HasFeature(consFeats, "context") {
			acceptFields["context"] = map[string]any{"field_kind": "chat", "before_cursor": "omit me in Delivering"}
		}
		snap, evs := mustCallOK(t, cons, "accept", acceptFields)
		if _, _, err := ValidateSessionSnapshot(snap); err != nil {
			t.Fatalf("invalid SessionSnapshot: %v", err)
		}
		if snap["status"].(map[string]any)["phase"] != "processing" {
			t.Fatalf("expected status.phase=processing when complete buffered during pending_offers, got %v", snap["status"])
		}
		if len(evs) != 0 {
			t.Fatalf("expected transcript AFTER accept reply, got %d events before reply", len(evs))
		}

		// Provider target_updated MUST omit context (or null) because phase == Delivering (§6.2).
		tu, _ := waitForEvent(t, prov, "target_updated", 3*time.Second)
		if tu.Obj["captured"] != true || tu.Obj["context"] != nil {
			t.Fatalf("expected target_updated(captured:true) omitting context in Delivering, got %s", string(tu.Raw))
		}

		tr := readNextEvent(t, cons, 3*time.Second)
		if tr.Event != "transcript" || tr.Obj["transcript"].(map[string]any)["text"] != "Fast buffered text" {
			t.Fatalf("expected immediate buffered transcript after accept, got %s", string(tr.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
		fin, _ := waitForEvent(t, prov, "finished", 3*time.Second)
		if fin.Obj["applied"] != true {
			t.Fatalf("expected finished(applied:true), got %s", string(fin.Raw))
		}
	})

	t.Run("decline_while_buffered_emits_finished_false", func(t *testing.T) {
		cfg.FocusSet(t, app.PID, "app-fast")
		beginOK, _ := mustCallOK(t, prov, "begin", nil)
		sessID := beginOK["session"].(string)
		_, _ = waitForEvent(t, cons, "offer", 3*time.Second)

		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Declined buffered text"},
		})
		mustCallOK(t, cons, "decline", map[string]any{"session": sessID})

		fin, _ := waitForEvent(t, prov, "finished", 3*time.Second)
		if fin.Obj["session"] != sessID || fin.Obj["applied"] != false {
			t.Fatalf("expected finished(applied:false) when buffered offer declined, got %s", string(fin.Raw))
		}
	})

	t.Run("offer_timeout_while_buffered_emits_finished_false", func(t *testing.T) {
		skipIfShortTimeout(t, "OFFER_TIMEOUT (5 s) while buffered")
		cfg.FocusSet(t, app.PID, "app-fast")
		beginOK, _ := mustCallOK(t, prov, "begin", nil)
		sessID := beginOK["session"].(string)
		_, _ = waitForEvent(t, cons, "offer", 3*time.Second)

		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Expired buffered text"},
		})

		exp, _ := waitForEvent(t, cons, "ended", OfferTimeout+3*time.Second)
		if exp.Obj["session"] != sessID || exp.Obj["code"] != "offer_expired" {
			t.Fatalf("expected ended(offer_expired), got %s", string(exp.Raw))
		}
		fin, _ := waitForEvent(t, prov, "finished", 3*time.Second)
		if fin.Obj["session"] != sessID || fin.Obj["applied"] != false {
			t.Fatalf("expected finished(applied:false) on buffered OFFER_TIMEOUT, got %s", string(fin.Raw))
		}
	})
}

// TestLive_Sec6_QueryActive_ActiveCleared_And_AntiProbing verifies RFC-DRAFT §6.3 & §9.2:
// strict scoping to external captured Capturing session with empty pending_offers,
// single query_active within FOCUS_QUERY_WINDOW (2 s), shared Application Instance budget,
// not_focused leaves budget untouched, parameterless active_cleared, and focus-loss cancellation.
func TestLive_Sec6_QueryActive_ActiveCleared_And_AntiProbing(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	helloProvider(t, prov, "Query Prov", allCoreFeatures())

	appA := StartPeerProc(t, consSock)
	appB := StartPeerProc(t, consSock)
	cA := appA.Dial(t)
	cB1 := appB.Dial(t)
	cB2 := appB.Dial(t) // Sibling connection in App B (same PID / Application Instance).
	helloConsumer(t, cA, "org.conformance.qaA", "QA App A", allCoreFeatures())
	helloConsumer(t, cB1, "org.conformance.qaB", "QA App B", allCoreFeatures())
	helloConsumer(t, cB2, "org.conformance.qaB", "QA App B", allCoreFeatures())

	// 1. Unfocused -> not_focused (budget untouched!).
	cfg.FocusClear(t)
	mustCallError(t, cB1, "query_active", nil, "not_focused")

	// 2. Gaining focus with no active session -> { active: false }, then 2nd call -> query_unavailable,
	// and sibling cB2 in same Application Instance ALSO gets query_unavailable!
	cfg.FocusSet(t, appB.PID, "app-qaB")
	okNoSess, _ := mustCallOK(t, cB1, "query_active", nil)
	if okNoSess["active"] != false {
		t.Fatalf("expected active:false with no session, got %v", okNoSess)
	}
	mustCallError(t, cB1, "query_active", nil, "query_unavailable")
	mustCallError(t, cB2, "query_active", nil, "query_unavailable")

	// 3. Own app capturing -> active: false.
	sessA, _, _ := startCapturedSession(t, cfg, prov, cA, appA.PID, "app-qaA", nil)
	okOwn, _ := mustCallOK(t, cA, "query_active", nil)
	if okOwn["active"] != false {
		t.Fatalf("own Capturing session MUST NOT report active:true, got %v", okOwn)
	}

	// 4. External Capturing session -> App B gains focus -> { active: true } (only "active" key!).
	cfg.FocusSet(t, appB.PID, "app-qaB")
	okExt, _ := mustCallOK(t, cB1, "query_active", nil)
	if okExt["active"] != true {
		t.Fatalf("expected active:true for external Capturing session, got %v", okExt)
	}
	if len(okExt) != 1 {
		t.Fatalf("query_active reply MUST contain only 'active' (no owner/session metadata), got %v", okExt)
	}

	// 5. While App B stays focused, App A moves to Processing -> App B receives parameterless active_cleared!
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessA,
		"status":  map[string]any{"phase": "processing", "state": "ok"},
	})
	_, _ = waitForEvent(t, cA, "status", 3*time.Second)

	cleared, _ := waitForEvent(t, cB1, "active_cleared", 3*time.Second)
	if len(cleared.Obj) != 1 {
		t.Fatalf("active_cleared MUST be parameterless (no session/owner fields), got %s", string(cleared.Raw))
	}

	// 6. External Processing session -> fresh focus acquisition reports active: false!
	cfg.FocusClear(t)
	cfg.FocusSet(t, appB.PID, "app-qaB")
	okProc, _ := mustCallOK(t, cB1, "query_active", nil)
	if okProc["active"] != false {
		t.Fatalf("Processing session MUST report active:false, got %v", okProc)
	}
	mustCallOK(t, prov, "cancel", map[string]any{"session": sessA})
	_, _ = waitForEvent(t, cA, "ended", 3*time.Second)

	// 7. Uncaptured session (with pending_offers empty) -> active: false!
	cfg.FocusClear(t)
	beginUncap, _ := mustCallOK(t, prov, "begin", nil)
	uncapID := beginUncap["session"].(string)
	_, _ = waitForEvent(t, prov, "target_updated", 3*time.Second)
	cfg.FocusSet(t, appB.PID, "app-qaB")
	okUncap, _ := mustCallOK(t, cB1, "query_active", nil)
	if okUncap["active"] != false {
		t.Fatalf("uncaptured session MUST report active:false, got %v", okUncap)
	}
	mustCallOK(t, prov, "cancel", map[string]any{"session": uncapID})

	// 8. Pending offer session (target == null, pending_offers non-empty) -> active: false!
	cfg.FocusSet(t, appA.PID, "app-qaA")
	beginPend, _ := mustCallOK(t, prov, "begin", nil)
	pendID := beginPend["session"].(string)
	_, _ = waitForEvent(t, cA, "offer", 3*time.Second)
	cfg.FocusSet(t, appB.PID, "app-qaB")
	okPend, _ := mustCallOK(t, cB1, "query_active", nil)
	if okPend["active"] != false {
		t.Fatalf("session with non-empty pending_offers MUST report active:false, got %v", okPend)
	}
	mustCallOK(t, prov, "cancel", map[string]any{"session": pendID})
	_, _ = waitForEvent(t, cA, "ended", 3*time.Second)

	// 9. Focus loss cancels active_cleared subscription silently.
	sessA2, _, _ := startCapturedSession(t, cfg, prov, cA, appA.PID, "app-qaA", nil)
	cfg.FocusSet(t, appB.PID, "app-qaB")
	okExt2, _ := mustCallOK(t, cB1, "query_active", nil)
	if okExt2["active"] != true {
		t.Fatalf("expected active:true, got %v", okExt2)
	}
	// Focus leaves B before A cancels -> B MUST NOT receive active_cleared!
	cfg.FocusClear(t)
	mustCallOK(t, prov, "cancel", map[string]any{"session": sessA2})
	_, _ = waitForEvent(t, cA, "ended", 3*time.Second)
	if err := cB1.ExpectNoFrame(250 * time.Millisecond); err != nil {
		t.Fatalf("focus loss must silently cancel active_cleared subscription: %v", err)
	}

	// 10. FOCUS_QUERY_WINDOW (2 s): waiting past 2 s after focus acquisition returns query_unavailable.
	t.Run("focus_query_window_2s_expiry", func(t *testing.T) {
		cfg.FocusClear(t)
		cfg.FocusSet(t, appB.PID, "app-qaB")
		time.Sleep(FocusQueryWindow + 300*time.Millisecond)
		mustCallError(t, cB1, "query_active", nil, "query_unavailable")
	})

	// 11. Internal window switch within same App Instance MUST NOT reset budget (optional hook).
	t.Run("internal_window_switch_does_not_reset_budget", func(t *testing.T) {
		cfg.FocusClear(t)
		cfg.FocusSet(t, appB.PID, "app-qaB")
		mustCallOK(t, cB1, "query_active", nil)
		cfg.FocusInternalSwitch(t, appB.PID, "app-qaB")
		mustCallError(t, cB1, "query_active", nil, "query_unavailable")
	})

	// 12. Multi-PID Application Instance shares query_active budget (optional hook).
	t.Run("multi_pid_app_instance_shares_budget", func(t *testing.T) {
		appM1 := StartPeerProc(t, consSock)
		appM2 := StartPeerProc(t, consSock)
		cM1 := appM1.Dial(t)
		cM2 := appM2.Dial(t)
		helloConsumer(t, cM1, "org.conformance.mpid", "MultiPID", nil)
		helloConsumer(t, cM2, "org.conformance.mpid", "MultiPID", nil)

		cfg.FocusGroupPIDs(t, "app-multipid", appM1.PID, appM2.PID)
		cfg.FocusSet(t, appM1.PID, "app-multipid")
		mustCallOK(t, cM1, "query_active", nil)
		mustCallError(t, cM2, "query_active", nil, "query_unavailable")
	})
}

// TestLive_Sec6_Claim_Transfer_AntiProbing_And_ContextClearing verifies RFC-DRAFT §6.3:
// unfocused claim -> not_focused (budget untouched), single failed-claim probe per focus stay
// (shared across Application Instance), rejecting prior pending_end with invalid_state,
// emitting ended(transferred) without caller identity, emitting target_updated clearing prior
// context, returning SessionSnapshot with latest_transcript, and suppressing active_cleared on claimer.
func TestLive_Sec6_Claim_Transfer_AntiProbing_And_ContextClearing(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	_, provFeats := helloProvider(t, prov, "Claim Prov", allCoreFeatures())

	appA := StartPeerProc(t, consSock)
	appB := StartPeerProc(t, consSock)
	cA := appA.Dial(t)
	cB1 := appB.Dial(t)
	cB2 := appB.Dial(t)
	_, cAFeats := helloConsumer(t, cA, "org.conformance.claimA", "Claim App A", allCoreFeatures())
	_, cBFeats := helloConsumer(t, cB1, "org.conformance.claimB", "Claim App B", allCoreFeatures())
	helloConsumer(t, cB2, "org.conformance.claimB", "Claim App B", allCoreFeatures())

	hasCtx := HasFeature(provFeats, "context") && HasFeature(cAFeats, "context")
	hasLT := HasFeature(provFeats, "live_transcript") && HasFeature(cAFeats, "live_transcript") && HasFeature(cBFeats, "live_transcript")
	hasEnd := HasFeature(provFeats, "end_intent") && HasFeature(cAFeats, "end_intent")

	// 1. Unfocused claim -> not_focused (does NOT spend probe budget).
	cfg.FocusClear(t)
	mustCallError(t, cB1, "claim", nil, "not_focused")

	// 2. Single failed-claim probe per focus stay: B fails claim when nothing active, then even if
	// App A begins capturing during B's same focus stay, B (and sibling B2) STILL get claim_unavailable!
	cfg.FocusSet(t, appB.PID, "app-claimB")
	mustCallError(t, cB1, "claim", nil, "claim_unavailable")
	mustCallError(t, cB2, "claim", nil, "claim_unavailable")

	// 3. Full transfer: A starts Capturing session with context, Provider sends live_transcript,
	// A sends `end` (leaving pending_end in flight!).
	var initCtx map[string]any
	if hasCtx {
		initCtx = map[string]any{
			"field_kind":    "email",
			"before_cursor": "Confidential from App A",
		}
	}
	sessID, _, _ := startCapturedSession(t, cfg, prov, cA, appA.PID, "app-claimA", initCtx)
	if hasLT {
		mustCallOK(t, prov, "live_transcript", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"revision": 1, "stable": "Transfer me ", "tentative": "now"},
		})
		_, _ = waitForEvent(t, cA, "live_transcript", 3*time.Second)
	}

	var endID uint32
	if hasEnd {
		var err error
		endID, err = cA.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("App A send end: %v", err)
		}
		_, _ = waitForEvent(t, prov, "end_requested", 3*time.Second)
	}

	// Prior owner A sends a context update right before App B claims without draining Provider first.
	// Broker MUST either have flushed it before target_updated or dropped it when enqueuing
	// target_updated (§3.5, §6.3), and MUST NEVER deliver A's stale context AFTER target_updated.
	if hasCtx {
		mustCallOK(t, cA, "context", map[string]any{
			"session": sessID,
			"context": map[string]any{"field_kind": "email", "before_cursor": "Stale A context"},
		})
	}

	// App B gains fresh focus, calls query_active (registers active_cleared), then calls claim (no context).
	cfg.FocusSet(t, appB.PID, "app-claimB")
	qaOK, _ := mustCallOK(t, cB1, "query_active", nil)
	if qaOK["active"] != true {
		t.Fatalf("expected active:true before claim, got %v", qaOK)
	}

	snapB, evsB := mustCallOK(t, cB1, "claim", nil)
	if _, _, err := ValidateSessionSnapshot(snapB); err != nil {
		t.Fatalf("invalid SessionSnapshot on claim: %v", err)
	}
	if snapB["session"] != sessID {
		t.Fatalf("claim snapshot session=%v, want %s", snapB["session"], sessID)
	}
	if hasLT {
		ltSnap, ok := snapB["latest_transcript"].(map[string]any)
		if !ok || ltSnap == nil || ltSnap["stable"] != "Transfer me " {
			t.Fatalf("expected latest_transcript preserved on claim snapshot, got %v", snapB["latest_transcript"])
		}
	}
	// Successful claimer MUST NEVER receive active_cleared (§6.3).
	for _, ev := range evsB {
		if ev.Event == "active_cleared" {
			t.Fatalf("active_cleared MUST NEVER be sent to the connection whose claim succeeded")
		}
	}
	if err := cB1.ExpectNoFrame(150 * time.Millisecond); err != nil {
		t.Fatalf("unexpected event (such as active_cleared) delivered to claimer: %v", err)
	}

	// Prior owner A MUST get ApiError(invalid_state) for pending_end AND ended(transferred) without B's identity!
	var endedA *Frame
	if hasEnd {
		endReply, evsA, err := cA.ReadReply(endID, 3*time.Second)
		if err != nil {
			t.Fatalf("read A pending_end reply after claim: %v", err)
		}
		expectError(t, endReply, "invalid_state")
		for _, ev := range evsA {
			if ev.Event == "ended" {
				endedA = ev
			}
		}
	}
	if endedA == nil {
		endedA, _ = waitForEvent(t, cA, "ended", 3*time.Second)
	}
	if err := ValidateEndedEvent(endedA.Obj); err != nil {
		t.Fatalf("invalid ended event on transfer: %v", err)
	}
	if endedA.Obj["session"] != sessID || endedA.Obj["code"] != "transferred" {
		t.Fatalf("expected ended(transferred) to prior owner A, got %s", string(endedA.Raw))
	}
	// Must not expose caller identity fields.
	for _, forbidden := range []string{"target", "application", "claimer", "new_owner", "pid"} {
		if _, exists := endedA.Obj[forbidden]; exists {
			t.Fatalf("ended(transferred) leaked caller identity key %q: %s", forbidden, string(endedA.Raw))
		}
	}

	// Provider MUST receive target_updated(captured:true) with context omitted/null (clearing App A's context!),
	// and MUST NOT receive A's stale context event AFTER target_updated.
	tu, _ := waitForEvent(t, prov, "target_updated", 3*time.Second)
	if err := ValidateTargetBinding(tu.Obj); err != nil {
		t.Fatalf("invalid target_updated on claim: %v", err)
	}
	if tu.Obj["session"] != sessID || tu.Obj["captured"] != true || tu.Obj["context"] != nil {
		t.Fatalf("expected target_updated(captured:true) clearing prior context, got %s", string(tu.Raw))
	}
	assertNoPIDInTarget(t, tu.Obj, appB.PID)
	if err := prov.ExpectNoFrame(150 * time.Millisecond); err != nil {
		t.Fatalf("stale context from prior owner arrived AFTER target_updated: %v", err)
	}

	// Claim back into App A (with explicit context when negotiated) -> target_updated MUST deliver App A's new context.
	cfg.FocusSet(t, appA.PID, "app-claimA")
	claimBackFields := map[string]any{}
	if hasCtx {
		claimBackFields["context"] = map[string]any{"field_kind": "chat", "before_cursor": "Back in A"}
	}
	snapA2, _ := mustCallOK(t, cA, "claim", claimBackFields)
	if snapA2["session"] != sessID {
		t.Fatalf("claim back session mismatch: %v", snapA2)
	}
	_, _ = waitForEvent(t, cB1, "ended", 3*time.Second)
	tuA2, _ := waitForEvent(t, prov, "target_updated", 3*time.Second)
	if err := ValidateTargetBinding(tuA2.Obj); err != nil {
		t.Fatalf("invalid target_updated on claim with context: %v", err)
	}
	if hasCtx {
		if ctxMap, ok := tuA2.Obj["context"].(map[string]any); !ok || ctxMap["before_cursor"] != "Back in A" {
			t.Fatalf("expected claim context relayed in target_updated, got %s", string(tuA2.Raw))
		}
	}

	// Prior owner B no longer owns session -> unknown_session.
	mustCallError(t, cB1, "cancel", map[string]any{"session": sessID}, "unknown_session")

	// New owner A receives final transcript and acks cleanly.
	mustCallOK(t, prov, "complete", map[string]any{
		"session":    sessID,
		"transcript": map[string]any{"text": "Delivered to A"},
	})
	trA, _ := waitForEvent(t, cA, "transcript", 3*time.Second)
	if trA.Obj["session"] != sessID {
		t.Fatalf("expected transcript on A, got %s", string(trA.Raw))
	}
	mustCallOK(t, cA, "ack", map[string]any{"session": sessID, "applied": true})
	fin, _ := waitForEvent(t, prov, "finished", 3*time.Second)
	if fin.Obj["applied"] != true {
		t.Fatalf("expected finished(applied:true), got %s", string(fin.Raw))
	}
}

// TestLive_Sec6_EndIntent_DirectReply_AutoAccept_Reject_Timeout_Interrupt verifies RFC-DRAFT §6.4:
// resolve_end accept/reject, concurrent end -> invalid_state, permitted while stalled & unfocused,
// auto-accept ordering on status(processing) and complete (end reply BEFORE event!),
// END_INTENT_TIMEOUT (5 s), and invalid_state on cancel.
func TestLive_Sec6_EndIntent_DirectReply_AutoAccept_Reject_Timeout_Interrupt(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	_, pf := helloProvider(t, prov, "End Prov", allCoreFeatures())
	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)
	_, cf := helloConsumer(t, cons, "org.conformance.end", "End App", allCoreFeatures())
	if !HasFeature(pf, "end_intent") || !HasFeature(cf, "end_intent") {
		t.Skip("Broker declined end_intent feature")
	}

	// 1a. resolve_end(accepted: true) while NOT stalled replies { accepted: true } with NO separate status event (§6.4).
	t.Run("accept_when_not_stalled_emits_no_status", func(t *testing.T) {
		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-end", nil)
		endID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send end: %v", err)
		}
		req, _ := waitForEvent(t, prov, "end_requested", 3*time.Second)
		rid, err := parsePositiveSafeInt(req.Obj["request_id"])
		if err != nil {
			t.Fatalf("invalid request_id: %v", err)
		}

		mustCallOK(t, prov, "resolve_end", map[string]any{
			"session": sessID, "request_id": rid, "accepted": true,
		})
		reply, evs, err := cons.ReadReply(endID, 3*time.Second)
		if err != nil {
			t.Fatalf("read end reply: %v", err)
		}
		if len(evs) != 0 {
			t.Fatalf("resolve_end(accepted:true) while not stalled must NOT emit status before reply, got %d events", len(evs))
		}
		if expectOK(t, reply)["accepted"] != true {
			t.Fatalf("expected accepted:true, got %s", string(reply.Raw))
		}
		if err := cons.ExpectNoFrame(150 * time.Millisecond); err != nil {
			t.Fatalf("resolve_end(accepted:true) while not stalled must NOT emit a separate status event: %v", err)
		}
		// Verify session moved to Processing: further end -> invalid_state, backward phase -> invalid_argument.
		mustCallError(t, cons, "end", map[string]any{"session": sessID}, "invalid_state")
		mustCallError(t, prov, "status", map[string]any{
			"session": sessID,
			"status":  map[string]any{"phase": "capturing", "state": "ok"},
		}, "invalid_argument")
		mustCallOK(t, prov, "cancel", map[string]any{"session": sessID})
		_, _ = waitForEvent(t, cons, "ended", 3*time.Second)
	})

	// 1b. Reject, concurrent-end rejection, focus shift, stalled=true -> status(stalled:false) BEFORE accepted:true.
	t.Run("reject_concurrent_stalled_and_accept", func(t *testing.T) {
		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-end", nil)
		// Shift focus away: end MUST still work via target retention!
		cfg.FocusClear(t)

		end1ID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send end 1: %v", err)
		}
		req1, _ := waitForEvent(t, prov, "end_requested", 3*time.Second)
		rid1, err := parsePositiveSafeInt(req1.Obj["request_id"])
		if err != nil {
			t.Fatalf("invalid request_id: %v", err)
		}

		// Concurrent second end while pending_end != null -> invalid_state immediately.
		endDupID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send concurrent end: %v", err)
		}
		dupReply, _, err := cons.ReadReply(endDupID, 2*time.Second)
		if err != nil {
			t.Fatalf("read concurrent end reply: %v", err)
		}
		expectError(t, dupReply, "invalid_state")

		// Provider rejects -> Consumer gets { accepted: false, code: "user_continuing" }, stays Capturing.
		mustCallOK(t, prov, "resolve_end", map[string]any{
			"session":    sessID,
			"request_id": rid1,
			"accepted":   false,
			"code":       "user_continuing",
			"message":    "PTT key still held",
		})
		reply1, _, err := cons.ReadReply(end1ID, 3*time.Second)
		if err != nil {
			t.Fatalf("read end 1 reply: %v", err)
		}
		ok1 := expectOK(t, reply1)
		if ok1["accepted"] != false || ok1["code"] != "user_continuing" {
			t.Fatalf("expected {accepted:false, code:user_continuing}, got %v", ok1)
		}

		// Let session stall (> 1s) and verify `end` is STILL permitted while stalled == true (§6.4)!
		stEv, _ := waitForEvent(t, cons, "status", 2500*time.Millisecond)
		if stEv.Obj["status"].(map[string]any)["stalled"] != true {
			t.Fatalf("expected stalled=true, got %s", string(stEv.Raw))
		}
		end2ID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send end while stalled: %v", err)
		}
		req2, _ := waitForEvent(t, prov, "end_requested", 3*time.Second)
		rid2, _ := parsePositiveSafeInt(req2.Obj["request_id"])
		if rid2 <= rid1 {
			t.Fatalf("expected strictly increasing request_id (%d > %d)", rid2, rid1)
		}

		mustCallOK(t, prov, "resolve_end", map[string]any{
			"session": sessID, "request_id": rid2, "accepted": true,
		})
		// §5.4.3 & §6.4: because stalled cleared true -> false, status(stalled: false) MUST be
		// enqueued BEFORE { "accepted": true }, with no second status event afterwards.
		f1, err := cons.ReadFrame(3 * time.Second)
		if err != nil {
			t.Fatalf("read stall-clearing status frame before end reply: %v", err)
		}
		if f1.Kind != EnvelopeEvent || f1.Event != "status" {
			t.Fatalf("expected status(stalled:false) BEFORE end reply when resolving stalled end, got: %s", string(f1.Raw))
		}
		st1Obj, ok := f1.Obj["status"].(map[string]any)
		if !ok || ValidateSessionStatus(st1Obj) != nil || st1Obj["stalled"] != false {
			t.Fatalf("expected valid SessionStatus with stalled=false before end reply, got: %s", string(f1.Raw))
		}
		f2, err := cons.ReadFrame(3 * time.Second)
		if err != nil {
			t.Fatalf("read end 2 reply after stall-clearing status: %v", err)
		}
		if f2.Kind != EnvelopeOK || f2.ID != end2ID || f2.OK["accepted"] != true {
			t.Fatalf("expected end reply {accepted:true} immediately after status(stalled:false), got: %s", string(f2.Raw))
		}
		if err := cons.ExpectNoFrame(150 * time.Millisecond); err != nil {
			t.Fatalf("unexpected extra event after resolve_end(accepted:true): %v", err)
		}

		// Session is now Processing: another `end` MUST fail invalid_state, visualization invalid_state,
		// backward status.phase -> invalid_argument, and status.phase is "processing".
		mustCallError(t, cons, "end", map[string]any{"session": sessID}, "invalid_state")
		mustCallError(t, prov, "visualization", map[string]any{
			"session": sessID, "frame": map[string]any{"level": 0.1},
		}, "invalid_state")
		mustCallError(t, prov, "status", map[string]any{
			"session": sessID,
			"status":  map[string]any{"phase": "capturing", "state": "ok"},
		}, "invalid_argument")
		stProc, _ := waitForEvent(t, cons, "status", 2500*time.Millisecond)
		stProcObj := stProc.Obj["status"].(map[string]any)
		if stProcObj["phase"] != "processing" || stProcObj["stalled"] != true {
			t.Fatalf("expected status.phase='processing' after resolve_end(accepted:true), got %s", string(stProc.Raw))
		}
		mustCallOK(t, prov, "cancel", map[string]any{"session": sessID})
		_, _ = waitForEvent(t, cons, "ended", 3*time.Second)
	})

	// 2. Auto-accept on status(phase: "processing"): end reply MUST precede status event!
	t.Run("auto_accept_on_status_processing_ordering", func(t *testing.T) {
		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-end", nil)
		endID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send end: %v", err)
		}
		_, _ = waitForEvent(t, prov, "end_requested", 3*time.Second)

		mustCallOK(t, prov, "status", map[string]any{
			"session": sessID,
			"status":  map[string]any{"phase": "processing", "state": "ok"},
		})

		first, err := cons.ReadFrame(3 * time.Second)
		if err != nil {
			t.Fatalf("read first frame on Consumer: %v", err)
		}
		if first.Kind != EnvelopeOK || first.ID != endID || first.OK["accepted"] != true {
			t.Fatalf("end reply {accepted:true} MUST arrive BEFORE status(processing), got: %s", string(first.Raw))
		}
		second := readNextEvent(t, cons, 3*time.Second)
		if second.Event != "status" || second.Obj["status"].(map[string]any)["phase"] != "processing" {
			t.Fatalf("expected status(processing) after end reply, got: %s", string(second.Raw))
		}
		mustCallOK(t, prov, "cancel", map[string]any{"session": sessID})
		_, _ = waitForEvent(t, cons, "ended", 3*time.Second)
	})

	// 3. Auto-accept on complete: end reply MUST precede transcript event!
	t.Run("auto_accept_on_complete_ordering", func(t *testing.T) {
		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-end", nil)
		endID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send end: %v", err)
		}
		_, _ = waitForEvent(t, prov, "end_requested", 3*time.Second)

		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Done directly"},
		})

		first, err := cons.ReadFrame(3 * time.Second)
		if err != nil {
			t.Fatalf("read first frame on Consumer: %v", err)
		}
		if first.Kind != EnvelopeOK || first.ID != endID || first.OK["accepted"] != true {
			t.Fatalf("end reply {accepted:true} MUST arrive BEFORE transcript, got: %s", string(first.Raw))
		}
		second := readNextEvent(t, cons, 3*time.Second)
		if second.Event != "transcript" {
			t.Fatalf("expected transcript immediately after end reply, got: %s", string(second.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
		_, _ = waitForEvent(t, prov, "finished", 3*time.Second)
	})

	// 4. Interrupted by cancel -> pending_end gets ApiError(invalid_state).
	t.Run("interrupted_by_provider_cancel", func(t *testing.T) {
		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-end", nil)
		endID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send end: %v", err)
		}
		_, _ = waitForEvent(t, prov, "end_requested", 3*time.Second)

		mustCallOK(t, prov, "cancel", map[string]any{"session": sessID, "code": "user_cancelled"})
		reply, evs, err := cons.ReadReply(endID, 3*time.Second)
		if err != nil {
			t.Fatalf("read interrupted end reply: %v", err)
		}
		expectError(t, reply, "invalid_state")
		sawEnded := false
		for _, ev := range evs {
			if ev.Event == "ended" && ev.Obj["session"] == sessID {
				sawEnded = true
			}
		}
		if !sawEnded {
			_, _ = waitForEvent(t, cons, "ended", 3*time.Second)
		}
	})

	// 5. END_INTENT_TIMEOUT (5 s): Consumer receives { accepted: false, code: "timeout" } and stays Capturing.
	t.Run("end_intent_timeout_5s", func(t *testing.T) {
		skipIfShortTimeout(t, "END_INTENT_TIMEOUT (5 s)")
		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-end", nil)
		endID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send end: %v", err)
		}
		_, _ = waitForEvent(t, prov, "end_requested", 3*time.Second)

		// Wait for END_INTENT_TIMEOUT (5 s) without calling resolve_end (ReadReply ignores intermediate stall events).
		reply, _, err := cons.ReadReply(endID, EndIntentTimeout+3*time.Second)
		if err != nil {
			t.Fatalf("read end reply after END_INTENT_TIMEOUT: %v", err)
		}
		okObj := expectOK(t, reply)
		if okObj["accepted"] != false || okObj["code"] != "timeout" {
			t.Fatalf("expected {accepted:false, code:timeout}, got %v", okObj)
		}
		// Session MUST stay in Capturing (visualization still succeeds!).
		mustCallOK(t, prov, "visualization", map[string]any{
			"session": sessID, "frame": map[string]any{"level": 0.3},
		})
		mustCallOK(t, prov, "cancel", map[string]any{"session": sessID})
		_, _ = waitForEvent(t, cons, "ended", 3*time.Second)
	})
}

// TestLive_Sec6_Ack_Cancel_And_DeliveryTimeout verifies RFC-DRAFT §6.4 & §8.3:
// ack state guards, ack(applied:true/false), cancel default code user_cancelled,
// cancel rejected in Delivering (invalid_state), and DELIVERY_TIMEOUT (10 s).
func TestLive_Sec6_Ack_Cancel_And_DeliveryTimeout(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	prov := dialDirect(t, provSock)
	helloProvider(t, prov, "AckCancel Prov", allCoreFeatures())
	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)
	helloConsumer(t, cons, "org.conformance.ack", "Ack App", allCoreFeatures())

	// 1. ack and decline invalid in Capturing (owned session); cancel with omitted code defaults to user_cancelled.
	sess1, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-ack", nil)
	mustCallError(t, cons, "ack", map[string]any{"session": sess1, "applied": true}, "invalid_state")
	mustCallError(t, cons, "decline", map[string]any{"session": sess1}, "invalid_state")
	mustCallOK(t, cons, "cancel", map[string]any{"session": sess1})
	ev1, _ := waitForEvent(t, prov, "ended", 3*time.Second)
	if ev1.Obj["session"] != sess1 || ev1.Obj["code"] != "user_cancelled" {
		t.Fatalf("expected default cancel code user_cancelled, got %s", string(ev1.Raw))
	}
	mustCallError(t, cons, "cancel", map[string]any{"session": sess1}, "unknown_session")
	mustCallError(t, cons, "decline", map[string]any{"session": sess1}, "unknown_session")

	// 2. cancel in Delivering -> invalid_state; ack(applied: false, message) -> finished(applied: false, message).
	sess2, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-ack", nil)
	mustCallOK(t, prov, "complete", map[string]any{
		"session":    sess2,
		"transcript": map[string]any{"text": "Cannot insert"},
	})
	_, _ = waitForEvent(t, cons, "transcript", 3*time.Second)
	mustCallError(t, cons, "cancel", map[string]any{"session": sess2}, "invalid_state")
	mustCallOK(t, cons, "ack", map[string]any{
		"session": sess2,
		"applied": false,
		"message": "Read-only field",
	})
	fin2, _ := waitForEvent(t, prov, "finished", 3*time.Second)
	if fin2.Obj["session"] != sess2 || fin2.Obj["applied"] != false || fin2.Obj["message"] != "Read-only field" {
		t.Fatalf("unexpected finished event: %s", string(fin2.Raw))
	}
	mustCallError(t, cons, "ack", map[string]any{"session": sess2, "applied": true}, "unknown_session")

	// 3. DELIVERY_TIMEOUT (10 s): Consumer ignores transcript -> Consumer ended(timeout), Provider finished(applied:false).
	t.Run("delivery_timeout_10s", func(t *testing.T) {
		requireSlowTimeouts(t, cfg, "DELIVERY_TIMEOUT (10 s)")
		sess3, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-ack", nil)
		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sess3,
			"transcript": map[string]any{"text": "Never acked"},
		})
		_, _ = waitForEvent(t, cons, "transcript", 3*time.Second)

		ended3, _ := waitForEvent(t, cons, "ended", DeliveryTimeout+4*time.Second)
		if ended3.Obj["session"] != sess3 || ended3.Obj["code"] != "timeout" {
			t.Fatalf("expected Consumer ended(timeout) on DELIVERY_TIMEOUT, got %s", string(ended3.Raw))
		}
		fin3, _ := waitForEvent(t, prov, "finished", 3*time.Second)
		if fin3.Obj["session"] != sess3 || fin3.Obj["applied"] != false {
			t.Fatalf("expected Provider finished(applied:false) on DELIVERY_TIMEOUT, got %s", string(fin3.Raw))
		}
	})
}
