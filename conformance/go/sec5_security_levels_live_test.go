package ddpconformance

import (
	"slices"
	"testing"
	"time"
)

func expectSecuritySwitch(t *testing.T, prov *Conn) (string, *Frame) {
	t.Helper()
	ev, skipped := waitForEvent(t, prov, "start_session", 3*time.Second)
	if len(skipped) != 0 {
		t.Fatalf("unexpected frames before security_switch start_session: %d", len(skipped))
	}
	if err := ValidateStartSession(ev.Obj); err != nil {
		t.Fatalf("invalid security_switch start_session: %v (raw=%s)", err, string(ev.Raw))
	}
	if ev.Obj["captured"] != false {
		t.Fatalf("security_switch start_session must have captured=false: %s", string(ev.Raw))
	}
	if ev.Obj["target"] != nil || ev.Obj["context"] != nil {
		t.Fatalf("security_switch start_session must omit/null target and context: %s", string(ev.Raw))
	}
	feats, _ := extractStringList(ev.Obj["features"], "start_session.features")
	if len(feats) != 0 {
		t.Fatalf("security_switch start_session must have features=[], got %v", feats)
	}
	if ev.Obj["reason"] != "security_switch" {
		t.Fatalf("security_switch start_session must have reason=\"security_switch\", got %v (raw=%s)", ev.Obj["reason"], string(ev.Raw))
	}
	return ev.Obj["session"].(string), ev
}

// TestLive_Sec5_SecurityLevels_Default_And_InvalidArguments verifies RFC-DRAFT §5.5, §6.1, §6.2,
// and §6.3 without requiring a policy hook:
//   - HelloReply.security_levels defaults to ["online", "offline"]
//   - Unclassified Providers default to security_levels[0] ("online") on offer and SessionSnapshot
//   - Pre-hello set_security fails not_authorized; missing/unknown/invalid min_security on hello,
//     set_security, start, claim (without spending probe budget), and decline fails closed with
//     invalid_argument.
func TestLive_Sec5_SecurityLevels_Default_And_InvalidArguments(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	defaultLevels := []string{"online", "offline"}
	appA := StartPeerProc(t, consSock)
	appB := StartPeerProc(t, consSock)

	// 1. Pre-hello set_security -> not_authorized; bad hello.min_security -> invalid_argument (stays open).
	consA := appA.Dial(t)
	mustCallError(t, consA, "set_security", map[string]any{"min_security": "offline"}, "not_authorized")
	for _, bad := range []any{"nonexistent_level", "UPPER", "", 123} {
		mustCallError(t, consA, "hello", map[string]any{
			"major":        0,
			"minor":        1,
			"application":  map[string]any{"id": "org.conformance.secdef.a", "name": "SecDefA"},
			"min_security": bad,
		}, "invalid_argument")
	}

	// Default Consumer hello MUST announce security_levels == ["online", "offline"].
	_, _, levelsA, hasLevelsA := helloConsumerWithSecurity(t, consA, "org.conformance.secdef.a", "SecDefA", nil, "")
	if !hasLevelsA || !slices.Equal(levelsA, defaultLevels) {
		t.Fatalf("Consumer default HelloReply.security_levels=%v (present=%v), want %v", levelsA, hasLevelsA, defaultLevels)
	}

	// Consumer hello with explicit min_security: null and min_security: "online".
	consB := appB.Dial(t)
	okB, _ := mustCallOK(t, consB, "hello", map[string]any{
		"major":        0,
		"minor":        1,
		"application":  map[string]any{"id": "org.conformance.secdef.b", "name": "SecDefB"},
		"min_security": nil,
	})
	if _, _, err := ValidateHelloReply(okB); err != nil {
		t.Fatalf("invalid HelloReply with min_security:null: %v", err)
	}
	levelsB, hasLevelsB, _ := ExtractSecurityLevels(okB)
	if !hasLevelsB || !slices.Equal(levelsB, defaultLevels) {
		t.Fatalf("Consumer HelloReply.security_levels (min_security:null)=%v, want %v", levelsB, defaultLevels)
	}

	consOn := appA.Dial(t)
	_, _, levelsOn, hasLevelsOn := helloConsumerWithSecurity(t, consOn, "org.conformance.secdef.on", "SecDefOn", nil, "online")
	if !hasLevelsOn || !slices.Equal(levelsOn, defaultLevels) {
		t.Fatalf("Consumer HelloReply.security_levels (min_security:online)=%v, want %v", levelsOn, defaultLevels)
	}
	_ = consOn.Close()

	// Unclassified Provider hello: if security_levels present, must also equal defaultLevels.
	prov := dialDirect(t, provSock)
	okP, _ := mustCallOK(t, prov, "hello", map[string]any{
		"major": 0, "minor": 1, "name": "Unclassified Default ASR",
	})
	if _, _, err := ValidateHelloReply(okP); err != nil {
		t.Fatalf("invalid Provider HelloReply: %v", err)
	}
	if pLevels, hasP, _ := ExtractSecurityLevels(okP); hasP && !slices.Equal(pLevels, defaultLevels) {
		t.Fatalf("Provider default HelloReply.security_levels=%v, want %v", pLevels, defaultLevels)
	}

	// 2. set_security validation: missing min_security key and unknown/invalid values -> invalid_argument.
	mustCallError(t, consA, "set_security", map[string]any{}, "invalid_argument")
	for _, bad := range []any{"quantum_enclave", "Offline", "", 42} {
		mustCallError(t, consA, "set_security", map[string]any{"min_security": bad}, "invalid_argument")
	}
	mustCallOK(t, consA, "set_security", map[string]any{"min_security": "offline"})
	mustCallOK(t, consA, "set_security", map[string]any{"min_security": "online"})
	mustCallOK(t, consA, "set_security", map[string]any{"min_security": nil})

	// 3. Unknown min_security on start -> invalid_argument.
	cfg.FocusSet(t, appA.PID, "app-secdef-a")
	for _, bad := range []any{"nonexistent_level", "BAD", 123} {
		mustCallError(t, consA, "start", map[string]any{"min_security": bad}, "invalid_argument")
	}

	// 4. Unclassified Provider defaults to "online" on offer, accept, claim, and start.
	begOK, _ := mustCallOK(t, prov, "begin", nil)
	sid1 := begOK["session"].(string)
	offer1, _ := waitForEvent(t, consA, "offer", 3*time.Second)
	if err := ValidateOfferEvent(offer1.Obj); err != nil {
		t.Fatalf("invalid offer event: %v (raw=%s)", err, string(offer1.Raw))
	}
	if offer1.Obj["security_level"] != "online" {
		t.Fatalf("unclassified Provider offer.security_level=%v, want \"online\" (raw=%s)", offer1.Obj["security_level"], string(offer1.Raw))
	}

	// Unknown min_security on decline -> invalid_argument (offer stays alive!).
	for _, bad := range []any{"nonexistent_level", "BAD", 123} {
		mustCallError(t, consA, "decline", map[string]any{"session": sid1, "min_security": bad}, "invalid_argument")
	}

	snap1, _ := mustCallOK(t, consA, "accept", map[string]any{"session": sid1})
	if _, _, err := ValidateSessionSnapshot(snap1); err != nil {
		t.Fatalf("invalid accept SessionSnapshot: %v", err)
	}
	if snap1["security_level"] != "online" {
		t.Fatalf("unclassified Provider accept SessionSnapshot.security_level=%v, want \"online\"", snap1["security_level"])
	}
	_, _ = waitForEvent(t, prov, "target_updated", 3*time.Second)

	// Focus App B: unknown min_security on claim -> invalid_argument WITHOUT spending claim probe budget!
	cfg.FocusSet(t, appB.PID, "app-secdef-b")
	for _, bad := range []any{"nonexistent_level", "BAD", 123} {
		mustCallError(t, consB, "claim", map[string]any{"min_security": bad}, "invalid_argument")
	}
	claimSnap, _ := mustCallOK(t, consB, "claim", nil)
	if _, _, err := ValidateSessionSnapshot(claimSnap); err != nil {
		t.Fatalf("invalid claim SessionSnapshot: %v", err)
	}
	if claimSnap["security_level"] != "online" {
		t.Fatalf("unclassified Provider claim SessionSnapshot.security_level=%v, want \"online\"", claimSnap["security_level"])
	}
	_, _ = waitForEvent(t, consA, "ended", 3*time.Second)
	_, _ = waitForEvent(t, prov, "target_updated", 3*time.Second)
	mustCallOK(t, consB, "cancel", map[string]any{"session": sid1})
	_, _ = waitForEvent(t, prov, "ended", 3*time.Second)

	// Consumer start -> SessionSnapshot.security_level == "online".
	sid2, _, snap2 := startCapturedSession(t, cfg, prov, consB, appB.PID, "app-secdef-b", nil)
	if snap2["security_level"] != "online" {
		t.Fatalf("unclassified Provider start SessionSnapshot.security_level=%v, want \"online\"", snap2["security_level"])
	}
	mustCallOK(t, consB, "cancel", map[string]any{"session": sid2})
	_, _ = waitForEvent(t, prov, "ended", 3*time.Second)
}

// TestLive_Sec5_SecurityLevels_CustomLadderOrdering verifies RFC-DRAFT §5.5 arbitrary-precision
// ordered security levels: configure ["online", "self_hosted", "offline", "enclave"], verify
// HelloReply.security_levels reflects it, verify "self_hosted" satisfies "online" & "self_hosted"
// but fails for "offline" & "enclave", and verify "enclave" satisfies all four.
func TestLive_Sec5_SecurityLevels_CustomLadderOrdering(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	ladder := []string{"online", "self_hosted", "offline", "enclave"}
	cfg.PolicySetSecurityLevels(t, ladder...)
	cfg.PolicySetProviderSecurity(t, "SelfHostedCap", "self_hosted")
	cfg.PolicySetProviderSecurity(t, "EnclaveCap", "enclave")

	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)
	_, _, gotLevels, hasLevels := helloConsumerWithSecurity(t, cons, "org.conformance.ladder", "LadderApp", nil, "")
	if !hasLevels || !slices.Equal(gotLevels, ladder) {
		t.Fatalf("HelloReply.security_levels=%v (present=%v), want %v", gotLevels, hasLevels, ladder)
	}
	cfg.FocusSet(t, app.PID, "app-ladder")

	// 1. SelfHostedCap alone: satisfies "online" and "self_hosted", rejected for "offline" and "enclave".
	t.Run("self_hosted_provider_bounds", func(t *testing.T) {
		pSelf := dialDirect(t, provSock)
		helloProvider(t, pSelf, "SelfHostedCap", nil)
		defer func() {
			_ = pSelf.Close()
			time.Sleep(50 * time.Millisecond)
		}()

		for _, reqLvl := range []string{"online", "self_hosted"} {
			startID, err := cons.SendCmd("start", map[string]any{"min_security": reqLvl})
			if err != nil {
				t.Fatalf("send start(%s): %v", reqLvl, err)
			}
			se, _ := waitForEvent(t, pSelf, "start_session", 3*time.Second)
			if err := ValidateStartSession(se.Obj); err != nil {
				t.Fatalf("invalid start_session: %v", err)
			}
			sid := se.Obj["session"].(string)
			mustCallOK(t, pSelf, "start_result", map[string]any{"session": sid, "accepted": true})
			rep, _, err := cons.ReadReply(startID, 3*time.Second)
			if err != nil {
				t.Fatalf("read start(%s) reply: %v", reqLvl, err)
			}
			snap := expectOK(t, rep)
			if _, _, err := ValidateSessionSnapshot(snap); err != nil {
				t.Fatalf("invalid SessionSnapshot: %v", err)
			}
			if snap["security_level"] != "self_hosted" || snap["provider"] != "SelfHostedCap" {
				t.Fatalf("start(%s) got provider=%v security_level=%v, want SelfHostedCap/self_hosted",
					reqLvl, snap["provider"], snap["security_level"])
			}
			mustCallOK(t, cons, "cancel", map[string]any{"session": sid})
			_, _ = waitForEvent(t, pSelf, "ended", 3*time.Second)
		}

		for _, reqLvl := range []string{"offline", "enclave"} {
			mustCallError(t, cons, "start", map[string]any{"min_security": reqLvl}, "insufficient_security")
		}

		// Also verify begin against standing set_security across all four levels.
		for _, reqLvl := range []string{"online", "self_hosted"} {
			mustCallOK(t, cons, "set_security", map[string]any{"min_security": reqLvl})
			begOK, _ := mustCallOK(t, pSelf, "begin", nil)
			sid := begOK["session"].(string)
			offer, _ := waitForEvent(t, cons, "offer", 3*time.Second)
			if err := ValidateOfferEvent(offer.Obj); err != nil {
				t.Fatalf("invalid offer: %v", err)
			}
			if offer.Obj["security_level"] != "self_hosted" {
				t.Fatalf("expected offer.security_level=self_hosted, got %s", string(offer.Raw))
			}
			mustCallOK(t, pSelf, "cancel", map[string]any{"session": sid})
			_, _ = waitForEvent(t, cons, "ended", 3*time.Second)
		}
		for _, reqLvl := range []string{"offline", "enclave"} {
			mustCallOK(t, cons, "set_security", map[string]any{"min_security": reqLvl})
			mustCallError(t, pSelf, "begin", nil, "insufficient_security")
		}
		mustCallOK(t, cons, "set_security", map[string]any{"min_security": nil})
	})

	// 2. EnclaveCap alone: satisfies ALL four levels ("online", "self_hosted", "offline", "enclave").
	t.Run("enclave_provider_satisfies_all_four", func(t *testing.T) {
		pEnc := dialDirect(t, provSock)
		helloProvider(t, pEnc, "EnclaveCap", nil)
		defer func() {
			_ = pEnc.Close()
			time.Sleep(50 * time.Millisecond)
		}()

		for _, reqLvl := range ladder {
			startID, err := cons.SendCmd("start", map[string]any{"min_security": reqLvl})
			if err != nil {
				t.Fatalf("send start(%s): %v", reqLvl, err)
			}
			se, _ := waitForEvent(t, pEnc, "start_session", 3*time.Second)
			if err := ValidateStartSession(se.Obj); err != nil {
				t.Fatalf("invalid start_session: %v", err)
			}
			sid := se.Obj["session"].(string)
			mustCallOK(t, pEnc, "start_result", map[string]any{"session": sid, "accepted": true})
			rep, _, err := cons.ReadReply(startID, 3*time.Second)
			if err != nil {
				t.Fatalf("read start(%s) reply: %v", reqLvl, err)
			}
			snap := expectOK(t, rep)
			if _, _, err := ValidateSessionSnapshot(snap); err != nil {
				t.Fatalf("invalid SessionSnapshot: %v", err)
			}
			if snap["security_level"] != "enclave" || snap["provider"] != "EnclaveCap" {
				t.Fatalf("EnclaveCap start(%s) got provider=%v security_level=%v",
					reqLvl, snap["provider"], snap["security_level"])
			}
			mustCallOK(t, cons, "cancel", map[string]any{"session": sid})
			_, _ = waitForEvent(t, pEnc, "ended", 3*time.Second)
		}
	})

	// 3. Selection & unclassified fallback in 4-level ladder.
	t.Run("selection_and_unclassified_fallback", func(t *testing.T) {
		pSelf := dialDirect(t, provSock)
		helloProvider(t, pSelf, "SelfHostedCap", nil)
		pEnc := dialDirect(t, provSock)
		helloProvider(t, pEnc, "EnclaveCap", nil)

		startID, err := cons.SendCmd("start", map[string]any{"min_security": "offline"})
		if err != nil {
			t.Fatalf("send start(offline): %v", err)
		}
		se, _ := waitForEvent(t, pEnc, "start_session", 3*time.Second)
		if err := pSelf.ExpectNoFrame(100 * time.Millisecond); err != nil {
			t.Fatalf("SelfHostedCap should not be selected for offline: %v", err)
		}
		sid := se.Obj["session"].(string)
		mustCallOK(t, pEnc, "start_result", map[string]any{"session": sid, "accepted": true})
		rep, _, err := cons.ReadReply(startID, 3*time.Second)
		if err != nil {
			t.Fatalf("read start(offline) reply: %v", err)
		}
		snap := expectOK(t, rep)
		if snap["security_level"] != "enclave" || snap["provider"] != "EnclaveCap" {
			t.Fatalf("expected EnclaveCap/enclave, got %v", snap)
		}
		mustCallOK(t, cons, "cancel", map[string]any{"session": sid})
		_, _ = waitForEvent(t, pEnc, "ended", 3*time.Second)

		_ = pSelf.Close()
		_ = pEnc.Close()
		time.Sleep(50 * time.Millisecond)

		pUnclass := dialDirect(t, provSock)
		helloProvider(t, pUnclass, "UnclassifiedLadderCap", nil)
		mustCallOK(t, cons, "set_security", map[string]any{"min_security": "self_hosted"})
		mustCallError(t, pUnclass, "begin", nil, "insufficient_security")
	})
}

// TestLive_Sec5_SecurityLevels_ProactiveBeginRejectionAndSwitch verifies RFC-DRAFT §5.5, §6.1, and §7.2:
//   - Fail-closed begin rejection when no qualifying offline Provider is connected
//   - Proactive begin rejection (insufficient_security) + automatic start_session(captured: false,
//     features: [], reason: "security_switch") via hello(min_security) and dynamic set_security
//   - Focus isolation (unfocused secure Consumer A must not block focused non-secure Consumer B)
//   - Broker-configured app_security on a focused non-DDP PID triggering automatic security_switch.
func TestLive_Sec5_SecurityLevels_ProactiveBeginRejectionAndSwitch(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	cfg.PolicySetProviderSecurity(t, "OnlineCap", "online")
	cfg.PolicySetProviderSecurity(t, "OfflineCap", "offline")

	appA := StartPeerProc(t, consSock)
	appB := StartPeerProc(t, consSock)
	pOnline := dialDirect(t, provSock)
	helloProvider(t, pOnline, "OnlineCap", nil)

	consA := appA.Dial(t)
	helloConsumerWithSecurity(t, consA, "org.conformance.proact.a", "ProactA", nil, "offline")
	cfg.FocusSet(t, appA.PID, "app-proact-a")

	// Part A: No offline Provider connected -> begin fails closed with insufficient_security (no session created).
	mustCallError(t, pOnline, "begin", nil, "insufficient_security")
	if err := consA.ExpectNoFrame(150 * time.Millisecond); err != nil {
		t.Fatalf("insecure session unexpectedly offered when no offline Provider connected: %v", err)
	}
	if err := pOnline.ExpectNoFrame(100 * time.Millisecond); err != nil {
		t.Fatalf("unexpected frame on rejected online Provider: %v", err)
	}

	// Part B: Connect OfflineCap -> proactive switch via hello(min_security: "offline") completes end-to-end.
	pOffline := dialDirect(t, provSock)
	helloProvider(t, pOffline, "OfflineCap", nil)

	mustCallError(t, pOnline, "begin", nil, "insufficient_security")
	sid1, _ := expectSecuritySwitch(t, pOffline)
	mustCallOK(t, pOffline, "start_result", map[string]any{"session": sid1, "accepted": true})

	offer1, _ := waitForEvent(t, consA, "offer", 3*time.Second)
	if err := ValidateOfferEvent(offer1.Obj); err != nil {
		t.Fatalf("invalid switched offer: %v", err)
	}
	if offer1.Obj["session"] != sid1 || offer1.Obj["provider"] != "OfflineCap" || offer1.Obj["security_level"] != "offline" {
		t.Fatalf("unexpected switched offer: %s", string(offer1.Raw))
	}
	snap1, _ := mustCallOK(t, consA, "accept", map[string]any{"session": sid1})
	if _, _, err := ValidateSessionSnapshot(snap1); err != nil {
		t.Fatalf("invalid switched SessionSnapshot: %v", err)
	}
	if snap1["security_level"] != "offline" || snap1["provider"] != "OfflineCap" {
		t.Fatalf("unexpected switched SessionSnapshot: %v", snap1)
	}
	tu1, _ := waitForEvent(t, pOffline, "target_updated", 3*time.Second)
	if err := ValidateTargetBinding(tu1.Obj); err != nil || tu1.Obj["captured"] != true {
		t.Fatalf("unexpected target_updated on OfflineCap: %s (err=%v)", string(tu1.Raw), err)
	}
	mustCallOK(t, pOffline, "complete", map[string]any{
		"session":    sid1,
		"transcript": map[string]any{"text": "secure via hello"},
	})
	tr1, _ := waitForEvent(t, consA, "transcript", 3*time.Second)
	if tr1.Obj["transcript"].(map[string]any)["text"] != "secure via hello" {
		t.Fatalf("unexpected transcript: %s", string(tr1.Raw))
	}
	mustCallOK(t, consA, "ack", map[string]any{"session": sid1, "applied": true})
	fin1, _ := waitForEvent(t, pOffline, "finished", 3*time.Second)
	if err := ValidateFinishedEvent(fin1.Obj); err != nil || fin1.Obj["applied"] != true {
		t.Fatalf("unexpected finished event: %s (err=%v)", string(fin1.Raw), err)
	}
	if err := pOnline.ExpectNoFrame(100 * time.Millisecond); err != nil {
		t.Fatalf("OnlineCap received unexpected frame after rejection: %v", err)
	}

	// Part C: Focus isolation — unfocused Consumer A (min_security: "offline") MUST NOT block focused Consumer B (null).
	consB := appB.Dial(t)
	helloConsumer(t, consB, "org.conformance.proact.b", "ProactB", nil)
	cfg.FocusSet(t, appB.PID, "app-proact-b")

	begB, _ := mustCallOK(t, pOnline, "begin", nil)
	sidB := begB["session"].(string)
	offerB, _ := waitForEvent(t, consB, "offer", 3*time.Second)
	if err := ValidateOfferEvent(offerB.Obj); err != nil {
		t.Fatalf("invalid offer on Consumer B: %v", err)
	}
	if offerB.Obj["session"] != sidB || offerB.Obj["provider"] != "OnlineCap" || offerB.Obj["security_level"] != "online" {
		t.Fatalf("unexpected offer on Consumer B: %s", string(offerB.Raw))
	}
	if err := consA.ExpectNoFrame(120 * time.Millisecond); err != nil {
		t.Fatalf("unfocused Consumer A received unexpected frame: %v", err)
	}
	if err := pOffline.ExpectNoFrame(120 * time.Millisecond); err != nil {
		t.Fatalf("OfflineCap received spurious switch during Consumer B online session: %v", err)
	}
	mustCallOK(t, consB, "accept", map[string]any{"session": sidB})
	_, _ = waitForEvent(t, pOnline, "target_updated", 3*time.Second)
	mustCallOK(t, consB, "cancel", map[string]any{"session": sidB})
	_, _ = waitForEvent(t, pOnline, "ended", 3*time.Second)

	// Part D: Dynamic set_security("offline") switches on begin, and set_security(null) restores online begin.
	mustCallOK(t, consB, "set_security", map[string]any{"min_security": "offline"})
	mustCallError(t, pOnline, "begin", nil, "insufficient_security")
	sidDyn, _ := expectSecuritySwitch(t, pOffline)
	mustCallOK(t, pOffline, "start_result", map[string]any{"session": sidDyn, "accepted": true})
	offerDyn, _ := waitForEvent(t, consB, "offer", 3*time.Second)
	if err := ValidateOfferEvent(offerDyn.Obj); err != nil || offerDyn.Obj["security_level"] != "offline" {
		t.Fatalf("expected offline offer after dynamic set_security, got %s (err=%v)", string(offerDyn.Raw), err)
	}
	mustCallOK(t, consB, "accept", map[string]any{"session": sidDyn})
	_, _ = waitForEvent(t, pOffline, "target_updated", 3*time.Second)
	mustCallOK(t, pOffline, "complete", map[string]any{
		"session":    sidDyn,
		"transcript": map[string]any{"text": "secure via set_security"},
	})
	trDyn, _ := waitForEvent(t, consB, "transcript", 3*time.Second)
	if trDyn.Obj["transcript"].(map[string]any)["text"] != "secure via set_security" {
		t.Fatalf("unexpected transcript: %s", string(trDyn.Raw))
	}
	mustCallOK(t, consB, "ack", map[string]any{"session": sidDyn, "applied": true})
	_, _ = waitForEvent(t, pOffline, "finished", 3*time.Second)

	mustCallOK(t, consB, "set_security", map[string]any{"min_security": nil})
	begClr, _ := mustCallOK(t, pOnline, "begin", nil)
	sidClr := begClr["session"].(string)
	offerClr, _ := waitForEvent(t, consB, "offer", 3*time.Second)
	if offerClr.Obj["security_level"] != "online" {
		t.Fatalf("expected online offer after set_security(null), got %s", string(offerClr.Raw))
	}
	mustCallOK(t, pOnline, "cancel", map[string]any{"session": sidClr})
	_, _ = waitForEvent(t, consB, "ended", 3*time.Second)

	// Part E: Broker-configured app_security on a focused non-DDP PID (no Consumer connection on this PID).
	nonDdpProc := StartPeerProc(t, consSock)
	cfg.PolicySetAppSecurity(t, nonDdpProc.PID, "offline")
	cfg.FocusSet(t, nonDdpProc.PID, "app-non-ddp")

	mustCallError(t, pOnline, "begin", nil, "insufficient_security")
	sidND, _ := expectSecuritySwitch(t, pOffline)
	mustCallOK(t, pOffline, "start_result", map[string]any{"session": sidND, "accepted": true})
	tuND, _ := waitForEvent(t, pOffline, "target_updated", 3*time.Second)
	if err := ValidateTargetBinding(tuND.Obj); err != nil || tuND.Obj["session"] != sidND || tuND.Obj["captured"] != false {
		t.Fatalf("non-DDP switched session must emit target_updated(captured:false): %s (err=%v)", string(tuND.Raw), err)
	}
	mustCallOK(t, pOffline, "cancel", map[string]any{"session": sidND})

	// Empty value clears app_security -> online begin succeeds again.
	cfg.PolicySetAppSecurity(t, nonDdpProc.PID, "")
	begNDClr, _ := mustCallOK(t, pOnline, "begin", nil)
	sidNDClr := begNDClr["session"].(string)
	tuNDClr, _ := waitForEvent(t, pOnline, "target_updated", 3*time.Second)
	if err := ValidateTargetBinding(tuNDClr.Obj); err != nil || tuNDClr.Obj["captured"] != false {
		t.Fatalf("expected uncaptured online begin after clearing app_security: %s (err=%v)", string(tuNDClr.Raw), err)
	}
	mustCallOK(t, pOnline, "cancel", map[string]any{"session": sidNDClr})
}

// TestLive_Sec5_SecurityLevels_ReactiveDeclineRejectionAndSwitch verifies RFC-DRAFT §5.5 & §6.2:
//   - decline { session, min_security: "offline" } on an "online" offer replies {}, aborts the
//     insecure session with ended(code: "insufficient_security") (NEVER target_updated(false)),
//     and automatically sends start_session(captured: false, features: [], reason: "security_switch")
//     to OfflineCap -> offer(offline) -> accept -> complete end-to-end
//   - decline with a min_security already satisfied by the offering Provider fails invalid_argument
//   - decline(min_security: "offline") after focus moved away aborts fail-closed without switching
//   - decline(min_security: "offline") in buffered Delivering emits finished(applied: false) and switches while focused.
func TestLive_Sec5_SecurityLevels_ReactiveDeclineRejectionAndSwitch(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	cfg.PolicySetProviderSecurity(t, "OnlineCap", "online")
	cfg.PolicySetProviderSecurity(t, "OfflineCap", "offline")

	appA := StartPeerProc(t, consSock)
	appB := StartPeerProc(t, consSock)
	consA := appA.Dial(t)
	consB := appB.Dial(t)
	helloConsumer(t, consA, "org.conformance.react.a", "ReactA", nil)
	helloConsumer(t, consB, "org.conformance.react.b", "ReactB", nil)

	pOnline := dialDirect(t, provSock)
	pOffline := dialDirect(t, provSock)
	helloProvider(t, pOnline, "OnlineCap", nil)
	helloProvider(t, pOffline, "OfflineCap", nil)

	// Part A: End-to-end reactive switch while focused.
	cfg.FocusSet(t, appA.PID, "app-react-a")
	beg1, _ := mustCallOK(t, pOnline, "begin", nil)
	sid1 := beg1["session"].(string)
	offer1, _ := waitForEvent(t, consA, "offer", 3*time.Second)
	if err := ValidateOfferEvent(offer1.Obj); err != nil || offer1.Obj["security_level"] != "online" {
		t.Fatalf("expected online offer, got %s (err=%v)", string(offer1.Raw), err)
	}

	mustCallOK(t, consA, "decline", map[string]any{"session": sid1, "min_security": "offline"})

	// OnlineCap MUST receive ended(insufficient_security) as its exact next frame — NEVER target_updated(false)!
	evOnline := readNextEvent(t, pOnline, 3*time.Second)
	if err := ValidateEndedEvent(evOnline.Obj); err != nil ||
		evOnline.Obj["session"] != sid1 ||
		evOnline.Obj["code"] != "insufficient_security" {
		t.Fatalf("reactive decline(min_security) MUST emit ended(insufficient_security), never target_updated(false); got %s", string(evOnline.Raw))
	}
	if err := pOnline.ExpectNoFrame(120 * time.Millisecond); err != nil {
		t.Fatalf("OnlineCap received unexpected extra frame after ended(insufficient_security): %v", err)
	}

	sid2, _ := expectSecuritySwitch(t, pOffline)
	if sid2 == sid1 {
		t.Fatalf("switched session reused rejected session id %q", sid1)
	}
	mustCallOK(t, pOffline, "start_result", map[string]any{"session": sid2, "accepted": true})

	offer2, _ := waitForEvent(t, consA, "offer", 3*time.Second)
	if err := ValidateOfferEvent(offer2.Obj); err != nil {
		t.Fatalf("invalid switched offer: %v", err)
	}
	if offer2.Obj["session"] != sid2 || offer2.Obj["provider"] != "OfflineCap" || offer2.Obj["security_level"] != "offline" {
		t.Fatalf("unexpected switched offer: %s", string(offer2.Raw))
	}
	snap2, _ := mustCallOK(t, consA, "accept", map[string]any{"session": sid2})
	if _, _, err := ValidateSessionSnapshot(snap2); err != nil || snap2["security_level"] != "offline" {
		t.Fatalf("unexpected switched SessionSnapshot: %v (err=%v)", snap2, err)
	}
	_, _ = waitForEvent(t, pOffline, "target_updated", 3*time.Second)
	mustCallOK(t, pOffline, "complete", map[string]any{
		"session":    sid2,
		"transcript": map[string]any{"text": "reactive switched"},
	})
	tr2, _ := waitForEvent(t, consA, "transcript", 3*time.Second)
	if tr2.Obj["transcript"].(map[string]any)["text"] != "reactive switched" {
		t.Fatalf("unexpected transcript: %s", string(tr2.Raw))
	}
	mustCallOK(t, consA, "ack", map[string]any{"session": sid2, "applied": true})
	fin2, _ := waitForEvent(t, pOffline, "finished", 3*time.Second)
	if fin2.Obj["applied"] != true {
		t.Fatalf("expected finished(applied:true), got %s", string(fin2.Raw))
	}

	// Part B: decline with min_security already satisfied -> invalid_argument (offer stays open).
	t.Run("decline_already_satisfied_invalid_argument", func(t *testing.T) {
		cfg.FocusSet(t, appA.PID, "app-react-a")

		// Online offer declined with min_security: "online" -> invalid_argument.
		bOn, _ := mustCallOK(t, pOnline, "begin", nil)
		sOn := bOn["session"].(string)
		_, _ = waitForEvent(t, consA, "offer", 3*time.Second)
		mustCallError(t, consA, "decline", map[string]any{"session": sOn, "min_security": "online"}, "invalid_argument")
		mustCallOK(t, consA, "decline", map[string]any{"session": sOn})
		_, _ = waitForEvent(t, pOnline, "target_updated", 3*time.Second)
		mustCallOK(t, pOnline, "cancel", map[string]any{"session": sOn})

		// Offline offer declined with min_security: "online" OR "offline" -> invalid_argument.
		bOff, _ := mustCallOK(t, pOffline, "begin", nil)
		sOff := bOff["session"].(string)
		offEv, _ := waitForEvent(t, consA, "offer", 3*time.Second)
		if offEv.Obj["security_level"] != "offline" {
			t.Fatalf("expected offline offer, got %s", string(offEv.Raw))
		}
		mustCallError(t, consA, "decline", map[string]any{"session": sOff, "min_security": "online"}, "invalid_argument")
		mustCallError(t, consA, "decline", map[string]any{"session": sOff, "min_security": "offline"}, "invalid_argument")
		mustCallOK(t, consA, "decline", map[string]any{"session": sOff})
		_, _ = waitForEvent(t, pOffline, "target_updated", 3*time.Second)
		mustCallOK(t, pOffline, "cancel", map[string]any{"session": sOff})
	})

	// Part C: decline(min_security: "offline") after focus moved away to App B ->
	// aborts fail-closed without launching a surprise switch on App B!
	t.Run("decline_after_focus_loss_no_switch", func(t *testing.T) {
		cfg.FocusSet(t, appA.PID, "app-react-a")
		b3, _ := mustCallOK(t, pOnline, "begin", nil)
		s3 := b3["session"].(string)
		_, _ = waitForEvent(t, consA, "offer", 3*time.Second)

		cfg.FocusSet(t, appB.PID, "app-react-b")
		mustCallOK(t, consA, "decline", map[string]any{"session": s3, "min_security": "offline"})

		ev3 := readNextEvent(t, pOnline, 3*time.Second)
		if err := ValidateEndedEvent(ev3.Obj); err != nil || ev3.Obj["session"] != s3 || ev3.Obj["code"] != "insufficient_security" {
			t.Fatalf("decline(min_security) after focus loss MUST emit ended(insufficient_security), got %s", string(ev3.Raw))
		}
		if err := pOffline.ExpectNoFrame(180 * time.Millisecond); err != nil {
			t.Fatalf("decline(min_security) after focus loss must NOT launch security_switch: %v", err)
		}
		if err := consB.ExpectNoFrame(180 * time.Millisecond); err != nil {
			t.Fatalf("newly focused App B must NOT receive surprise offer: %v", err)
		}
	})

	// Part D: Buffered complete in Delivering before decline(min_security: "offline") ->
	// OnlineCap gets finished(applied: false) and focused Consumer A still switches to OfflineCap.
	t.Run("decline_in_buffered_delivering_finishes_false_and_switches", func(t *testing.T) {
		cfg.FocusSet(t, appA.PID, "app-react-a")
		b4, _ := mustCallOK(t, pOnline, "begin", nil)
		s4 := b4["session"].(string)
		_, _ = waitForEvent(t, consA, "offer", 3*time.Second)
		mustCallOK(t, pOnline, "complete", map[string]any{
			"session":    s4,
			"transcript": map[string]any{"text": "buffered insecure"},
		})
		mustCallOK(t, consA, "decline", map[string]any{"session": s4, "min_security": "offline"})

		ev4 := readNextEvent(t, pOnline, 3*time.Second)
		if err := ValidateFinishedEvent(ev4.Obj); err != nil || ev4.Obj["session"] != s4 || ev4.Obj["applied"] != false {
			t.Fatalf("decline(min_security) in Delivering MUST emit finished(applied:false), got %s", string(ev4.Raw))
		}
		s5, _ := expectSecuritySwitch(t, pOffline)
		mustCallOK(t, pOffline, "start_result", map[string]any{"session": s5, "accepted": true})
		offer5, _ := waitForEvent(t, consA, "offer", 3*time.Second)
		if offer5.Obj["session"] != s5 || offer5.Obj["security_level"] != "offline" {
			t.Fatalf("expected switched offline offer after Delivering decline, got %s", string(offer5.Raw))
		}
		mustCallOK(t, pOffline, "cancel", map[string]any{"session": s5})
		_, _ = waitForEvent(t, consA, "ended", 3*time.Second)
	})
}

// TestLive_Sec5_SecurityLevels_StartQueryActiveAndClaimGating verifies RFC-DRAFT §5.5, §6.2, and §6.3:
//   - start { min_security: "offline" } returns provider_unavailable when no Capture Provider is connected,
//     insufficient_security when only OnlineCap is connected, and selects OfflineCap even if OnlineCap
//     connected first (and effective min_security = max(standing, request))
//   - query_active for a focused Consumer with standing min_security: "offline" returns { active: false }
//     against an external "online" session and { active: true } against an external "offline" session
//   - claim against an external "online" session when caller requires "offline" fails insufficient_security
//     AND spends the failed-claim probe budget so a second claim in the same focus stay fails claim_unavailable.
func TestLive_Sec5_SecurityLevels_StartQueryActiveAndClaimGating(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	cfg.PolicySetProviderSecurity(t, "OnlineCap", "online")
	cfg.PolicySetProviderSecurity(t, "OfflineCap", "offline")

	appA := StartPeerProc(t, consSock)
	appB := StartPeerProc(t, consSock)
	consA := appA.Dial(t)
	consB := appB.Dial(t)
	helloConsumer(t, consA, "org.conformance.gate.a", "GateA", nil)
	helloConsumer(t, consB, "org.conformance.gate.b", "GateB", nil)

	// Part A1: No Capture Provider connected -> provider_unavailable.
	cfg.FocusSet(t, appA.PID, "app-gate-a")
	mustCallError(t, consA, "start", map[string]any{"min_security": "offline"}, "provider_unavailable")

	// Part A2: Only OnlineCap connected -> insufficient_security (both explicit and standing).
	pOnline := dialDirect(t, provSock)
	helloProvider(t, pOnline, "OnlineCap", nil)
	mustCallError(t, consA, "start", map[string]any{"min_security": "offline"}, "insufficient_security")
	mustCallOK(t, consA, "set_security", map[string]any{"min_security": "offline"})
	mustCallError(t, consA, "start", nil, "insufficient_security")
	mustCallOK(t, consA, "set_security", map[string]any{"min_security": nil})

	// Part A3: Connect OfflineCap SECOND (after OnlineCap) -> start(min_security: "offline") selects OfflineCap.
	pOffline := dialDirect(t, provSock)
	helloProvider(t, pOffline, "OfflineCap", nil)

	startID, err := consA.SendCmd("start", map[string]any{"min_security": "offline"})
	if err != nil {
		t.Fatalf("send start(offline): %v", err)
	}
	se, _ := waitForEvent(t, pOffline, "start_session", 3*time.Second)
	if err := ValidateStartSession(se.Obj); err != nil {
		t.Fatalf("invalid start_session: %v", err)
	}
	if err := pOnline.ExpectNoFrame(100 * time.Millisecond); err != nil {
		t.Fatalf("OnlineCap unexpectedly selected for offline start: %v", err)
	}
	sidOff := se.Obj["session"].(string)
	mustCallOK(t, pOffline, "start_result", map[string]any{"session": sidOff, "accepted": true})
	rep, _, err := consA.ReadReply(startID, 3*time.Second)
	if err != nil {
		t.Fatalf("read start(offline) reply: %v", err)
	}
	snap := expectOK(t, rep)
	if _, _, err := ValidateSessionSnapshot(snap); err != nil {
		t.Fatalf("invalid SessionSnapshot: %v", err)
	}
	if snap["provider"] != "OfflineCap" || snap["security_level"] != "offline" {
		t.Fatalf("expected OfflineCap/offline, got %v", snap)
	}
	mustCallOK(t, consA, "cancel", map[string]any{"session": sidOff})
	_, _ = waitForEvent(t, pOffline, "ended", 3*time.Second)

	// Standing "offline" + request "online" -> effective max is "offline" -> still selects OfflineCap.
	mustCallOK(t, consA, "set_security", map[string]any{"min_security": "offline"})
	startID2, err := consA.SendCmd("start", map[string]any{"min_security": "online"})
	if err != nil {
		t.Fatalf("send start(online) with standing offline: %v", err)
	}
	se2, _ := waitForEvent(t, pOffline, "start_session", 3*time.Second)
	sidOff2 := se2.Obj["session"].(string)
	mustCallOK(t, pOffline, "start_result", map[string]any{"session": sidOff2, "accepted": true})
	rep2, _, err := consA.ReadReply(startID2, 3*time.Second)
	if err != nil {
		t.Fatalf("read start reply: %v", err)
	}
	if expectOK(t, rep2)["security_level"] != "offline" {
		t.Fatalf("effective min_security must be max(standing, request), got %s", string(rep2.Raw))
	}
	mustCallOK(t, consA, "cancel", map[string]any{"session": sidOff2})
	_, _ = waitForEvent(t, pOffline, "ended", 3*time.Second)
	mustCallOK(t, consA, "set_security", map[string]any{"min_security": nil})

	// Part B: query_active security gating for Consumer B with standing min_security: "offline".
	mustCallOK(t, consB, "set_security", map[string]any{"min_security": "offline"})

	// B1: External capturing session is "online" -> query_active returns { active: false }.
	cfg.FocusSet(t, appA.PID, "app-gate-a")
	bOn, _ := mustCallOK(t, pOnline, "begin", nil)
	sidQOn := bOn["session"].(string)
	_, _ = waitForEvent(t, consA, "offer", 3*time.Second)
	mustCallOK(t, consA, "accept", map[string]any{"session": sidQOn})
	_, _ = waitForEvent(t, pOnline, "target_updated", 3*time.Second)

	cfg.FocusSet(t, appB.PID, "app-gate-b")
	qaOn, _ := mustCallOK(t, consB, "query_active", nil)
	if qaOn["active"] != false {
		t.Fatalf("query_active with standing min_security=offline against external online session MUST be false, got %v", qaOn)
	}
	mustCallError(t, consB, "query_active", nil, "query_unavailable")
	mustCallOK(t, consA, "cancel", map[string]any{"session": sidQOn})
	_, _ = waitForEvent(t, pOnline, "ended", 3*time.Second)
	if err := consB.ExpectNoFrame(120 * time.Millisecond); err != nil {
		t.Fatalf("active_cleared must not fire when query_active returned false: %v", err)
	}

	// B2: External capturing session is "offline" -> query_active returns { active: true }.
	cfg.FocusSet(t, appA.PID, "app-gate-a")
	bOff, _ := mustCallOK(t, pOffline, "begin", nil)
	sidQOff := bOff["session"].(string)
	_, _ = waitForEvent(t, consA, "offer", 3*time.Second)
	mustCallOK(t, consA, "accept", map[string]any{"session": sidQOff})
	_, _ = waitForEvent(t, pOffline, "target_updated", 3*time.Second)

	cfg.FocusSet(t, appB.PID, "app-gate-b")
	qaOff, _ := mustCallOK(t, consB, "query_active", nil)
	if qaOff["active"] != true {
		t.Fatalf("query_active with standing min_security=offline against external offline session MUST be true, got %v", qaOff)
	}
	mustCallOK(t, consA, "cancel", map[string]any{"session": sidQOff})
	_, _ = waitForEvent(t, pOffline, "ended", 3*time.Second)
	_, _ = waitForEvent(t, consB, "active_cleared", 3*time.Second)

	// Part C: claim security gating & failed-claim probe budget spend.
	mustCallOK(t, consB, "set_security", map[string]any{"min_security": nil})
	cfg.FocusSet(t, appA.PID, "app-gate-a")
	bC1, _ := mustCallOK(t, pOnline, "begin", nil)
	sidC1 := bC1["session"].(string)
	_, _ = waitForEvent(t, consA, "offer", 3*time.Second)
	mustCallOK(t, consA, "accept", map[string]any{"session": sidC1})
	_, _ = waitForEvent(t, pOnline, "target_updated", 3*time.Second)

	// C1: claim(min_security: "offline") -> insufficient_security AND spends probe budget.
	cfg.FocusSet(t, appB.PID, "app-gate-b")
	mustCallError(t, consB, "claim", map[string]any{"min_security": "offline"}, "insufficient_security")
	if err := consA.ExpectNoFrame(100 * time.Millisecond); err != nil {
		t.Fatalf("failed claim unexpectedly affected owner App A: %v", err)
	}
	mustCallError(t, consB, "claim", nil, "claim_unavailable")

	// C2: Fresh focus stay with standing set_security("offline") -> claim {} fails insufficient_security & spends probe.
	cfg.FocusClear(t)
	cfg.FocusSet(t, appB.PID, "app-gate-b")
	mustCallOK(t, consB, "set_security", map[string]any{"min_security": "offline"})
	mustCallError(t, consB, "claim", nil, "insufficient_security")
	mustCallError(t, consB, "claim", nil, "claim_unavailable")

	mustCallOK(t, consA, "cancel", map[string]any{"session": sidC1})
	_, _ = waitForEvent(t, pOnline, "ended", 3*time.Second)

	// C3: Claiming an external "offline" session with min_security: "offline" succeeds.
	cfg.FocusSet(t, appA.PID, "app-gate-a")
	bC3, _ := mustCallOK(t, pOffline, "begin", nil)
	sidC3 := bC3["session"].(string)
	_, _ = waitForEvent(t, consA, "offer", 3*time.Second)
	mustCallOK(t, consA, "accept", map[string]any{"session": sidC3})
	_, _ = waitForEvent(t, pOffline, "target_updated", 3*time.Second)

	cfg.FocusSet(t, appB.PID, "app-gate-b")
	claimSnap, _ := mustCallOK(t, consB, "claim", map[string]any{"min_security": "offline"})
	if _, _, err := ValidateSessionSnapshot(claimSnap); err != nil {
		t.Fatalf("invalid claim SessionSnapshot: %v", err)
	}
	if claimSnap["session"] != sidC3 || claimSnap["security_level"] != "offline" {
		t.Fatalf("expected offline SessionSnapshot on claim, got %v", claimSnap)
	}
	endedA, _ := waitForEvent(t, consA, "ended", 3*time.Second)
	if endedA.Obj["code"] != "transferred" {
		t.Fatalf("expected ended(transferred) on prior owner, got %s", string(endedA.Raw))
	}
	_, _ = waitForEvent(t, pOffline, "target_updated", 3*time.Second)
	mustCallOK(t, consB, "cancel", map[string]any{"session": sidC3})
	_, _ = waitForEvent(t, pOffline, "ended", 3*time.Second)
}

// TestLive_Sec5_SecurityLevels_ProcessorStageGating verifies RFC-DRAFT §5.5, §6.1, and §7.5:
//   - Control: unconstrained session runs both OnlineProc and OfflineProc
//   - Session with min_security: "offline" completely skips connected "online" processor and runs
//     only "offline" processor
//   - Calling set_security("offline") mid-session on an already-accepted "offline" capture session
//     skips the "online" processor on complete (and a subsequent set_security(null) MUST NOT lower
//     session.min_security for that already-owned session).
func TestLive_Sec5_SecurityLevels_ProcessorStageGating(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	cfg.PolicySetProviderSecurity(t, "OfflineCap", "offline")
	cfg.PolicySetProviderSecurity(t, "OnlineProc", "online")
	cfg.PolicySetProviderSecurity(t, "OfflineProc", "offline")

	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)
	pCap := dialDirect(t, provSock)
	pProcOn := dialDirect(t, provSock)
	pProcOff := dialDirect(t, provSock)

	helloConsumer(t, cons, "org.conformance.procsec", "ProcSec", allCoreFeatures())
	helloProviderWithRole(t, pCap, "OfflineCap", "capture", allCoreFeatures())
	// Connect OnlineProc FIRST and OfflineProc SECOND.
	helloProviderWithRole(t, pProcOn, "OnlineProc", "processor", []string{"live_transcript", "context"})
	helloProviderWithRole(t, pProcOff, "OfflineProc", "processor", []string{"live_transcript", "context"})

	// Part A (Control): Unconstrained session runs BOTH OnlineProc and OfflineProc (order-agnostic).
	t.Run("control_unconstrained_runs_both_processors", func(t *testing.T) {
		sid, _, _ := startCapturedSession(t, cfg, pCap, cons, app.PID, "app-procsec", nil)
		mustCallOK(t, pCap, "complete", map[string]any{
			"session":    sid,
			"transcript": map[string]any{"text": "control raw"},
		})
		_, _ = waitForEvent(t, cons, "status", 3*time.Second)

		var stage1, stage2 *Conn
		var pe1 *Frame
		if f, err := pProcOn.ReadFrame(500 * time.Millisecond); err == nil && f.Kind == EnvelopeEvent && f.Event == "process_session" {
			stage1, stage2, pe1 = pProcOn, pProcOff, f
		} else {
			pe1, _ = waitForEvent(t, pProcOff, "process_session", 3*time.Second)
			stage1, stage2 = pProcOff, pProcOn
		}
		if err := ValidateProcessSession(pe1.Obj); err != nil {
			t.Fatalf("invalid stage 1 process_session: %v", err)
		}
		mustCallOK(t, stage1, "complete", map[string]any{
			"session":    sid,
			"transcript": map[string]any{"text": "control p1"},
		})
		_, _ = waitForEvent(t, cons, "status", 3*time.Second)

		pe2, _ := waitForEvent(t, stage2, "process_session", 3*time.Second)
		if err := ValidateProcessSession(pe2.Obj); err != nil {
			t.Fatalf("invalid stage 2 process_session: %v", err)
		}
		mustCallOK(t, stage2, "complete", map[string]any{
			"session":    sid,
			"transcript": map[string]any{"text": "control p2"},
		})
		tr, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
		if tr.Obj["transcript"].(map[string]any)["text"] != "control p2" {
			t.Fatalf("control pipeline transcript mismatch: %s", string(tr.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sid, "applied": true})
		_, _ = waitForEvent(t, pCap, "finished", 3*time.Second)
	})

	// Part B: start(min_security: "offline") skips OnlineProc completely and runs ONLY OfflineProc.
	t.Run("start_min_security_skips_online_processor", func(t *testing.T) {
		cfg.FocusSet(t, app.PID, "app-procsec")
		startID, err := cons.SendCmd("start", map[string]any{"min_security": "offline"})
		if err != nil {
			t.Fatalf("send start(offline): %v", err)
		}
		se, _ := waitForEvent(t, pCap, "start_session", 3*time.Second)
		sid := se.Obj["session"].(string)
		mustCallOK(t, pCap, "start_result", map[string]any{"session": sid, "accepted": true})
		rep, _, err := cons.ReadReply(startID, 3*time.Second)
		if err != nil {
			t.Fatalf("read start(offline) reply: %v", err)
		}
		expectOK(t, rep)

		mustCallOK(t, pCap, "complete", map[string]any{
			"session":    sid,
			"transcript": map[string]any{"text": "secret raw"},
		})
		_, _ = waitForEvent(t, cons, "status", 3*time.Second)

		peOff, _ := waitForEvent(t, pProcOff, "process_session", 3*time.Second)
		if err := ValidateProcessSession(peOff.Obj); err != nil {
			t.Fatalf("invalid OfflineProc process_session: %v", err)
		}
		if peOff.Obj["session"] != sid || peOff.Obj["transcript"].(map[string]any)["text"] != "secret raw" {
			t.Fatalf("OfflineProc did not receive raw transcript directly: %s", string(peOff.Raw))
		}
		if err := pProcOn.ExpectNoFrame(150 * time.Millisecond); err != nil {
			t.Fatalf("OnlineProc received confidential transcript despite min_security=offline: %v", err)
		}

		mustCallOK(t, pProcOff, "complete", map[string]any{
			"session":    sid,
			"transcript": map[string]any{"text": "secret clean"},
		})
		tr, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
		if tr.Obj["transcript"].(map[string]any)["text"] != "secret clean" {
			t.Fatalf("unexpected final transcript: %s", string(tr.Raw))
		}
		mustCallOK(t, cons, "ack", map[string]any{"session": sid, "applied": true})
		_, _ = waitForEvent(t, pCap, "finished", 3*time.Second)
		if err := pProcOn.ExpectNoFrame(100 * time.Millisecond); err != nil {
			t.Fatalf("OnlineProc received unexpected frame after completion: %v", err)
		}
	})

	// Part C: Mid-session set_security("offline") on already-accepted "offline" capture session
	// skips OnlineProc on complete, and subsequent set_security(null) MUST NOT lower it (§6.1).
	for _, tc := range []struct {
		name       string
		lowerAfter bool
		rawText    string
	}{
		{"mid_session_set_security_skips_online_processor", false, "mid-session raised"},
		{"mid_session_set_security_never_lowered_by_clear", true, "mid-session raised then cleared"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.FocusSet(t, app.PID, "app-procsec")
			mustCallOK(t, cons, "set_security", map[string]any{"min_security": nil})

			beg, _ := mustCallOK(t, pCap, "begin", nil)
			sid := beg["session"].(string)
			offer, _ := waitForEvent(t, cons, "offer", 3*time.Second)
			if offer.Obj["security_level"] != "offline" {
				t.Fatalf("expected offline offer, got %s", string(offer.Raw))
			}
			mustCallOK(t, cons, "accept", map[string]any{"session": sid})
			_, _ = waitForEvent(t, pCap, "target_updated", 3*time.Second)

			mustCallOK(t, cons, "set_security", map[string]any{"min_security": "offline"})
			if tc.lowerAfter {
				mustCallOK(t, cons, "set_security", map[string]any{"min_security": nil})
			}

			mustCallOK(t, pCap, "complete", map[string]any{
				"session":    sid,
				"transcript": map[string]any{"text": tc.rawText},
			})
			_, _ = waitForEvent(t, cons, "status", 3*time.Second)

			peOff, _ := waitForEvent(t, pProcOff, "process_session", 3*time.Second)
			if err := ValidateProcessSession(peOff.Obj); err != nil {
				t.Fatalf("invalid OfflineProc process_session: %v", err)
			}
			if peOff.Obj["transcript"].(map[string]any)["text"] != tc.rawText {
				t.Fatalf("OfflineProc did not receive expected text %q: %s", tc.rawText, string(peOff.Raw))
			}
			if err := pProcOn.ExpectNoFrame(150 * time.Millisecond); err != nil {
				t.Fatalf("OnlineProc received transcript despite mid-session set_security(offline) (lowerAfter=%v): %v", tc.lowerAfter, err)
			}

			mustCallOK(t, pProcOff, "complete", map[string]any{
				"session":    sid,
				"transcript": map[string]any{"text": "mid-session clean"},
			})
			tr, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
			if tr.Obj["transcript"].(map[string]any)["text"] != "mid-session clean" {
				t.Fatalf("unexpected final transcript: %s", string(tr.Raw))
			}
			mustCallOK(t, cons, "ack", map[string]any{"session": sid, "applied": true})
			_, _ = waitForEvent(t, pCap, "finished", 3*time.Second)
		})
	}
}
