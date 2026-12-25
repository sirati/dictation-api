package ddpconformance

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestLive_Sec5_ConcurrencyInvariant_And_OverlappingProcessing verifies RFC-DRAFT §5.1 & §8.3:
// at most one Starting/Capturing session globally across the Broker, while earlier sessions
// moving to Processing/Delivering immediately free capture and >= 8 concurrent non-terminal
// sessions are supported simultaneously.
func TestLive_Sec5_ConcurrencyInvariant_And_OverlappingProcessing(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "Concurrency Prov", allCoreFeatures())
	helloConsumer(t, cons, "org.conformance.conc", "Concurrency App", allCoreFeatures())

	var processingIDs []string
	var deliveringIDs []string

	// Create 4 concurrent Processing sessions + 3 concurrent Delivering sessions + 1 Capturing = 8 total.
	for i := 0; i < MinConcurrentSessions; i++ {
		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-conc", nil)
		switch {
		case i < 4:
			mustCallOK(t, prov, "status", map[string]any{
				"session": sessID,
				"status":  map[string]any{"phase": "processing", "state": "ok", "code": "transcribing"},
			})
			_, _ = waitForEvent(t, cons, "status", 3*time.Second)
			processingIDs = append(processingIDs, sessID)
		case i < 7:
			mustCallOK(t, prov, "complete", map[string]any{
				"session":    sessID,
				"transcript": map[string]any{"text": fmt.Sprintf("deliver-%d", i)},
			})
			_, _ = waitForEvent(t, cons, "transcript", 3*time.Second)
			deliveringIDs = append(deliveringIDs, sessID)
		default:
			// 8th session stays in Capturing while the other 7 remain non-terminal.
			mustCallError(t, cons, "start", nil, "invalid_state")
			mustCallOK(t, prov, "complete", map[string]any{
				"session":    sessID,
				"transcript": map[string]any{"text": "capturing-8"},
			})
			_, _ = waitForEvent(t, cons, "transcript", 3*time.Second)
			deliveringIDs = append(deliveringIDs, sessID)
		}
	}

	// Finish all Processing sessions and ack all Delivering sessions.
	for idx, id := range processingIDs {
		mustCallOK(t, prov, "complete", map[string]any{
			"session":    id,
			"transcript": map[string]any{"text": fmt.Sprintf("proc-done-%d", idx)},
		})
		_, _ = waitForEvent(t, cons, "transcript", 3*time.Second)
		deliveringIDs = append(deliveringIDs, id)
	}
	for _, id := range deliveringIDs {
		mustCallOK(t, cons, "ack", map[string]any{"session": id, "applied": true})
		fin, _ := waitForEvent(t, prov, "finished", 3*time.Second)
		if fin.Obj["applied"] != true {
			t.Fatalf("expected finished(applied:true) for %s, got %s", id, string(fin.Raw))
		}
	}
}

// TestLive_Sec5_DisconnectMatrix_AllPhases verifies every cell of the RFC-DRAFT §5.2
// peer disconnect matrix (Starting, Capturing, Processing, Delivering; captured vs uncaptured).
func TestLive_Sec5_DisconnectMatrix_AllPhases(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("starting_consumer_disconnects", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm1", "DM1", allCoreFeatures())
		cfg.FocusSet(t, app.PID, "app-dm1")

		if _, err := cons.SendCmd("start", nil); err != nil {
			t.Fatalf("send start: %v", err)
		}
		startEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
		sessID := startEv.Obj["session"].(string)

		_ = cons.Close()
		ended, _ := waitForEvent(t, prov, "ended", 3*time.Second)
		if ended.Obj["session"] != sessID || ended.Obj["code"] != "consumer_disconnected" {
			t.Fatalf("expected ended(consumer_disconnected) for %s, got %s", sessID, string(ended.Raw))
		}
	})

	t.Run("starting_provider_disconnects", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 2", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm2", "DM2", allCoreFeatures())
		cfg.FocusSet(t, app.PID, "app-dm2")

		startID, err := cons.SendCmd("start", nil)
		if err != nil {
			t.Fatalf("send start: %v", err)
		}
		_, _ = waitForEvent(t, prov, "start_session", 3*time.Second)

		_ = prov.Close()
		reply, _, err := cons.ReadReply(startID, 3*time.Second)
		if err != nil {
			t.Fatalf("read start reply after provider disconnect: %v", err)
		}
		expectError(t, reply, "provider_unavailable")
	})

	t.Run("capturing_captured_consumer_disconnects_fail_closed", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 3", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm3", "DM3", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-dm3", nil)
		_ = cons.Close()

		ended, _ := waitForEvent(t, prov, "ended", 3*time.Second)
		if ended.Obj["session"] != sessID || ended.Obj["code"] != "consumer_disconnected" {
			t.Fatalf("expected ended(consumer_disconnected), got %s", string(ended.Raw))
		}
	})

	t.Run("capturing_captured_provider_disconnects_and_fails_pending_end", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 4", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm4", "DM4", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-dm4", nil)
		endID, err := cons.SendCmd("end", map[string]any{"session": sessID})
		if err != nil {
			t.Fatalf("send end: %v", err)
		}
		_, _ = waitForEvent(t, prov, "end_requested", 3*time.Second)

		_ = prov.Close()

		// Consumer MUST receive ApiError(invalid_state) for pending_end AND ended(provider_disconnected).
		endReply, evs, err := cons.ReadReply(endID, 3*time.Second)
		if err != nil {
			t.Fatalf("read pending end reply after provider disconnect: %v", err)
		}
		expectError(t, endReply, "invalid_state")

		sawEnded := false
		for _, ev := range evs {
			if ev.Event == "ended" && ev.Obj["session"] == sessID && ev.Obj["code"] == "provider_disconnected" {
				sawEnded = true
			}
		}
		if !sawEnded {
			ended, _ := waitForEvent(t, cons, "ended", 3*time.Second)
			if ended.Obj["session"] != sessID || ended.Obj["code"] != "provider_disconnected" {
				t.Fatalf("expected ended(provider_disconnected), got %s", string(ended.Raw))
			}
		}
	})

	t.Run("processing_captured_consumer_disconnects", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 5", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm5", "DM5", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-dm5", nil)
		mustCallOK(t, prov, "status", map[string]any{
			"session": sessID,
			"status":  map[string]any{"phase": "processing", "state": "ok"},
		})
		_, _ = waitForEvent(t, cons, "status", 3*time.Second)

		_ = cons.Close()
		ended, _ := waitForEvent(t, prov, "ended", 3*time.Second)
		if ended.Obj["session"] != sessID || ended.Obj["code"] != "consumer_disconnected" {
			t.Fatalf("expected ended(consumer_disconnected), got %s", string(ended.Raw))
		}
	})

	t.Run("processing_captured_provider_disconnects", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 6", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm6", "DM6", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-dm6", nil)
		mustCallOK(t, prov, "status", map[string]any{
			"session": sessID,
			"status":  map[string]any{"phase": "processing", "state": "ok"},
		})
		_, _ = waitForEvent(t, cons, "status", 3*time.Second)

		_ = prov.Close()
		ended, _ := waitForEvent(t, cons, "ended", 3*time.Second)
		if ended.Obj["session"] != sessID || ended.Obj["code"] != "provider_disconnected" {
			t.Fatalf("expected ended(provider_disconnected), got %s", string(ended.Raw))
		}
	})

	t.Run("capturing_uncaptured_last_offer_consumer_disconnects", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 7", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm7", "DM7", allCoreFeatures())
		cfg.FocusSet(t, app.PID, "app-dm7")

		beginOK, _ := mustCallOK(t, prov, "begin", nil)
		sessID := beginOK["session"].(string)
		_, _ = waitForEvent(t, cons, "offer", 3*time.Second)

		_ = cons.Close()
		tu, _ := waitForEvent(t, prov, "target_updated", 3*time.Second)
		if err := ValidateTargetBinding(tu.Obj); err != nil {
			t.Fatalf("invalid target_updated: %v", err)
		}
		if tu.Obj["session"] != sessID || tu.Obj["captured"] != false {
			t.Fatalf("expected target_updated(captured:false, features:[]), got %s", string(tu.Raw))
		}
	})

	t.Run("capturing_uncaptured_provider_disconnects", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 8", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm8", "DM8", allCoreFeatures())
		cfg.FocusSet(t, app.PID, "app-dm8")

		beginOK, _ := mustCallOK(t, prov, "begin", nil)
		sessID := beginOK["session"].(string)
		_, _ = waitForEvent(t, cons, "offer", 3*time.Second)

		_ = prov.Close()
		ended, _ := waitForEvent(t, cons, "ended", 3*time.Second)
		if ended.Obj["session"] != sessID || ended.Obj["code"] != "provider_disconnected" {
			t.Fatalf("expected ended(provider_disconnected) on pending offer, got %s", string(ended.Raw))
		}
	})

	t.Run("delivering_captured_provider_disconnects_survives", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 9", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm9", "DM9", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-dm9", nil)
		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Survives provider disconnect"},
		})
		// Disconnect Provider immediately after Broker accepted complete.
		_ = prov.Close()

		trEv, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
		if trEv.Obj["session"] != sessID {
			t.Fatalf("unexpected transcript session: %s", string(trEv.Raw))
		}
		// Give Broker time to process Provider EOF; session MUST still survive in Delivering.
		time.Sleep(150 * time.Millisecond)
		mustCallOK(t, cons, "ack", map[string]any{"session": sessID, "applied": true})
	})

	t.Run("delivering_captured_consumer_disconnects", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 10", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm10", "DM10", allCoreFeatures())

		sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-dm10", nil)
		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Dropped before ack"},
		})
		_, _ = waitForEvent(t, cons, "transcript", 3*time.Second)

		_ = cons.Close()
		fin, _ := waitForEvent(t, prov, "finished", 3*time.Second)
		if fin.Obj["session"] != sessID || fin.Obj["applied"] != false {
			t.Fatalf("expected finished(applied:false), got %s", string(fin.Raw))
		}
	})

	t.Run("delivering_pending_offers_last_consumer_disconnects", func(t *testing.T) {
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "DM Prov 11", allCoreFeatures())

		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.dm11", "DM11", allCoreFeatures())
		cfg.FocusSet(t, app.PID, "app-dm11")

		beginOK, _ := mustCallOK(t, prov, "begin", nil)
		sessID := beginOK["session"].(string)
		_, _ = waitForEvent(t, cons, "offer", 3*time.Second)

		mustCallOK(t, prov, "complete", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"text": "Buffered then disconnected"},
		})
		_ = cons.Close()

		fin, _ := waitForEvent(t, prov, "finished", 3*time.Second)
		if fin.Obj["session"] != sessID || fin.Obj["applied"] != false {
			t.Fatalf("expected finished(applied:false) when last pending offer disconnects in Delivering, got %s", string(fin.Raw))
		}
	})
}

// TestLive_Sec5_Visualization_Bounds_And_Throttling verifies RFC-DRAFT §5.4.1 & §8.3:
// level in 0..=1, bands in 1..=16, invalid_state in Processing, unsupported_feature
// without visualization, and <= 30 Hz outbound throttling/coalescing.
func TestLive_Sec5_Visualization_Bounds_And_Throttling(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	_, provFeats := helloProvider(t, prov, "Vis Prov", []string{"visualization"})
	_, consFeats := helloConsumer(t, cons, "org.conformance.vis", "Vis App", []string{"visualization"})
	if !HasFeature(provFeats, "visualization") || !HasFeature(consFeats, "visualization") {
		t.Skip("Broker declined visualization feature")
	}

	sessID, _, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-vis", nil)

	// Valid boundary frames: 0.0, 1.0, null bands, 1 band, 16 bands.
	bands16 := make([]float64, 16)
	for i := range bands16 {
		bands16[i] = float64(i) / 15.0
	}
	for _, frame := range []map[string]any{
		{"level": 0.0},
		{"level": 1.0, "bands": nil},
		{"level": 0.5, "bands": []float64{0.25}},
		{"level": 0.8, "bands": bands16},
	} {
		mustCallOK(t, prov, "visualization", map[string]any{"session": sessID, "frame": frame})
	}

	// Invalid frames MUST fail with invalid_argument.
	bands17 := make([]float64, 17)
	invalidFrames := []map[string]any{
		{"level": -0.01},
		{"level": 1.01},
		{"level": 0.5, "bands": []float64{}},
		{"level": 0.5, "bands": bands17},
		{"level": 0.5, "bands": []float64{-0.1}},
		{"level": 0.5, "bands": []float64{1.1}},
	}
	for _, bad := range invalidFrames {
		mustCallError(t, prov, "visualization", map[string]any{"session": sessID, "frame": bad}, "invalid_argument")
	}

	// Drain any earlier visualization frames before measuring throttle rate.
	time.Sleep(100 * time.Millisecond)
	for {
		if _, err := cons.ReadFrame(50 * time.Millisecond); err != nil {
			break
		}
	}

	// Burst 120 visualization frames over ~300 ms (~400 Hz). Outbound rate MUST be <= 30 Hz.
	const burstCount = 120
	burstStart := time.Now()
	for i := 0; i < burstCount; i++ {
		lvl := float64(i+1) / float64(burstCount)
		mustCallOK(t, prov, "visualization", map[string]any{
			"session": sessID,
			"frame":   map[string]any{"level": lvl},
		})
		time.Sleep(2500 * time.Microsecond)
	}
	burstDur := time.Since(burstStart)

	received := 0
	var lastLevel float64
	drainUntil := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(drainUntil) {
		f, err := cons.ReadFrame(time.Until(drainUntil))
		if err != nil {
			break
		}
		if f.Kind == EnvelopeEvent && f.Event == "visualization" {
			frameObj, _ := f.Obj["frame"].(map[string]any)
			if err := ValidateVisualizationFrame(frameObj); err != nil {
				t.Fatalf("invalid relayed VisualizationFrame: %v", err)
			}
			lastLevel, _ = parseFloat64(frameObj["level"])
			received++
		}
	}
	// At 30 Hz over burstDur + 150ms, max theoretical frames is ~30 * seconds + scheduling margin.
	maxExpected := int((burstDur.Seconds()+0.15)*float64(MaxVisualizationHz)) + 5
	if received == 0 {
		t.Fatalf("expected at least 1 relayed visualization frame during burst")
	}
	if received > maxExpected {
		t.Fatalf("visualization outbound rate exceeded 30 Hz: received %d frames in %v (max allowed with margin: %d)",
			received, burstDur+150*time.Millisecond, maxExpected)
	}
	if lastLevel < 0.5 {
		t.Errorf("expected coalesced latest frame near end of burst, got final level=%v", lastLevel)
	}

	// Moving to Processing makes visualization invalid_state (§7.4).
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessID,
		"status":  map[string]any{"phase": "processing", "state": "ok"},
	})
	mustCallError(t, prov, "visualization", map[string]any{
		"session": sessID, "frame": map[string]any{"level": 0.2},
	}, "invalid_state")
	mustCallOK(t, prov, "cancel", map[string]any{"session": sessID})

	// Provider without visualization feature MUST get unsupported_feature (§7.4).
	provNoVis := dialDirect(t, provSock)
	helloProvider(t, provNoVis, "NoVis Prov", []string{})
	cfg.FocusClear(t)
	beginOK, _ := mustCallOK(t, provNoVis, "begin", nil)
	sNoVis := beginOK["session"].(string)
	mustCallError(t, provNoVis, "visualization", map[string]any{
		"session": sNoVis, "frame": map[string]any{"level": 0.5},
	}, "unsupported_feature")
}

// TestLive_Sec5_LiveTranscript_Monotonic_And_FullReplacement verifies RFC-DRAFT §5.4.2:
// strictly increasing revision >= 1, full-snapshot replacement including retroactive rewrite,
// shortening, and clearing of previously stable text, validity in Capturing and Processing,
// and caching into SessionSnapshot.latest_transcript.
func TestLive_Sec5_LiveTranscript_Monotonic_And_FullReplacement(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	_, pf := helloProvider(t, prov, "LT Prov", []string{"live_transcript"})
	_, cf := helloConsumer(t, cons, "org.conformance.lt", "LT App", []string{"live_transcript"})
	if !HasFeature(pf, "live_transcript") || !HasFeature(cf, "live_transcript") {
		t.Skip("Broker declined live_transcript feature")
	}

	// Use Provider begin so we also test caching into accept's SessionSnapshot.latest_transcript.
	cfg.FocusSet(t, consProc.PID, "app-lt")
	beginOK, _ := mustCallOK(t, prov, "begin", nil)
	sessID := beginOK["session"].(string)
	_, _ = waitForEvent(t, cons, "offer", 3*time.Second)

	// Provider streams rev 1 while offer is pending -> cached in latest_transcript.
	mustCallOK(t, prov, "live_transcript", map[string]any{
		"session":    sessID,
		"transcript": map[string]any{"revision": 1, "stable": "We should ship the draft ", "tentative": "tonight"},
	})

	// Consumer accepts -> SessionSnapshot MUST include latest_transcript rev 1.
	snap, _ := mustCallOK(t, cons, "accept", map[string]any{"session": sessID})
	ltSnap, ok := snap["latest_transcript"].(map[string]any)
	if !ok || ltSnap == nil {
		t.Fatalf("expected cached latest_transcript in SessionSnapshot on accept, got %v", snap["latest_transcript"])
	}
	if rev, _ := parsePositiveSafeInt(ltSnap["revision"]); rev != 1 || ltSnap["stable"] != "We should ship the draft " {
		t.Fatalf("unexpected cached latest_transcript: %v", ltSnap)
	}

	// Retroactive rewrite of stable, shortening, clearing, and Processing-phase update.
	updates := []map[string]any{
		{"revision": 2, "stable": "We should ship the RFC-Draft tonight.", "tentative": ""},
		{"revision": 3, "stable": "Ship.", "tentative": ""},
		{"revision": 4, "stable": "", "tentative": ""},
	}
	for _, u := range updates {
		mustCallOK(t, prov, "live_transcript", map[string]any{"session": sessID, "transcript": u})
		ev, _ := waitForEvent(t, cons, "live_transcript", 3*time.Second)
		got := ev.Obj["transcript"].(map[string]any)
		if err := ValidateLiveTranscript(got); err != nil {
			t.Fatalf("invalid relayed LiveTranscript: %v", err)
		}
		if got["stable"] != u["stable"] || got["tentative"] != u["tentative"] {
			t.Fatalf("LiveTranscript mismatch: got %v, want %v", got, u)
		}
	}

	// Duplicate, regressed, zero, and negative revisions MUST fail with invalid_argument.
	for _, badRev := range []int{4, 2, 0, -1} {
		mustCallError(t, prov, "live_transcript", map[string]any{
			"session":    sessID,
			"transcript": map[string]any{"revision": badRev, "stable": "x", "tentative": ""},
		}, "invalid_argument")
	}

	// LiveTranscript remains valid in Processing (§7.4).
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessID,
		"status":  map[string]any{"phase": "processing", "state": "ok"},
	})
	mustCallOK(t, prov, "live_transcript", map[string]any{
		"session":    sessID,
		"transcript": map[string]any{"revision": 5, "stable": "Rescored", "tentative": ""},
	})
	ev5, _ := waitForEvent(t, cons, "live_transcript", 3*time.Second)
	if rev5, _ := parsePositiveSafeInt(ev5.Obj["transcript"].(map[string]any)["revision"]); rev5 != 5 {
		t.Fatalf("expected revision 5 in Processing, got %v", ev5.Obj)
	}
	mustCallOK(t, prov, "cancel", map[string]any{"session": sessID})

	// Provider without live_transcript feature gets unsupported_feature.
	provNoLT := dialDirect(t, provSock)
	helloProvider(t, provNoLT, "NoLT Prov", []string{})
	cfg.FocusClear(t)
	b2, _ := mustCallOK(t, provNoLT, "begin", nil)
	mustCallError(t, provNoLT, "live_transcript", map[string]any{
		"session":    b2["session"],
		"transcript": map[string]any{"revision": 1, "stable": "x", "tentative": ""},
	}, "unsupported_feature")
}

// TestLive_Sec5_Status_MonotonicPhase_AtomicReplace_NoStalled verifies RFC-DRAFT §5.4.3 & §7.4:
// initial status on Capturing, ProviderStatus forbids stalled, atomic replacement clears omitted
// optional fields, and backward phase (processing -> capturing) fails with invalid_argument.
func TestLive_Sec5_Status_MonotonicPhase_AtomicReplace_NoStalled(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "Status Prov", allCoreFeatures())
	helloConsumer(t, cons, "org.conformance.status", "Status App", allCoreFeatures())

	sessID, _, snap := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-status", nil)
	initSt := snap["status"].(map[string]any)
	if initSt["phase"] != "capturing" || initSt["state"] != "ok" || initSt["stalled"] != false {
		t.Fatalf("unexpected initial status: %v", initSt)
	}

	// ProviderStatus MUST NOT include stalled (true or false) -> invalid_argument.
	for _, stalledVal := range []bool{false, true} {
		mustCallError(t, prov, "status", map[string]any{
			"session": sessID,
			"status":  map[string]any{"phase": "capturing", "state": "ok", "stalled": stalledVal},
		}, "invalid_argument")
	}

	// Send rich status with code, retry_after_ms, message.
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessID,
		"status": map[string]any{
			"phase":          "processing",
			"state":          "retrying",
			"code":           "offline",
			"retry_after_ms": 2000,
			"message":        "Offline; retrying upload",
		},
	})
	ev1, _ := waitForEvent(t, cons, "status", 3*time.Second)
	st1 := ev1.Obj["status"].(map[string]any)
	if err := ValidateSessionStatus(st1); err != nil {
		t.Fatalf("invalid SessionStatus: %v", err)
	}
	if st1["code"] != "offline" || st1["stalled"] != false {
		t.Fatalf("unexpected status 1: %v", st1)
	}

	// Atomic replacement: omitting code, retry_after_ms, message MUST clear all three.
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessID,
		"status":  map[string]any{"phase": "processing", "state": "ok"},
	})
	ev2, _ := waitForEvent(t, cons, "status", 3*time.Second)
	st2 := ev2.Obj["status"].(map[string]any)
	if st2["code"] != nil || st2["retry_after_ms"] != nil || st2["message"] != nil {
		t.Fatalf("status did not atomically replace previous optional fields: %v", st2)
	}

	// Backward transition processing -> capturing MUST fail with invalid_argument.
	mustCallError(t, prov, "status", map[string]any{
		"session": sessID,
		"status":  map[string]any{"phase": "capturing", "state": "ok"},
	}, "invalid_argument")

	mustCallOK(t, prov, "cancel", map[string]any{"session": sessID})
}

// TestLive_Sec5_Watchdog_Stall_Recovery_And_PerSessionIndependence verifies RFC-DRAFT §5.4.3 & §7.4:
// STALL_TIMEOUT (1 s), recovery via heartbeat/live_transcript/status/complete, Consumer context NOT
// resetting Provider timers, heartbeat state validation, and per-session timer isolation.
func TestLive_Sec5_Watchdog_Stall_Recovery_And_PerSessionIndependence(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "Watchdog Prov", allCoreFeatures())
	_, consFeats := helloConsumer(t, cons, "org.conformance.wd", "Watchdog App", allCoreFeatures())

	// 1. heartbeat in Starting MUST fail with invalid_state.
	cfg.FocusSet(t, consProc.PID, "app-wd")
	startID, err := cons.SendCmd("start", nil)
	if err != nil {
		t.Fatalf("send start: %v", err)
	}
	startEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
	sess1 := startEv.Obj["session"].(string)
	mustCallError(t, prov, "heartbeat", map[string]any{"session": sess1}, "invalid_state")
	mustCallOK(t, prov, "start_result", map[string]any{"session": sess1, "accepted": true})
	startReply, _, err := cons.ReadReply(startID, 3*time.Second)
	if err != nil {
		t.Fatalf("read start reply: %v", err)
	}
	expectOK(t, startReply)

	// Set a distinct code so we verify stalled=true preserves phase/state/code.
	mustCallOK(t, prov, "status", map[string]any{
		"session": sess1,
		"status":  map[string]any{"phase": "capturing", "state": "degraded", "code": "mic_silent"},
	})
	_, _ = waitForEvent(t, cons, "status", 3*time.Second)

	// Wait for STALL_TIMEOUT (1 s) while sending Consumer context at 500ms (MUST NOT reset Provider watchdog!).
	if HasFeature(consFeats, "context") {
		time.Sleep(500 * time.Millisecond)
		mustCallOK(t, cons, "context", map[string]any{
			"session": sess1,
			"context": map[string]any{"field_kind": "plain_text"},
		})
	}
	stalledEv, _ := waitForEvent(t, cons, "status", 2500*time.Millisecond)
	stObj := stalledEv.Obj["status"].(map[string]any)
	if stObj["stalled"] != true || stObj["state"] != "degraded" || stObj["code"] != "mic_silent" {
		t.Fatalf("expected stalled=true preserving state=degraded/code=mic_silent, got %v", stObj)
	}

	// Recovery 1: heartbeat clears stalled=false and emits status(stalled:false).
	mustCallOK(t, prov, "heartbeat", map[string]any{"session": sess1})
	rec1, _ := waitForEvent(t, cons, "status", 2*time.Second)
	if rec1.Obj["status"].(map[string]any)["stalled"] != false {
		t.Fatalf("expected status(stalled:false) after heartbeat, got %s", string(rec1.Raw))
	}

	// Wait for stall again -> Recovery 2 via live_transcript MUST emit status(stalled:false) BEFORE live_transcript.
	stalledEv2, _ := waitForEvent(t, cons, "status", 2500*time.Millisecond)
	if stalledEv2.Obj["status"].(map[string]any)["stalled"] != true {
		t.Fatalf("expected second stall, got %s", string(stalledEv2.Raw))
	}
	mustCallOK(t, prov, "live_transcript", map[string]any{
		"session":    sess1,
		"transcript": map[string]any{"revision": 1, "stable": "recovered", "tentative": ""},
	})
	firstAfterLT := readNextEvent(t, cons, 2*time.Second)
	if firstAfterLT.Event != "status" || firstAfterLT.Obj["status"].(map[string]any)["stalled"] != false {
		t.Fatalf("expected status(stalled:false) BEFORE live_transcript on recovery, got %s", string(firstAfterLT.Raw))
	}
	secondAfterLT := readNextEvent(t, cons, 2*time.Second)
	if secondAfterLT.Event != "live_transcript" {
		t.Fatalf("expected live_transcript immediately after recovery status, got %s", string(secondAfterLT.Raw))
	}

	// Wait for stall again -> Recovery 3 via status MUST emit ONE combined status(stalled:false) (not two!).
	stalledEv3, _ := waitForEvent(t, cons, "status", 2500*time.Millisecond)
	if stalledEv3.Obj["status"].(map[string]any)["stalled"] != true {
		t.Fatalf("expected third stall, got %s", string(stalledEv3.Raw))
	}
	mustCallOK(t, prov, "status", map[string]any{
		"session": sess1,
		"status":  map[string]any{"phase": "processing", "state": "ok", "code": "uploading"},
	})
	combined := readNextEvent(t, cons, 2*time.Second)
	stComb := combined.Obj["status"].(map[string]any)
	if combined.Event != "status" || stComb["stalled"] != false || stComb["phase"] != "processing" || stComb["code"] != "uploading" {
		t.Fatalf("expected single combined recovery status, got %s", string(combined.Raw))
	}

	// Per-session independence: start sess2 (Capturing) while sess1 stays silent in Processing.
	// Heartbeat ONLY sess2 every 350ms for 1.6s -> sess1 MUST stall while sess2 MUST NOT stall.
	sess2, _, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-wd", nil)

	stopHB := make(chan struct{})
	hbErr := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(350 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopHB:
				hbErr <- nil
				return
			case <-ticker.C:
				f, _, err := prov.Call("heartbeat", map[string]any{"session": sess2}, 2*time.Second)
				if err != nil || f.Kind != EnvelopeOK {
					hbErr <- fmt.Errorf("heartbeat sess2 failed: err=%v frame=%v", err, f)
					return
				}
			}
		}
	}()

	var sess1Stalled, sess2Stalled bool
	deadline := time.Now().Add(2200 * time.Millisecond)
	for time.Now().Before(deadline) {
		f, err := cons.ReadFrame(time.Until(deadline))
		if err != nil {
			break
		}
		if f.Kind == EnvelopeEvent && f.Event == "status" {
			st := f.Obj["status"].(map[string]any)
			if st["stalled"] == true {
				if f.Obj["session"] == sess1 {
					sess1Stalled = true
				}
				if f.Obj["session"] == sess2 {
					sess2Stalled = true
				}
			}
		}
		if sess1Stalled && time.Until(deadline) < 700*time.Millisecond {
			break
		}
	}
	close(stopHB)
	if err := <-hbErr; err != nil {
		t.Fatal(err)
	}
	if !sess1Stalled {
		t.Fatalf("silent sess1 did not stall while sess2 was heartbeating (per-session watchdog violated)")
	}
	if sess2Stalled {
		t.Fatalf("heartbeating sess2 unexpectedly stalled")
	}

	// Recovery 4: complete on stalled sess1 proceeds directly to transcript (no spurious status(stalled:false)).
	mustCallOK(t, prov, "complete", map[string]any{
		"session":    sess1,
		"transcript": map[string]any{"text": "direct from stall"},
	})
	evAfterComplete := readNextEvent(t, cons, 2*time.Second)
	if evAfterComplete.Event != "transcript" || evAfterComplete.Obj["session"] != sess1 {
		t.Fatalf("expected complete on stalled session to emit transcript directly, got %s", string(evAfterComplete.Raw))
	}
	// heartbeat in Delivering MUST fail with invalid_state (§7.4).
	mustCallError(t, prov, "heartbeat", map[string]any{"session": sess1}, "invalid_state")

	mustCallOK(t, cons, "ack", map[string]any{"session": sess1, "applied": true})
	mustCallOK(t, prov, "cancel", map[string]any{"session": sess2})
}

// TestLive_Sec5_Watchdog_ProviderTimeout_And_KeepaliveSurvival verifies RFC-DRAFT §5.4.3 & §8.3:
// (1) a session receiving heartbeat { session } stays alive past PROVIDER_TIMEOUT (30 s) with no
// arbitrary wall-clock lifetime cap; (2) a silent session on the SAME Provider times out at
// PROVIDER_TIMEOUT (30 s), failing any pending_end with invalid_state and emitting ended(timeout)
// to both sides.
func TestLive_Sec5_Watchdog_ProviderTimeout_And_KeepaliveSurvival(t *testing.T) {
	cfg := requireLiveBroker(t)
	requireSlowTimeouts(t, cfg, "PROVIDER_TIMEOUT (30 s) + keepalive survival (>32 s)")
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "LongWatchdog Prov", allCoreFeatures())
	helloConsumer(t, cons, "org.conformance.longwd", "LongWatchdog App", allCoreFeatures())

	// Session 1: moves to Processing and receives heartbeat every 500 ms for 32+ seconds.
	sessAlive, _, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-longwd", nil)
	mustCallOK(t, prov, "status", map[string]any{
		"session": sessAlive,
		"status":  map[string]any{"phase": "processing", "state": "ok"},
	})
	_, _ = waitForEvent(t, cons, "status", 3*time.Second)

	// Session 2: stays in Capturing and goes completely silent (no Provider commands for sessSilent).
	sessSilent, _, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-longwd", nil)
	silentStart := time.Now()

	// Keep sessAlive heartbeating every 500ms while waiting for sessSilent to hit PROVIDER_TIMEOUT (30s).
	// At ~27.5s, Consumer sends `end` on sessSilent (allowed while stalled=true, §6.4) so it is still
	// pending (< 5s END_INTENT_TIMEOUT) when PROVIDER_TIMEOUT expires at 30s.
	var endCmdID uint32
	var provTimedOut, consTimedOut, endFailedInvalidState bool

	// Pump heartbeats on sessAlive and drain Provider events on the main goroutine.
	consDone := make(chan error, 1)
	go func() {
		sentEnd := false
		deadline := time.Now().Add(35 * time.Second)
		for time.Now().Before(deadline) {
			if !sentEnd && time.Since(silentStart) >= 27500*time.Millisecond {
				sentEnd = true
				id, err := cons.SendCmd("end", map[string]any{"session": sessSilent})
				if err != nil {
					consDone <- fmt.Errorf("send end at 27.5s: %w", err)
					return
				}
				endCmdID = id
			}
			f, err := cons.ReadFrame(500 * time.Millisecond)
			if err != nil {
				continue
			}
			if f.Kind == EnvelopeError && endCmdID != 0 && f.ID == endCmdID {
				if f.Err.Code != "invalid_state" {
					consDone <- fmt.Errorf("expected pending_end error invalid_state on timeout, got %s", f.Err.Code)
					return
				}
				endFailedInvalidState = true
			}
			if f.Kind == EnvelopeEvent && f.Event == "ended" {
				if f.Obj["session"] == sessAlive {
					consDone <- fmt.Errorf("heartbeating sessAlive unexpectedly ended: %s", string(f.Raw))
					return
				}
				if f.Obj["session"] == sessSilent && f.Obj["code"] == "timeout" {
					consTimedOut = true
				}
			}
			if consTimedOut && endFailedInvalidState {
				consDone <- nil
				return
			}
		}
		consDone <- fmt.Errorf("timed out on Consumer side (consTimedOut=%v endFailed=%v)", consTimedOut, endFailedInvalidState)
	}()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	endWait := time.Now().Add(33 * time.Second)
	for time.Now().Before(endWait) {
		<-ticker.C
		f, evs, err := prov.Call("heartbeat", map[string]any{"session": sessAlive}, 3*time.Second)
		if err != nil {
			t.Fatalf("heartbeat on sessAlive failed at %v: %v", time.Since(silentStart), err)
		}
		expectOK(t, f)
		for _, ev := range evs {
			if ev.Event == "ended" && ev.Obj["session"] == sessSilent && ev.Obj["code"] == "timeout" {
				provTimedOut = true
			}
			if ev.Event == "ended" && ev.Obj["session"] == sessAlive {
				t.Fatalf("heartbeating sessAlive ended prematurely on Provider: %s", string(ev.Raw))
			}
		}
		if provTimedOut && time.Since(silentStart) >= 32*time.Second {
			break
		}
	}

	if err := <-consDone; err != nil {
		t.Fatal(err)
	}
	if !provTimedOut {
		// Drain any final queued ended event on Provider.
		ev, _ := waitForEvent(t, prov, "ended", 3*time.Second)
		if ev.Obj["session"] != sessSilent || ev.Obj["code"] != "timeout" {
			t.Fatalf("expected ended(timeout) on Provider for sessSilent, got %s", string(ev.Raw))
		}
	}

	// Prove sessAlive survived past 32s (> PROVIDER_TIMEOUT) and still completes cleanly!
	mustCallOK(t, prov, "complete", map[string]any{
		"session":    sessAlive,
		"transcript": map[string]any{"text": "survived past 30s"},
	})
	tr, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
	if tr.Obj["session"] != sessAlive {
		t.Fatalf("expected transcript for sessAlive, got %s", string(tr.Raw))
	}
	mustCallOK(t, cons, "ack", map[string]any{"session": sessAlive, "applied": true})
}

// TestLive_Sec5_Transcript_EmptySubmitRules_And_NoSpeech verifies RFC-DRAFT §5.4.4:
// text="" without submit=true MUST be rejected with invalid_argument; text="" with
// submit=true MUST succeed; cancel(no_speech) terminates with ended(no_speech).
func TestLive_Sec5_Transcript_EmptySubmitRules_And_NoSpeech(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	provProc := StartPeerProc(t, provSock)
	consProc := StartPeerProc(t, consSock)
	prov := provProc.Dial(t)
	cons := consProc.Dial(t)

	helloProvider(t, prov, "Transcript Prov", allCoreFeatures())
	helloConsumer(t, cons, "org.conformance.tr", "Transcript App", allCoreFeatures())

	sess1, _, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-tr", nil)

	// Empty text with submit omitted or false MUST fail invalid_argument (leaving session open).
	mustCallError(t, prov, "complete", map[string]any{
		"session":    sess1,
		"transcript": map[string]any{"text": ""},
	}, "invalid_argument")
	mustCallError(t, prov, "complete", map[string]any{
		"session":    sess1,
		"transcript": map[string]any{"text": "", "submit": false},
	}, "invalid_argument")

	// Empty text with submit=true MUST succeed and be delivered intact.
	mustCallOK(t, prov, "complete", map[string]any{
		"session":    sess1,
		"transcript": map[string]any{"text": "", "submit": true},
	})
	trEv, _ := waitForEvent(t, cons, "transcript", 3*time.Second)
	trObj := trEv.Obj["transcript"].(map[string]any)
	if err := ValidateTranscript(trObj); err != nil {
		t.Fatalf("invalid relayed Transcript: %v", err)
	}
	if trObj["text"] != "" || trObj["submit"] != true {
		t.Fatalf("expected {text:\"\", submit:true}, got %v", trObj)
	}
	mustCallOK(t, cons, "ack", map[string]any{"session": sess1, "applied": true})
	_, _ = waitForEvent(t, prov, "finished", 3*time.Second)

	// Silent dictation uses cancel(code: "no_speech").
	sess2, _, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-tr", nil)
	mustCallOK(t, prov, "cancel", map[string]any{"session": sess2, "code": "no_speech"})
	ended, _ := waitForEvent(t, cons, "ended", 3*time.Second)
	if ended.Obj["session"] != sess2 || ended.Obj["code"] != "no_speech" {
		t.Fatalf("expected ended(no_speech), got %s", string(ended.Raw))
	}
}

// TestLive_Sec5_DictationContext_Bounds_Replacement_Clearing_And_FeatureFilter verifies
// RFC-DRAFT §5.4.5, §5.4.6, and §6.4: all 7 fields, 4096 UTF-8 octet limits, HT/LF/CR allowed
// vs NUL/ESC/DEL forbidden, 128 unique vocabulary items, atomic replacement & null clearing,
// and asymmetric context feature filtering.
func TestLive_Sec5_DictationContext_Bounds_Replacement_Clearing_And_FeatureFilter(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("bounds_and_mid_session_replace_and_clear", func(t *testing.T) {
		provProc := StartPeerProc(t, provSock)
		consProc := StartPeerProc(t, consSock)
		prov := provProc.Dial(t)
		cons := consProc.Dial(t)

		_, pf := helloProvider(t, prov, "Ctx Prov", []string{"context"})
		_, cf := helloConsumer(t, cons, "org.conformance.ctx", "Ctx App", []string{"context"})
		if !HasFeature(pf, "context") || !HasFeature(cf, "context") {
			t.Skip("Broker declined context feature")
		}

		vocab128 := make([]string, 128)
		for i := range vocab128 {
			vocab128[i] = fmt.Sprintf("Term_%03d", i)
		}
		valid4096 := strings.Repeat("😀", 1024) // 4096 UTF-8 octets, 1024 runes.

		initCtx := map[string]any{
			"field_kind":    "code",
			"location":      "src/main.go",
			"before_cursor": "func main() {\n\t// tab+lf+cr\r\n",
			"selected":      "",
			"after_cursor":  valid4096,
			"surrounding":   "package main\n",
			"vocabulary":    vocab128,
		}
		sessID, startEv, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-ctx", initCtx)
		gotCtx, ok := startEv.Obj["context"].(map[string]any)
		if !ok || gotCtx["field_kind"] != "code" || gotCtx["selected"] != "" || gotCtx["after_cursor"] != valid4096 {
			t.Fatalf("initial DictationContext not relayed faithfully: %v", startEv.Obj["context"])
		}

		// Invalid contexts MUST fail with invalid_argument.
		badContexts := []map[string]any{
			{"before_cursor": strings.Repeat("😀", 1025)}, // 4100 UTF-8 octets (1025 runes!)
			{"before_cursor": "has\x00nul"},
			{"selected": "has\x1besc"},
			{"after_cursor": "has\x7fdel"},
			{"surrounding": "has\x0bvt"},
			{"location": "bad\nnewline"},
			{"location": strings.Repeat("😀", 65)},                                  // 260 octets
			{"vocabulary": append(append([]string(nil), vocab128...), "Term_128")}, // 129 items
			{"vocabulary": []string{"dup", "dup"}},
			{"vocabulary": []string{""}},
			{"vocabulary": []string{"bad\x00term"}},
		}
		for _, bad := range badContexts {
			mustCallError(t, cons, "context", map[string]any{"session": sessID, "context": bad}, "invalid_argument")
		}

		// Mid-session replacement.
		mustCallOK(t, cons, "context", map[string]any{
			"session": sessID,
			"context": map[string]any{"field_kind": "chat", "before_cursor": "updated"},
		})
		ctxEv1, _ := waitForEvent(t, prov, "context", 3*time.Second)
		c1 := ctxEv1.Obj["context"].(map[string]any)
		if c1["field_kind"] != "chat" || c1["before_cursor"] != "updated" || c1["location"] != nil {
			t.Fatalf("expected atomic replacement of DictationContext, got %v", c1)
		}

		// Mid-session clearing with context: null.
		mustCallOK(t, cons, "context", map[string]any{"session": sessID, "context": nil})
		ctxEv2, _ := waitForEvent(t, prov, "context", 3*time.Second)
		if ctxEv2.Obj["context"] != nil {
			t.Fatalf("expected context:null clearing event, got %s", string(ctxEv2.Raw))
		}

		mustCallOK(t, cons, "cancel", map[string]any{"session": sessID})
	})

	t.Run("asymmetric_consumer_has_context_provider_does_not", func(t *testing.T) {
		provProc := StartPeerProc(t, provSock)
		consProc := StartPeerProc(t, consSock)
		prov := provProc.Dial(t)
		cons := consProc.Dial(t)

		helloProvider(t, prov, "NoCtx Prov", []string{})
		_, cf := helloConsumer(t, cons, "org.conformance.hasctx", "HasCtx App", []string{"context"})
		if !HasFeature(cf, "context") {
			t.Skip("Broker declined context feature")
		}

		// Consumer start with valid context MUST succeed; Provider MUST NOT receive context.
		sessID, startEv, _ := startCapturedSession(t, cfg, prov, cons, consProc.PID, "app-hasctx", map[string]any{
			"field_kind": "email", "before_cursor": "Dear Alice,",
		})
		if startEv.Obj["context"] != nil {
			t.Fatalf("Broker leaked context to Provider that did not negotiate context: %s", string(startEv.Raw))
		}

		// Bounds still validated even when Provider doesn't negotiate context (§5.4.6).
		mustCallError(t, cons, "context", map[string]any{
			"session": sessID,
			"context": map[string]any{"before_cursor": "bad\x00nul"},
		}, "invalid_argument")

		// Valid mid-session context succeeds on Consumer and emits NO event to Provider.
		mustCallOK(t, cons, "context", map[string]any{
			"session": sessID,
			"context": map[string]any{"before_cursor": "should not forward"},
		})
		mustCallOK(t, cons, "cancel", map[string]any{"session": sessID})
		nextEv := readNextEvent(t, prov, 3*time.Second)
		if nextEv.Event != "ended" {
			t.Fatalf("Broker forwarded context event to Provider without context feature: %s", string(nextEv.Raw))
		}
	})

	t.Run("asymmetric_provider_has_context_consumer_does_not", func(t *testing.T) {
		provProc := StartPeerProc(t, provSock)
		consProc := StartPeerProc(t, consSock)
		prov := provProc.Dial(t)
		cons := consProc.Dial(t)

		helloProvider(t, prov, "HasCtx Prov", []string{"context"})
		helloConsumer(t, cons, "org.conformance.noctx", "NoCtx App", []string{})
		cfg.FocusSet(t, consProc.PID, "app-noctx")

		// Non-null context on start fails unsupported_feature (§5.4.6).
		mustCallError(t, cons, "start", map[string]any{
			"context": map[string]any{"field_kind": "chat"},
		}, "unsupported_feature")

		// Explicit context: null on start IS allowed without context feature (§5.4.6).
		startID, err := cons.SendCmd("start", map[string]any{"context": nil})
		if err != nil {
			t.Fatalf("send start(context:null): %v", err)
		}
		startEv, _ := waitForEvent(t, prov, "start_session", 3*time.Second)
		sessID := startEv.Obj["session"].(string)
		mustCallOK(t, prov, "start_result", map[string]any{"session": sessID, "accepted": true})
		r, _, err := cons.ReadReply(startID, 3*time.Second)
		if err != nil {
			t.Fatalf("read start reply: %v", err)
		}
		expectOK(t, r)

		// Any `op: "context"` (even with context: null!) MUST fail unsupported_feature (§5.4.6).
		mustCallError(t, cons, "context", map[string]any{"session": sessID, "context": nil}, "unsupported_feature")
		mustCallError(t, cons, "context", map[string]any{
			"session": sessID,
			"context": map[string]any{"field_kind": "chat"},
		}, "unsupported_feature")

		mustCallOK(t, cons, "cancel", map[string]any{"session": sessID})
	})
}
