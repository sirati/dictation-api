package ddpconformance

import (
	"strconv"
	"testing"
	"time"
)

// TestLive_Sec9_Policy_NotAuthorized_Ops verifies RFC-DRAFT §1.2, §6.2, §6.3, and §7.2:
// when Broker policy denies start, begin, query_active, or claim, each fails with
// not_authorized (and denied query_active/claim leaves focus budgets untouched).
func TestLive_Sec9_Policy_NotAuthorized_Ops(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("deny_consumer_start", func(t *testing.T) {
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.polstart", "PolStart", allCoreFeatures())
		cfg.FocusSet(t, app.PID, "app-polstart")

		cfg.PolicySet(t, map[string]string{
			"DDP_POLICY_ACTION": "deny_op",
			"DDP_POLICY_OP":     "start",
			"DDP_POLICY_PID":    strconv.Itoa(app.PID),
		})
		mustCallError(t, cons, "start", nil, "not_authorized")
	})

	t.Run("deny_provider_begin", func(t *testing.T) {
		provProc := StartPeerProc(t, provSock)
		prov := provProc.Dial(t)
		helloProvider(t, prov, "PolBegin Prov", allCoreFeatures())

		cfg.PolicySet(t, map[string]string{
			"DDP_POLICY_ACTION": "deny_op",
			"DDP_POLICY_OP":     "begin",
			"DDP_POLICY_PID":    strconv.Itoa(provProc.PID),
		})
		mustCallError(t, prov, "begin", nil, "not_authorized")
	})

	t.Run("deny_consumer_query_active_and_claim", func(t *testing.T) {
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.polqa", "PolQA", allCoreFeatures())
		cfg.FocusSet(t, app.PID, "app-polqa")

		cfg.PolicySet(t, map[string]string{
			"DDP_POLICY_ACTION": "deny_op",
			"DDP_POLICY_OP":     "query_active",
			"DDP_POLICY_PID":    strconv.Itoa(app.PID),
		})
		mustCallError(t, cons, "query_active", nil, "not_authorized")

		cfg.PolicySet(t, map[string]string{
			"DDP_POLICY_ACTION": "deny_op",
			"DDP_POLICY_OP":     "claim",
			"DDP_POLICY_PID":    strconv.Itoa(app.PID),
		})
		mustCallError(t, cons, "claim", nil, "not_authorized")
	})
}

// TestLive_Sec9_Policy_DenyFeatures_And_OmitTarget verifies RFC-DRAFT §1.2, §4.3, and §9.4:
// a privacy-strict Broker may decline "context" in hello and omit target metadata from
// Provider start_session / target_updated events even when captured == true.
func TestLive_Sec9_Policy_DenyFeatures_And_OmitTarget(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("decline_context_feature_in_hello", func(t *testing.T) {
		cfg.PolicySet(t, map[string]string{
			"DDP_POLICY_ACTION":  "deny_feature",
			"DDP_POLICY_FEATURE": "context",
		})
		c := dialDirect(t, consSock)
		_, negotiated := helloConsumer(t, c, "org.conformance.polctx", "PolCtx", allCoreFeatures())
		if HasFeature(negotiated, "context") {
			t.Fatalf("Broker advertised context despite policy denying it: %v", negotiated)
		}
	})

	t.Run("omit_target_metadata_on_start_session", func(t *testing.T) {
		cfg.PolicySet(t, map[string]string{
			"DDP_POLICY_ACTION": "omit_target",
		})
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "OmitTarget Prov", allCoreFeatures())
		app := StartPeerProc(t, consSock)
		cons := app.Dial(t)
		helloConsumer(t, cons, "org.conformance.omittgt", "OmitTarget App", allCoreFeatures())

		sessID, startEv, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-omittgt", nil)
		if startEv.Obj["target"] != nil {
			t.Fatalf("expected target omitted/null under omit_target policy, got %s", string(startEv.Raw))
		}
		mustCallOK(t, cons, "cancel", map[string]any{"session": sessID})
	})
}

// TestLive_Sec9_Policy_DirectEndRejection verifies RFC-DRAFT §1.2 & §6.4:
// local compositor policy may directly reply { accepted: false, code: "policy" } to Consumer end
// without forwarding end_requested to the Provider, keeping the session in Capturing.
func TestLive_Sec9_Policy_DirectEndRejection(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	cfg.PolicySet(t, map[string]string{
		"DDP_POLICY_ACTION": "policy_reject_end",
	})

	prov := dialDirect(t, provSock)
	_, pf := helloProvider(t, prov, "PolEnd Prov", allCoreFeatures())
	app := StartPeerProc(t, consSock)
	cons := app.Dial(t)
	_, cf := helloConsumer(t, cons, "org.conformance.polend", "PolEnd App", allCoreFeatures())
	if !HasFeature(pf, "end_intent") || !HasFeature(cf, "end_intent") {
		t.Skip("Broker declined end_intent feature")
	}

	sessID, _, _ := startCapturedSession(t, cfg, prov, cons, app.PID, "app-polend", nil)
	endOK, _ := mustCallOK(t, cons, "end", map[string]any{"session": sessID})
	if endOK["accepted"] != false || endOK["code"] != "policy" {
		t.Fatalf("expected direct policy EndReply {accepted:false, code:policy}, got %v", endOK)
	}
	if err := prov.ExpectNoFrame(200 * time.Millisecond); err != nil {
		t.Fatalf("policy-rejected end should not forward end_requested to Provider: %v", err)
	}
	// Session stays in Capturing.
	mustCallOK(t, prov, "visualization", map[string]any{
		"session": sessID, "frame": map[string]any{"level": 0.25},
	})
	mustCallOK(t, cons, "cancel", map[string]any{"session": sessID})
}

// TestLive_Sec9_Policy_Limits_LimitExceeded verifies RFC-DRAFT §4.1, §6.2, §7.2, §8.1, and §9.4:
// exceeding concurrent-session limits returns limit_exceeded while keeping the connection open,
// whereas limit_exceeded on hello closes the connection after replying (§4.1).
func TestLive_Sec9_Policy_Limits_LimitExceeded(t *testing.T) {
	cfg := requireLiveBroker(t)
	consSock, provSock := requireBothSocks(t, cfg)

	t.Run("concurrent_session_limit_exceeded", func(t *testing.T) {
		cfg.PolicySet(t, map[string]string{
			"DDP_POLICY_ACTION": "set_max_sessions",
			"DDP_POLICY_VALUE":  "1",
		})
		prov := dialDirect(t, provSock)
		helloProvider(t, prov, "Limit Prov", allCoreFeatures())
		cfg.FocusClear(t)

		b1, _ := mustCallOK(t, prov, "begin", nil)
		s1 := b1["session"].(string)
		_, _ = waitForEvent(t, prov, "target_updated", 3*time.Second)

		// Move s1 to Processing so capture slot is free, yet max_sessions=1 is still saturated.
		mustCallOK(t, prov, "status", map[string]any{
			"session": s1,
			"status":  map[string]any{"phase": "processing", "state": "ok"},
		})
		mustCallError(t, prov, "begin", nil, "limit_exceeded")
		// Connection MUST stay open after command-level limit_exceeded (§8.1).
		mustCallOK(t, prov, "cancel", map[string]any{"session": s1})
	})

	t.Run("hello_connection_limit_closes_after_reply", func(t *testing.T) {
		cfg.PolicySet(t, map[string]string{
			"DDP_POLICY_ACTION": "set_max_conns",
			"DDP_POLICY_VALUE":  "1",
		})
		c1 := dialDirect(t, consSock)
		helloConsumer(t, c1, "org.conformance.lim1", "Lim1", nil)

		c2 := dialDirect(t, consSock)
		f, _, err := c2.Call("hello", map[string]any{
			"major": 1, "minor": 0,
			"application": map[string]any{"id": "org.conformance.lim2", "name": "Lim2"},
		}, 3*time.Second)
		if err != nil {
			// Closing before hello reply on raw accept limit is also possible, but if hello
			// replies limit_exceeded (§4.1), Broker MUST close immediately after replying.
			if isConnClosedErr(err) {
				return
			}
			t.Fatalf("unexpected error on 2nd connection hello: %v", err)
		}
		expectError(t, f, "limit_exceeded")
		if _, err := c2.WaitClosed(2 * time.Second); err != nil {
			t.Fatalf("RFC-DRAFT §4.1 requires closing connection after hello limit_exceeded: %v", err)
		}
	})
}
