package negtest

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Review 2026-12-26: generated suites that pass on a
// vulnerable target, and downgrade disguises.
//
// 1. foldRuleDisguise destroyed the combining-mark and
//    enclosed-letter spellings proofcontract folds (same
//    hole as bolataxonomy), so a non-confirming rule in
//    either spelling generated a suite pinning an unproven
//    hole.
// 2. Only DELETE ran its negative legs before the owner
//    leg. A one-shot state-changing action (POST cancel,
//    PUT/PATCH transition) had the same vacuous-pass shape
//    lane G fixed for DELETE: the owner leg consumed the
//    transition first, the cross-identity leg then met a
//    404 state refusal, and a vulnerable target passed.

func TestReview20261226CombiningEnclosedRuleRefused(t *testing.T) {
	base := Finding{Method: "GET", URLTemplate: "/api/notes/{id}",
		ObjectID: "1", Owner: "alice", Attacker: "bob",
		Verdict: "CONFIRMED"}
	for _, rule := range []string{
		"access_refuse\u0301d", "shared/base\u0301line",
		"ⓐccess_refused", "ⓐccess/refused",
	} {
		f := base
		f.Rule = rule
		if _, err := Generate([]Finding{f}, Options{}); err == nil {
			t.Errorf("rule %q generated a suite", rule)
		}
		if _, err := GenerateWorkflow([]Finding{f}, WorkflowOptions{}); err == nil {
			t.Errorf("rule %q generated a workflow", rule)
		}
	}
	for _, rule := range []string{
		"canary_marker_match", "operator prose", "",
	} {
		f := base
		f.Rule = rule
		if _, err := Generate([]Finding{f}, Options{}); err != nil {
			t.Errorf("rule %q refused: %v", rule, err)
		}
	}
}

// One-shot POST cancel: whoever cancels first wins, later
// cancels meet 404. Owner-first passes a vulnerable
// target; negatives-first must fail it and still pass a
// defended one (owner leg last, seed intact).
func TestReview20261226StateChangingNegativesFirst(t *testing.T) {
	f := Finding{
		ID: "post-cancel", Method: "POST",
		URLTemplate: "/api/orders/{id}/cancel", ObjectID: "ord-1",
		Owner: "alice", Attacker: "bob",
		CanaryEnv: "BOLA_NEGTEST_CANARY_POST_CANCEL",
	}
	suite := mustGenerate(t, []Finding{f}, Options{})
	// Manifest states the order the artefacts run.
	if !strings.Contains(suite.Manifest, `"unauthenticated_status"`) ||
		strings.Index(suite.Manifest, `"unauthenticated_status"`) >
			strings.Index(suite.Manifest, `"owner_positive_control"`) {
		t.Errorf("manifest checks are not negatives-first:\n%s", suite.Manifest)
	}
	if !strings.Contains(suite.ShellScript,
		`[ "$_method" = "POST" ]`) {
		t.Errorf("shell script does not run POST negatives first")
	}

	server := func(vulnerable bool) *httptest.Server {
		var cancelled atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cancelled.Load() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			switch r.Header.Get("Authorization") {
			case "Bearer " + runOwnerToken:
				cancelled.Store(true)
				fmt.Fprintf(w, `{"note":%q}`, runCanary)
			case "Bearer " + runAttackToken:
				if vulnerable {
					cancelled.Store(true)
					fmt.Fprintf(w, `{"note":%q}`, runCanary)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	env := []string{
		"BOLA_NEGTEST_TOKEN_ALICE=" + runOwnerToken,
		"BOLA_NEGTEST_TOKEN_BOB=" + runAttackToken,
		"BOLA_NEGTEST_CANARY_POST_CANCEL=" + runCanary,
	}
	out, err := laneGRunGenerated(t, suite, server(false).URL, env)
	if err != nil {
		t.Fatalf("defended one-shot POST server must pass: %v\n%s", err, out)
	}
	out, err = laneGRunGenerated(t, suite, server(true).URL, env)
	if err == nil {
		t.Fatalf("vulnerable one-shot POST server PASSED (owner-first vacuous pass):\n%s", out)
	}
	if !strings.Contains(out, "cross-identity") {
		t.Errorf("vulnerable POST run should name cross-identity:\n%s", out)
	}
}
