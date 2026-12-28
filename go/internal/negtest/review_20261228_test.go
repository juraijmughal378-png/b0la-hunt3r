package negtest

import (
	"strings"
	"testing"
)

// Review 2026-12-28.
//
// 1. Mid-word invisible rule disguise (same hole as
//    bolataxonomy): foldRuleDisguise separator-folded every
//    non-letter/digit, so "acce\u200bss_refused" normalised
//    to the unknown "acce_ss_refused" and generated a suite
//    pinning a downgraded finding, though a reviewer reads
//    access_refused. Invisible runes are a separator or
//    nothing; a name reading as a known rule under either
//    reading must bind.
// 2. Shell/Go scan-bound parity: the generated Go suite
//    refuses a response body over 64 MiB unscanned, but the
//    shell suite wrote the body to a temp file with no size
//    bound at all — a target streaming a huge body fills
//    the CI disk within the 15s curl timeout. curl needs
//    the same bound (--max-filesize), failing loudly via
//    the existing non-zero-exit -> status 000 path.

func TestReview20261228MidWordInvisibleRuleRefused(t *testing.T) {
	base := Finding{Method: "GET", URLTemplate: "/api/notes/{id}",
		ObjectID: "1", Owner: "alice", Attacker: "bob",
		Verdict: "CONFIRMED"}
	for _, rule := range []string{
		"acce\u200bss_refused",
		"acce\u200dss_refused",
		"acce\u00adss_refused",
		"acce\ufeffss_refused",
		"acce\u2060ss_refused",
		"acce\U000e0073ss_refused",
		"shared_base\u200bline",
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
	// Positive controls: confirming/free-text/absent rules
	// generate, and the between-words separator spelling
	// still refuses.
	for _, rule := range []string{"canary_marker_match", "operator prose", ""} {
		f := base
		f.Rule = rule
		if _, err := Generate([]Finding{f}, Options{}); err != nil {
			t.Errorf("rule %q refused: %v", rule, err)
		}
	}
	f := base
	f.Rule = "shared\u200bbaseline"
	if _, err := Generate([]Finding{f}, Options{}); err == nil {
		t.Error("between-words shared baseline generated a suite")
	}
}

func TestReview20261228ShellBodySizeBound(t *testing.T) {
	suite, err := Generate([]Finding{
		{Method: "GET", URLTemplate: "/api/notes/{id}",
			ObjectID: "1", Owner: "alice", Attacker: "bob"},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// 64 MiB, the Go suite's canary scan bound (64<<20).
	if !strings.Contains(suite.ShellScript, "--max-filesize 67108864") {
		t.Error("shell suite has no 64 MiB --max-filesize bound matching the Go suite")
	}
	if !strings.Contains(suite.GoTest, "64<<20") {
		t.Error("Go suite scan bound changed; shell bound must be re-matched")
	}
}
