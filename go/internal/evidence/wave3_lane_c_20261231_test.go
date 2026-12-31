package evidence

// Wave3 lane C adversarial (2026-12-31): severity
// "CRITICAL" / " high " passed validation (which folds
// case/space) but shipped non-canonical in the pack, so
// exact-match consumers read a different severity than
// the contract accepted.

import (
	"strings"
	"testing"
)

func TestWave3LaneCSeverityCanonicalised(t *testing.T) {
	base, _ := confirmedInput(t)
	for in, want := range map[string]string{
		"CRITICAL": "critical",
		" high ":   "high",
		"Medium":   "medium",
		"":         "high",
	} {
		input := base
		input.Severity = in
		pack, err := Build(input)
		if err != nil {
			t.Fatalf("severity %q: %v", in, err)
		}
		if pack.Contract.Finding.Severity != want {
			t.Errorf("severity %q stored as %q, want %q",
				in, pack.Contract.Finding.Severity, want)
		}
		if !strings.Contains(string(pack.ContractJSON),
			`"severity": "`+want+`"`) {
			t.Errorf("severity %q not canonical in JSON", in)
		}
	}
	// Unknown severity still refused.
	input := base
	input.Severity = "severe"
	if _, err := Build(input); err == nil {
		t.Fatal("unknown severity accepted")
	}
}
