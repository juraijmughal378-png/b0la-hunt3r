package sarif

import (
	"strings"
	"testing"
)

// Review 2026-12-28: honestyPropertyKey dropped
// isFinding/confirmed/finding claim keys, but the glued
// compound spellings confirmedFinding, findingConfirmed
// and verifiedFinding — the same claim in one word —
// marshalled true beside the forced isFinding=false pair,
// at top level and nested.
func TestReviewCompoundClaimPropertyKeysDropped(t *testing.T) {
	log := &Log{Runs: []Run{{Results: []Result{{
		RuleID:  "CUSTOM_RULE",
		Kind:    "fail",
		Level:   "warning",
		Message: Text{"observed shape; verify before treating as a finding"},
		Properties: map[string]any{
			"confirmedFinding": true,
			"findingConfirmed": true,
			"verifiedFinding":  true,
			"nested":           map[string]any{"confirmedFinding": true},
			// Positive controls: ordinary keys survive.
			"cleanupVerified": true,
			"note":            "observed",
		},
	}}}}}
	data, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, bad := range []string{
		`"confirmedFinding": true`,
		`"findingConfirmed": true`,
		`"verifiedFinding": true`,
	} {
		if strings.Contains(out, bad) {
			t.Errorf("sarif marshalled claim property %s:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, `"isFinding": false`) ||
		!strings.Contains(out, `"authenticatedFinding": false`) {
		t.Errorf("forced honesty pair missing:\n%s", out)
	}
	if !strings.Contains(out, `"cleanupVerified": true`) ||
		!strings.Contains(out, `"note": "observed"`) {
		t.Errorf("ordinary properties dropped:\n%s", out)
	}
}
