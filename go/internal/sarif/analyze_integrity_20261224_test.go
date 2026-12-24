package sarif

import (
	"encoding/json"
	"strings"
	"testing"
)

// Lane AJ 2026-12-24: analyze SARIF results are analysis
// verdicts / exposure observations from recorded traffic.
// Even policy_violation at error level is not an
// oracle-confirmed Finding (that word belongs to the
// second-run reproduction rule) and nothing here checks a
// pack manifest/signature, so every result must be
// machine-readably not a finding and not authenticated —
// matching the signals SARIF honesty properties (lane AG).
func TestAnalyzeSARIFHonestyProperties(t *testing.T) {
	log := BuildLog(flaggedFixture(), exposureFixture())
	results := log.Runs[0].Results
	if len(results) != 4 {
		t.Fatalf("results = %d, want 4", len(results))
	}
	levels := map[string]string{}
	for _, res := range results {
		levels[res.RuleID] = res.Level
		if got, ok := res.Properties["isFinding"].(bool); !ok || got {
			t.Fatalf("%s isFinding = %v, want false", res.RuleID, res.Properties["isFinding"])
		}
		if got, ok := res.Properties["authenticatedFinding"].(bool); !ok || got {
			t.Fatalf("%s authenticatedFinding = %v, want false",
				res.RuleID, res.Properties["authenticatedFinding"])
		}
	}
	// Honesty labelling must not soften the levels: the
	// policy_violation signal still stands at error.
	if levels[RulePolicyViolation] != "error" {
		t.Fatalf("policy_violation level = %q, want error", levels[RulePolicyViolation])
	}
	if levels[RuleInconclusive] != "note" {
		t.Fatalf("inconclusive level = %q, want note", levels[RuleInconclusive])
	}
	raw, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); !strings.Contains(got, `"isFinding": false`) ||
		!strings.Contains(got, `"authenticatedFinding": false`) ||
		strings.Contains(got, `"isFinding": true`) ||
		strings.Contains(got, `"authenticatedFinding": true`) {
		t.Fatalf("marshalled SARIF honesty properties wrong:\n%s", got)
	}
}

// A hand-built Log claiming isFinding/authenticatedFinding
// under an analyze or signal rule ID must not marshal the
// false claim: normalisation forces both to false.
func TestAnalyzeSARIFHonestyForcedAtMarshal(t *testing.T) {
	for _, ruleID := range []string{
		RulePolicyViolation, RuleInconclusive,
		RuleExposureUndeclared, RuleExposureSensitive,
		"BOLA_SIGNAL_ADMINPATH_PRIVILEGED_ROUTE_OPEN",
	} {
		log := &Log{Runs: []Run{{
			Tool: Tool{Driver: Driver{Name: "B0LA-HUNT3R", Rules: rules()}},
			Results: []Result{{
				RuleID:  ruleID,
				Level:   "error",
				Message: Text{"hand-built claim"},
				Properties: map[string]any{
					"isFinding":            true,
					"authenticatedFinding": true,
				},
			}},
		}}}
		raw, err := json.Marshal(log)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(raw); strings.Contains(got, `"isFinding":true`) ||
			strings.Contains(got, `"authenticatedFinding":true`) ||
			!strings.Contains(got, `"isFinding":false`) ||
			!strings.Contains(got, `"authenticatedFinding":false`) {
			t.Fatalf("%s marshalled a false authenticity claim:\n%s", ruleID, got)
		}
	}
}
