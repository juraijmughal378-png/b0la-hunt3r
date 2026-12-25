package sarif

import (
	"encoding/json"
	"strings"
	"testing"
)

// Lane H 2026-12-25: isFinding forcing dodged by rule-ID
// separator spellings, custom rule IDs, property-key
// spellings and nesting; inconclusive/signal results could
// inflate to error/pass.
func TestLaneHSARIFHonestyForcing(t *testing.T) {
	ruleIDs := []string{
		"BOLA_POLICY_VIOLATION", "bola_policy_violation",
		"BOLA-POLICY-VIOLATION", "BOLA.POLICY.VIOLATION",
		"BOLA__POLICY__VIOLATION", "BOLA_SIGNAL_X_Y",
		"bola-signal-x-y", "CUSTOM_RULE", "BOLA_CONFIRMED_FINDING",
	}
	for _, id := range ruleIDs {
		log := &Log{Runs: []Run{{Results: []Result{{
			RuleID: id, Level: "error", Message: Text{"m"},
			Properties: map[string]any{
				"isFinding": true, "authenticatedFinding": true,
				"IsFinding": true, "is_finding": true,
				"is-finding": true, "confirmed": true,
				"signatureVerified": true, "manifestVerified": true,
				"nested": map[string]any{"isFinding": true,
					"authenticatedFinding": true},
				"list":            []any{map[string]any{"isFinding": true}},
				"cleanupVerified": true,
			}}}}}}
		raw, err := json.Marshal(log)
		if err != nil {
			t.Fatal(err)
		}
		out := string(raw)
		for _, bad := range []string{
			`"isFinding":true`, `"authenticatedFinding":true`,
			`"IsFinding":true`, `"is_finding":true`,
			`"is-finding":true`, `"confirmed":true`,
			`"signatureVerified":true`, `"manifestVerified":true`,
		} {
			if strings.Contains(out, bad) {
				t.Errorf("rule %q marshalled %s:\n%s", id, bad, out)
			}
		}
		if !strings.Contains(out, `"isFinding":false`) ||
			!strings.Contains(out, `"authenticatedFinding":false`) {
			t.Errorf("rule %q missing forced honesty pair:\n%s", id, out)
		}
		// Ordinary verified-adjacent keys survive.
		if !strings.Contains(out, `"cleanupVerified":true`) {
			t.Errorf("rule %q dropped cleanupVerified:\n%s", id, out)
		}
	}
}

func TestLaneHSARIFLevelKindCaps(t *testing.T) {
	cases := []struct {
		ruleID, level, kind, wantLevel string
	}{
		{RuleInconclusive, "error", "pass", "note"},
		{"BOLA-INCONCLUSIVE", "error", "pass", "note"},
		{RuleExposureSensitive, "error", "pass", "warning"},
		{"bola-signal-x-y", "error", "pass", "warning"},
		{RulePolicyViolation, "error", "pass", "error"},
	}
	for _, tc := range cases {
		log := &Log{Runs: []Run{{
			Tool: Tool{Driver: Driver{Rules: []Rule{{
				ID:                   tc.ruleID,
				DefaultConfiguration: Configuration{Level: "error"},
			}}}},
			Results: []Result{{RuleID: tc.ruleID, Level: tc.level,
				Kind: tc.kind, Message: Text{"m"}}},
		}}}
		raw, err := json.Marshal(log)
		if err != nil {
			t.Fatal(err)
		}
		var decoded Log
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		res := decoded.Runs[0].Results[0]
		if res.Level != tc.wantLevel || res.Kind != "fail" {
			t.Errorf("rule %q level=%q kind=%q, want %q/fail",
				tc.ruleID, res.Level, res.Kind, tc.wantLevel)
		}
		for _, rule := range decoded.Runs[0].Tool.Driver.Rules {
			if rule.ID == res.RuleID &&
				levelRank(rule.DefaultConfiguration.Level) > levelRank(tc.wantLevel) {
				t.Errorf("rule %q default level %q above cap %q",
					tc.ruleID, rule.DefaultConfiguration.Level, tc.wantLevel)
			}
		}
	}
	// Separator spelling canonicalises to the builder rule ID.
	log := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "BOLA-POLICY-VIOLATION", Level: "error", Message: Text{"m"}}}}}}
	raw, _ := json.Marshal(log)
	if !strings.Contains(string(raw), `"ruleId":"BOLA_POLICY_VIOLATION"`) {
		t.Errorf("rule ID not canonicalised:\n%s", raw)
	}
}
