package sarif

import (
	"strings"
	"testing"
)

// Third pass, vocabulary: plural labels in messages and
// plural property keys (backupCodes, apiKeys) are the same
// labelled secrets as their singular forms, but shipped
// verbatim.
func TestReview29cPluralLabelsRedacted(t *testing.T) {
	code := strings.Repeat("7", 6)
	log := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM_RULE",
		Kind:   "fail",
		Level:  "warning",
		Message: Text{"backup codes: " + code +
			" api keys: " + code + " passwords: " + code},
		Properties: map[string]any{
			"backupCodes": code,
			"apiKeys":     code,
			// Positive controls: ordinary keys survive.
			"securityRoadmap": "shipped",
			"note":            "observed",
		},
	}}}}}
	data, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	if strings.Contains(out, code) {
		t.Errorf("sarif leaked plural-labelled code:\n%s", out)
	}
	for _, want := range []string{
		`"securityRoadmap": "shipped"`, `"note": "observed"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary property %s dropped:\n%s", want, out)
		}
	}
}
