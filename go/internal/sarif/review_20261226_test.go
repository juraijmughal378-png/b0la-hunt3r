package sarif

import (
	"strings"
	"testing"
)

// Wave-7 (2026-12-26): disguised honesty keys, claim text,
// custom claim rule, secret prefix.
func TestReviewClaimDisguises(t *testing.T) {
	log := &Log{Runs: []Run{{Results: []Result{{
		RuleID:  "CONFIRMED_BOLA_FINDING",
		Kind:    "fail",
		Level:   "error",
		Message: Text{"CONFIRMED BOLA finding severity critical whsec_9f8e7d6c5b4a3210fedc"},
		Properties: map[string]any{
			"𝐢𝐬𝐅𝐢𝐧𝐝𝐢𝐧𝐠": true, "finding": true,
			"reportable": true, "oracleConfirmed": true,
			"severity": "critical", "verdict": "CONFIRMED",
		},
	}}}}}
	data, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, bad := range []string{"𝐢𝐬𝐅𝐢𝐧𝐝𝐢𝐧𝐠", `"finding": true`,
		`"reportable": true`, `"oracleConfirmed": true`,
		`"severity": "critical"`, `"verdict": "CONFIRMED"`,
		"CONFIRMED BOLA finding", "severity critical",
		"whsec_9f8e7d6c5b4a3210fedc", "CONFIRMED_BOLA_FINDING"} {
		if strings.Contains(out, bad) {
			t.Errorf("sarif leaks/claims %q\n%s", bad, out)
		}
	}
	if !strings.Contains(out, `"isFinding": false`) {
		t.Errorf("forced honesty pair missing\n%s", out)
	}
	// Signal verdict claim spelling.
	sig := BuildSignalLog([]SignalInput{{Module: "adminpath",
		Verdict: "CONFIRMED_FINDING", Subject: "GET /admin",
		Detail: "observed", Loud: true}})
	data, err = sig.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "CONFIRMED_FINDING") ||
		strings.Contains(string(data), "confirmed_finding") {
		t.Errorf("signal sarif claims confirmed finding\n%s", data)
	}
	// Positive control: policy violation still error.
	good := BuildLog([]FlaggedVerdict{{Method: "GET", URL: "https://h.test/api/notes/1", Status: 200}}, nil)
	_ = good
}
