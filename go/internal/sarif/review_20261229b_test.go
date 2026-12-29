package sarif

import (
	"strings"
	"testing"
)

// Review 2026-12-29 second pass, vocabulary: security /
// confirmation / sms / email / authenticator code labels
// were absent from sensitiveKVRe and sensitiveKeyName, so
// a labelled code in a message and securityCode-style
// property values shipped verbatim.
func TestReview29bCodeLabelVocabulary(t *testing.T) {
	code := strings.Repeat("7", 6)
	log := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM_RULE",
		Kind:   "fail",
		Level:  "warning",
		Message: Text{"security code: " + code +
			" confirmation code: " + code +
			" sms code: " + code +
			" email code: " + code +
			" authenticator code: " + code},
		Properties: map[string]any{
			"securityCode":      code,
			"confirmation_code": code,
			"smsCode":           code,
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
		t.Errorf("sarif leaked labelled code:\n%s", out)
	}
	for _, want := range []string{
		`"securityRoadmap": "shipped"`,
		`"note": "observed"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary property %s dropped:\n%s", want, out)
		}
	}
	// Positive control: stoplist prose stays readable.
	good := BuildSignalLog([]SignalInput{{
		Module: "adminpath", Verdict: "privileged_route_open",
		Subject: "GET /admin",
		Detail:  "security code: missing; confirmation page: open",
	}})
	if msg := good.Runs[0].Results[0].Message.Text; !strings.Contains(msg, "security code: missing") ||
		!strings.Contains(msg, "confirmation page: open") {
		t.Errorf("ordinary prose changed: %q", msg)
	}
}
