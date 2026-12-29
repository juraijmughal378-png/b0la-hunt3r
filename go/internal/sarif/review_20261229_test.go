package sarif

import (
	"strings"
	"testing"
)

// Review 2026-12-29: passcode / access-code / login-code
// labels were absent from sensitiveKVRe and from
// sensitiveKeyName, so a labelled code in a message and
// passcode/accessCode/loginCode property values shipped
// verbatim. Spaced claim assignments in message text
// ("isFinding = true", "severity:critical") likewise
// dodged neutraliseClaimText.
func TestReview20261229CodeLabelsAndSpacedClaims(t *testing.T) {
	code := strings.Repeat("7", 6)
	log := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM_RULE",
		Kind:   "fail",
		Level:  "warning",
		Message: Text{"passcode: " + code + " access code: " + code +
			" login code: " + code +
			" isFinding = true severity:critical"},
		Properties: map[string]any{
			"passcode":   code,
			"accessCode": code,
			"loginCode":  code,
			// Positive controls: ordinary keys survive.
			"accessRoadmap":   "shipped",
			"cleanupVerified": true,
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
	for _, banned := range []string{
		"isFinding = true", "severity:critical",
	} {
		if strings.Contains(out, banned) {
			t.Errorf("sarif kept claim %q:\n%s", banned, out)
		}
	}
	if !strings.Contains(out, `"isFinding": false`) {
		t.Errorf("forced honesty pair missing:\n%s", out)
	}
	for _, want := range []string{
		`"accessRoadmap": "shipped"`,
		`"cleanupVerified": true`,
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
		Detail:  "passcode: missing; login page: open",
	}})
	if msg := good.Runs[0].Results[0].Message.Text; !strings.Contains(msg, "passcode: missing") ||
		!strings.Contains(msg, "login page: open") {
		t.Errorf("ordinary prose changed: %q", msg)
	}
}
