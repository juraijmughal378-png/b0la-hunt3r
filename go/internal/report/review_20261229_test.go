package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Review 2026-12-29: passcode / access-code / login-code
// labels were absent from labelledRe, so a plainly
// labelled one-time code rendered verbatim in both
// reports (replayplan already treats passcode as
// sensitive). Spaced claim assignments
// ("isFinding = true", "severity:critical") likewise
// dodged neutraliseClaims, which only knew the glued
// "=" and "key: value" spellings.
func TestReview20261229CodeLabelsRedacted(t *testing.T) {
	code := strings.Repeat("7", 6)
	for _, detail := range []string{
		"passcode: " + code,
		"access code: " + code,
		"login code: " + code,
		"passcode " + code,
		"access-code=" + code,
		"login_code=" + code,
	} {
		found := []signals.Signal{{Module: "m", Verdict: "v",
			Subject: "GET /x", Detail: detail}}
		for name, out := range map[string]string{
			"markdown": Markdown(found, Meta{}),
			"html":     HTML(found, Meta{}),
		} {
			if strings.Contains(out, code) {
				t.Errorf("detail %q/%s leaked code:\n%s", detail, name, out)
			}
			if !strings.Contains(out, "[redacted]") &&
				!strings.Contains(out, `\[redacted\]`) {
				t.Errorf("detail %q/%s not redacted:\n%s", detail, name, out)
			}
		}
	}
	// Positive controls: stoplist values and ordinary
	// prose sharing the stems stay readable.
	detail := "passcode: missing; access code: missing; " +
		"login page: open; access roadmap: shipped; " +
		"passage: open for review"
	out := Markdown([]signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /x", Detail: detail}}, Meta{})
	for _, want := range []string{
		"passcode: missing", "access code: missing",
		"login page: open", "access roadmap: shipped",
		"passage: open for review",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary prose %q lost:\n%s", want, out)
		}
	}
}

func TestReview20261229SpacedClaimAssignments(t *testing.T) {
	detail := "isFinding = true severity = critical " +
		"confirmed = yes isFinding= true severity:critical"
	found := []signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /x", Detail: detail}}
	for name, out := range map[string]string{
		"markdown": Markdown(found, Meta{}),
		"html":     HTML(found, Meta{}),
	} {
		for _, banned := range []string{
			"isFinding = true", "severity = critical",
			"confirmed = yes", "isFinding= true",
			"severity:critical",
		} {
			if strings.Contains(out, banned) {
				t.Errorf("%s kept claim %q:\n%s", name, banned, out)
			}
		}
		if !strings.Contains(out, "false") {
			t.Errorf("%s claim not forced false:\n%s", name, out)
		}
	}
	// Positive controls: honest prose and an already
	// false assignment are untouched.
	good := "becomes a finding only when the oracle " +
		"confirms; severity: unknown; isFinding = false"
	out := Markdown([]signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /x", Detail: good}}, Meta{})
	if !strings.Contains(out, good) {
		t.Errorf("honest prose changed:\n%s", out)
	}
}
