package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Review 2026-12-28 third pass: scrubSecrets' trigger
// guard for labelledRe omitted the pass/code/product/mfa
// stems, so labelled secrets whose label and value carry
// none of the listed trigger words rendered verbatim.
// The wave30 case "pass-word=hunter2secret99" only passed
// because the value itself contains "secret".
func TestReview20261228cLabelledTriggerGuardStems(t *testing.T) {
	cases := []struct{ detail, banned string }{
		{"pass-word: hunter2x", "hunter2x"},
		{"pass word = hunter2x", "hunter2x"},
		{"pass.word: hunter2x", "hunter2x"},
		{"one-time code: 482916", "482916"},
		{"mfa code: 731905", "731905"},
		{"product key: ABCD1234EFGH", "ABCD1234EFGH"},
	}
	for _, tc := range cases {
		found := []signals.Signal{{Module: "m", Verdict: "v",
			Subject: "GET /x", Detail: tc.detail}}
		for name, out := range map[string]string{
			"markdown": Markdown(found, Meta{}),
			"html":     HTML(found, Meta{}),
		} {
			if strings.Contains(out, tc.banned) {
				t.Errorf("detail %q/%s leaked %q:\n%s", tc.detail, name, tc.banned, out)
			}
			if !strings.Contains(out, "[redacted]") &&
				!strings.Contains(out, `\[redacted\]`) {
				t.Errorf("detail %q/%s not redacted:\n%s", tc.detail, name, out)
			}
		}
	}
	// Positive controls: stoplist values and ordinary
	// prose sharing the new stems stay readable.
	detail := "pass-word: missing; product key: missing; " +
		"one-time code: missing; passage: open for review; " +
		"product roadmap: shipped; code review: done"
	out := Markdown([]signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /x", Detail: detail}}, Meta{})
	for _, want := range []string{
		"pass-word: missing", "product key: missing",
		"one-time code: missing", "passage: open for review",
		"product roadmap: shipped", "code review: done",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary prose %q lost:\n%s", want, out)
		}
	}
}
