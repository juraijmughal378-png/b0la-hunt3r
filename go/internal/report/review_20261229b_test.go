package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Review 2026-12-29 second pass, vocabulary: security /
// confirmation / sms / email / authenticator code labels
// were absent from labelledRe, so a plainly labelled
// one-time code rendered verbatim in both reports.
func TestReview29bCodeLabelVocabulary(t *testing.T) {
	code := strings.Repeat("7", 6)
	for _, detail := range []string{
		"security code: " + code,
		"confirmation code: " + code,
		"sms code: " + code,
		"email code: " + code,
		"authenticator code: " + code,
		"security_code=" + code,
		"confirmationCode=" + code,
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
		}
	}
	// Positive controls: stoplist values and ordinary prose
	// sharing the stems stay readable.
	detail := "security code: missing; confirmation page: open; " +
		"email address: public; security roadmap: shipped"
	out := Markdown([]signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /x", Detail: detail}}, Meta{})
	for _, want := range []string{
		"security code: missing", "confirmation page: open",
		"email address: public", "security roadmap: shipped",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary prose %q lost:\n%s", want, out)
		}
	}
}
