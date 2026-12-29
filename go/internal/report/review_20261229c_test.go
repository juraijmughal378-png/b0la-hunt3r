package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Third pass, vocabulary: plural labels (backup codes, api
// keys, passwords) are the same labelled secrets as their
// singular forms, but rendered verbatim.
func TestReview29cPluralLabelsRedacted(t *testing.T) {
	code := strings.Repeat("7", 6)
	for _, detail := range []string{
		"backup codes: " + code,
		"api keys: " + code,
		"passwords: " + code,
		"tokens: " + code,
		"security codes=" + code,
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
	// Controls: stoplist plural prose stays readable.
	detail := "backup codes: missing; api keys: required"
	out := Markdown([]signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /x", Detail: detail}}, Meta{})
	for _, want := range []string{"backup codes: missing", "api keys: required"} {
		if !strings.Contains(out, want) {
			t.Errorf("prose %q lost:\n%s", want, out)
		}
	}
}
