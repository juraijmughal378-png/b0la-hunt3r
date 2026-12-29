package sri

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: link/style/img/base/meta
// tokens in "in select" mode are ignored — nothing
// loads, the base never re-roots, and an
// upgrade-insecure-requests meta there upgrades
// nothing. A script in <select> still loads.
func TestReview20261229bSelectContextInert(t *testing.T) {
	for _, body := range []string{
		`<select><link rel="stylesheet" href="https://cdn.example.net/x.css"></select>`,
		`<select><style>@import "http://cdn.example.net/x.css";</style></select>`,
		`<select><img src="http://cdn.example.net/x.png"></select>`,
		`<select><base href="https://evil.example.net/"></select><script src="/x.js"></script>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("inert %q judged: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		`<select><meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"></select><script src="http://cdn.example.net/x.js"></script>`)})
	if e, ok := verdicts(entries)[VerdictMixedActive]; !ok || !e.Loud {
		t.Errorf("in-select upgrade meta suppressed mixed content: %+v", entries)
	}
	for _, body := range []string{
		`<select><script src="https://cdn.example.net/x.js"></script></select>`,
		`<script src="https://cdn.example.net/x.js"></script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictScriptNoIntegrity]; !ok || !e.Loud {
			t.Errorf("live script %q: %+v", body, entries)
		}
	}
}
