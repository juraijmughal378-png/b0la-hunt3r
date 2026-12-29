package sri

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a script after a frameset
// ("after frameset" mode) is an ignored token and
// loads nothing, while a <table> in "in select" mode
// pops the select so a stylesheet link after it loads.
func TestReview20261229cAfterFramesetAndTablePopsSelect(t *testing.T) {
	for _, body := range []string{
		`<frameset></frameset><script src="https://cdn.example.net/x.js"></script>`,
		`<frameset></frameset><script><link rel="stylesheet" href="https://cdn.example.net/x.css"></script>`,
		`<select><link rel="stylesheet" href="https://cdn.example.net/x.css"></select>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("inert %q judged: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<frameset><script src="https://cdn.example.net/x.js"></script></frameset>`,
		`<script src="https://cdn.example.net/x.js"></script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictScriptNoIntegrity]; !ok || !e.Loud {
			t.Errorf("live script %q: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		`<select><table><link rel="stylesheet" href="https://cdn.example.net/x.css">`)})
	if _, ok := verdicts(entries)[VerdictStyleNoIntegrity]; !ok {
		t.Errorf("live stylesheet after select/table: %+v", entries)
	}
}
