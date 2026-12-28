package metarefresh

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave S: the HTML refresh grammar
// makes the ';'/',' separator optional — a space (or
// nothing) before url= still navigates in a browser.
func TestReview20261228SeparatorOptional(t *testing.T) {
	for _, content := range []string{
		"0 url=https://evil.example.test/land",
		"0url=https://evil.example.test/land",
		"5 https://evil.example.test/land",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/landing",
				`<meta http-equiv="refresh" content="`+content+`">`),
		})
		e, ok := verdicts(entries)[VerdictCrossOriginTarget]
		if !ok || !e.Loud {
			t.Errorf("content %q evaded: %+v", content, entries)
		}
	}
	// Positive control: classic semicolon form still
	// loud; bare delay stays self-refresh.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=https://evil.example.test/land">`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="30">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSelfRefresh {
		t.Fatalf("self-refresh changed: %+v", entries)
	}
}
