package formtransport

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a triple-slash (or backslash)
// action also names an authority in a browser, so
// ///evil.example.test/x posts cross-origin, not to a
// same-origin path.
func TestReviewTripleSlashActionCrossOrigin(t *testing.T) {
	for _, action := range []string{
		"///evil.example.test/x",
		`\\\evil.example.test/x`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/login",
				`<form method="post" action="`+action+`"><input type="password"></form>`),
		})
		e, ok := verdicts(entries)[VerdictCrossOriginSensitive]
		if !ok || !e.Loud {
			t.Fatalf("action %s entries = %+v", action, entries)
		}
	}
	// Positive control: triple slashes to the page's own
	// host stay the quiet https-post shape.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="post" action="///app.example.test/login"><input type="password"></form>`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginSensitive]; ok {
		t.Fatalf("control entries = %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictHTTPSPost]; !ok {
		t.Fatalf("control entries = %+v", entries)
	}
}
