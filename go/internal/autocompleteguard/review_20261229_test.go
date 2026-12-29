package autocompleteguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: with scripting enabled, noscript
// content is raw text, not markup — a sensitive field
// quoted inside one is never rendered, submitted or
// autofilled, exactly as in the sibling guards.
func TestReview20261229NoscriptInert(t *testing.T) {
	for _, body := range []string{
		`<noscript><form method="get"><input name="ssn" autocomplete="off"></form></noscript>`,
		`<NOSCRIPT><input name="card_number"></NOSCRIPT>`,
		`<noscript><form method="get"><input name="ssn" autocomplete="off"></form>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/pay", body)})
		if len(entries) != 0 {
			t.Fatalf("noscript body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: the same field outside noscript,
	// and one after a closed noscript, still judge loud.
	for _, body := range []string{
		`<form method="get"><input name="ssn" autocomplete="off"></form>`,
		`<noscript><p>enable js</p></noscript><form method="get"><input name="ssn" autocomplete="off"></form>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/pay", body)})
		e, ok := verdicts(entries)[VerdictSensitiveViaGet]
		if !ok || !e.Loud {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
