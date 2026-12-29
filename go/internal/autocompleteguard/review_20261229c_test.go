package autocompleteguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: <input:foo> is an unknown element
// (the tag name runs to whitespace, "/" or ">"), not a
// field, so it is never autofilled or submitted. The
// plain spelling still inventories.
func TestReview20261229cTagNameContinuation(t *testing.T) {
	for _, body := range []string{
		`<form method="get"><input:foo name="ssn"></form>`,
		`<form method="get"><input.foo name="ssn"></form>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/pay", body)})
		if len(entries) != 0 {
			t.Errorf("unknown element flagged %q: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page("https://app.example.test/pay",
		`<form method="get"><input name="ssn" autocomplete="off"></form>`)})
	if e, ok := verdicts(entries)[VerdictSensitiveViaGet]; !ok || !e.Loud {
		t.Errorf("input control: %+v want loud via-get", entries)
	}
}
