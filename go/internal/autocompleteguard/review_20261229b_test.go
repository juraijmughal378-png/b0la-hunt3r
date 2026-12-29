package autocompleteguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: a missing-whitespace-between-
// attributes parse error is recovered by browsers —
// name="ssn"autocomplete="off" carries both attributes.
// The glued spelling must judge exactly like the spaced
// one; a lookalike quoted inside a title stays inert.
func TestReview20261229bGluedAttributes(t *testing.T) {
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test/pay",
		`<form method="post"><input name="ssn"autocomplete="off"></form>`)})
	e, ok := verdicts(entries)[VerdictProperAutocomplete]
	if !ok || e.Loud {
		t.Fatalf("glued autocomplete entries = %+v, want quiet proper", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/pay",
		`<form method="get"><input type="text"name="ssn" autocomplete="off"></form>`)})
	e, ok = verdicts(entries)[VerdictSensitiveViaGet]
	if !ok || !e.Loud {
		t.Fatalf("glued name entries = %+v, want loud via-get", entries)
	}
	// Positive control: spaced spelling unchanged, and a
	// sensitive name quoted inside a title is not a field.
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/pay",
		`<form method="post"><input name="ssn" autocomplete="off"></form>`)})
	if _, ok := verdicts(entries)[VerdictProperAutocomplete]; !ok {
		t.Fatalf("spaced control entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/pay",
		`<form method="get"><input title="name=ssn" name="q"></form>`)})
	if len(entries) != 0 {
		t.Fatalf("title lookalike entries = %+v, want none", entries)
	}
}
