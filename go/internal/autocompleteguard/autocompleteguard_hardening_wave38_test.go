package autocompleteguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 38: non-executable markup (script/template/
// textarea/title text), form-attribute ownership, hidden
// inputs, identity/method padding, and trailing-digit hints.

// Sensitive-field markup inside script strings, template
// contents, textarea/title text or comments is not served
// form markup; the real field after it still counts.
func TestWave38NonExecutableMarkupQuiet(t *testing.T) {
	body := `<script>var s = '<form method="get"><input name="ssn"></form>';</script>` +
		`<template><form method="get"><input name="card_number"></form></template>` +
		`<template><template></template><input name="iban"></template>` +
		`<textarea><input name="otp"></textarea>` +
		`<title><input name="cvv"></title>` +
		`<form method="post"><input name="ssn" autocomplete="off"></form>`
	entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictProperAutocomplete || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v, want only the real proper field", entries)
	}
	// An unclosed script swallows the rest, as in a browser.
	entries = Analyze([]models.Exchange{page("https://app.example.test/a",
		`<script>var x = 1;<form method="get"><input name="ssn"></form>`)})
	if len(entries) != 0 {
		t.Fatalf("unclosed script entries = %+v, want none", entries)
	}
}

// The form attribute names the form owner wherever the input
// sits; a form attribute pointing nowhere overrides an
// ancestor form (no owner, no GET submission).
func TestWave38FormAttributeOwnership(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<form id="pay" method="get"></form><input form="pay" name="ssn" autocomplete="off">`),
		page("https://app.example.test/b",
			`<form method="get"><input form="missing" name="ssn" autocomplete="off"></form>`),
		page("https://app.example.test/c",
			`<form id="pay" method="post" autocomplete="off"></form><input form="pay" name="iban">`),
	})
	by := verdicts(entries)
	if e := by[VerdictSensitiveViaGet]; e.Hits != 1 || !e.Loud {
		t.Fatalf("form-attribute GET field missed or ancestor wrongly counted: %+v", entries)
	}
	proper := 0
	for _, e := range entries {
		if e.Verdict == VerdictProperAutocomplete {
			proper += e.Hits
		}
	}
	if proper != 2 {
		t.Fatalf("entries = %+v, want 2 proper (no-owner + inherited off)", entries)
	}
}

// Hidden inputs are neither autofilled nor user-entered: a
// hidden ssn-shaped field is inert even in a GET form. A
// readonly field is still submitted, so it still counts.
func TestWave38HiddenInertReadonlyCounts(t *testing.T) {
	entries := Analyze([]models.Exchange{page("https://app.example.test/a",
		`<form method="get"><input type="hidden" name="ssn" value="x">`+
			`<input type="HIDDEN" name="card_number">`+
			`<input name="iban" readonly autocomplete="off"></form>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveViaGet || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v, want only the readonly field loud", entries)
	}
	if strings.Contains(entries[0].Detail(), "ssn") {
		t.Fatalf("detail leaks field name: %s", entries[0].Detail())
	}
}

// Identity/method padding must not split aggregation, and
// control characters in identity/method/template must not
// inject extra detail lines.
func TestWave38IdentityMethodPaddingAndInjection(t *testing.T) {
	mk := func(identity, method, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: method, Status: 200,
			URL: rawURL, ResponseBody: `<form method="get"><input name="ssn" autocomplete="off"></form>`}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/pay"),
		mk("  alice  ", " get ", "https://app.example.test/pay"),
		mk("bob\nFAKE loud verdict", "GE\nT", "https://app.example.test/pa%0Ay"),
		mk("", "GET", "https://app.example.test/pay"),
	})
	var loudHits int
	for _, e := range entries {
		if strings.Contains(e.Detail(), "\n") || strings.Contains(e.Template, "\n") {
			t.Fatalf("detail/template injection: %+v / %q", e, e.Detail())
		}
		for _, id := range e.Identities {
			if strings.TrimSpace(id) != id || id == "" {
				t.Fatalf("identity not normalised: %q in %+v", id, e)
			}
		}
		if e.Verdict == VerdictSensitiveViaGet {
			loudHits += e.Hits
		}
	}
	if loudHits != 4 {
		t.Fatalf("loud hits = %d, want 4 (%+v)", loudHits, entries)
	}
	// alice padded/unpadded + empty identity share one entry.
	found := false
	for _, e := range entries {
		if e.Template == "/pay" && e.Method == "GET" {
			found = true
			if e.Hits != 3 || len(e.Identities) != 1 || e.Identities[0] != "alice" {
				t.Fatalf("pay entry = %+v, want 3 hits, [alice]", e)
			}
		}
	}
	if !found {
		t.Fatalf("entries = %+v", entries)
	}
}

// Trailing-digit hint spellings (cvv2, ssn4, otp1) are the
// same sensitive fields; glued lookalikes stay quiet.
func TestWave38TrailingDigitHintsAndLookalikes(t *testing.T) {
	entries := Analyze([]models.Exchange{page("https://app.example.test/a",
		`<form method="post">`+
			`<input name="cvv2" autocomplete="off">`+
			`<input name="ssn4">`+
			`<input name="otp1" autocomplete="one-time-code">`+
			`<input name="hotpot2" autocomplete="off">`+
			`<input name="cardinal_number" autocomplete="off">`+
			`</form>`)})
	by := verdicts(entries)
	if e := by[VerdictGenericAutocomplete]; e.Hits != 1 {
		t.Fatalf("entries = %+v, want ssn4 generic", entries)
	}
	if e := by[VerdictProperAutocomplete]; e.Hits != 2 {
		t.Fatalf("entries = %+v, want cvv2 + otp1 proper", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("lookalikes counted: %+v", entries)
	}
}
