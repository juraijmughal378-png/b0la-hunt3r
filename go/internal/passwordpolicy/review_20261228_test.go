package passwordpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave I: a pattern that still allows a
// sub-8 password, or a maxlength under 8, is a weak
// advertised policy even beside autocomplete; a readonly
// password input cannot be set by the user at all.
func TestReview20261228WeakPatternAndMaxlength(t *testing.T) {
	for name, input := range map[string]string{
		"pattern four":           `<input type="password" pattern=".{4,}" autocomplete="new-password">`,
		"pattern plus":           `<input type="password" pattern=".+" autocomplete="new-password">`,
		"pattern digits":         `<input type="password" pattern="[0-9]{4,}" autocomplete="new-password">`,
		"maxlength six":          `<input type="password" minlength="12" maxlength="6" autocomplete="new-password">`,
		"maxlength caps pattern": `<input type="password" pattern=".{12,}" maxlength="4" autocomplete="new-password">`,
	} {
		entries := Analyze([]models.Exchange{page(
			"https://app.example.test/signup",
			`<form action="/signup">`+input+`</form>`)})
		by := verdicts(entries)
		e, ok := by[VerdictWeakMinlength]
		if !ok || !e.Loud {
			t.Fatalf("%s: want loud weak, got %+v", name, entries)
		}
		if _, ok := by[VerdictStrongShape]; ok {
			t.Fatalf("%s: weak shape also strong: %+v", name, entries)
		}
	}
	// Positive controls: real 12+ pattern and minlength
	// with a generous maxlength stay strong; readonly
	// input is not a settable new-password field.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" pattern=".{12,}" maxlength="64" autocomplete="new-password"></form>`),
		page("https://app.example.test/register",
			`<form action="/register"><input type="password" minlength="12" maxlength="128" autocomplete="new-password"></form>`),
	})
	if len(entries) != 2 {
		t.Fatalf("strong controls broke: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictStrongShape || e.Loud {
			t.Fatalf("strong control = %+v", e)
		}
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/signup",
		`<form action="/signup"><input type="password" readonly></form>`)})
	if len(entries) != 0 {
		t.Fatalf("readonly input judged settable: %+v", entries)
	}
}
