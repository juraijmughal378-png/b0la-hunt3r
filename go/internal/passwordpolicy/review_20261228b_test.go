package passwordpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AN: a weak pattern whose alphabet is not
// a/A/1/!/space ([xyz]{4,}, ab{3,}, a literal word) still
// allows a sub-8 password and must not read as strong.
func TestReview20261228bWeakPatternAlphabets(t *testing.T) {
	for name, pattern := range map[string]string{
		"xyz class":   `[xyz]{4,}`,
		"literal run": `ab{3,}`,
		"word prefix": `qwerty.*`,
		"hex-ish":     `[g-z]{6,}`,
	} {
		entries := Analyze([]models.Exchange{page(
			"https://app.example.test/signup",
			`<form action="/signup"><input type="password" pattern="`+
				pattern+`" autocomplete="new-password"></form>`)})
		by := verdicts(entries)
		if e, ok := by[VerdictWeakMinlength]; !ok || !e.Loud {
			t.Fatalf("%s pattern %q: want loud weak, got %+v",
				name, pattern, entries)
		}
		if _, ok := by[VerdictStrongShape]; ok {
			t.Fatalf("%s pattern %q also strong: %+v", name, pattern, entries)
		}
	}
	// Positive controls: genuinely long patterns stay strong.
	for _, pattern := range []string{`[xyz]{12,}`, `.{12,}`} {
		entries := Analyze([]models.Exchange{page(
			"https://app.example.test/signup",
			`<form action="/signup"><input type="password" pattern="`+
				pattern+`" autocomplete="new-password"></form>`)})
		if len(entries) != 1 || entries[0].Verdict != VerdictStrongShape {
			t.Fatalf("strong pattern %q broke: %+v", pattern, entries)
		}
	}
}
