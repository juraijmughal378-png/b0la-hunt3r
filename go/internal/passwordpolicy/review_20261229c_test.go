package passwordpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AU third pass: a form carrying
// novalidate (any case spelling, duplicated) disables
// native constraint validation, so a strong minlength
// or pattern inside it constrains nothing in the
// browser — yet it inventoried as a quiet strong
// shape. The same form without novalidate stays
// strong, and a weak form stays weak either way.
func TestReview20261229cFormNovalidate(t *testing.T) {
	page := func(body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/signup",
			ResponseBody: body,
		}})
	}
	for name, body := range map[string]string{
		"novalidate minlength": `<form novalidate><input type="password" minlength="12" autocomplete="new-password"></form>`,
		"novalidate pattern":   `<form novalidate><input type="password" pattern=".{12,}" autocomplete="new-password"></form>`,
		"case spelling":        `<form NOVALIDATE><input type="password" minlength="12" autocomplete="new-password"></form>`,
		"duplicate spelling":   `<form novalidate novalidate=""><input type="password" minlength="12" autocomplete="new-password"></form>`,
	} {
		entries := page(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictNoMinlength ||
			!entries[0].Loud {
			t.Errorf("%s: entries = %+v, want loud no-minlength", name, entries)
		}
	}
	// Positive controls: no novalidate stays strong; a
	// weak minlength without it stays weak.
	entries := page(`<form><input type="password" minlength="12" autocomplete="new-password"></form>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictStrongShape {
		t.Errorf("plain strong: entries = %+v", entries)
	}
	entries = page(`<form><input type="password" minlength="4" autocomplete="new-password"></form>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictWeakMinlength {
		t.Errorf("plain weak: entries = %+v", entries)
	}
}
