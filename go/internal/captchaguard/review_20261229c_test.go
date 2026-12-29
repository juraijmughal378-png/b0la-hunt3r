package captchaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: <form:foo> / <input.foo> are unknown
// elements (the tag name runs to whitespace, "/" or
// ">"), so they submit nothing and hold no password
// field. The plain spellings still inventory.
func TestReview20261229cTagNameContinuation(t *testing.T) {
	for _, body := range []string{
		`<form:foo action="/login"><input name="user"></form:foo>`,
		`<form.foo action="/login"><input name="user"></form.foo>`,
		`<form action="/search"><input.foo type="password" name="pw"></form>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/search", "", body)})
		if len(entries) != 0 {
			t.Errorf("unknown element flagged %q: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{exchange("GET", "/search", "",
		`<form action="/login"><input name="user"></form>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha || !entries[0].Loud {
		t.Errorf("form control: %+v want loud sensitive", entries)
	}
}
