package captchaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: a nested <form> start tag is
// ignored by the HTML parser while a form is already
// open (the form element pointer is set), so the inner
// form's sensitive action never takes effect. A form
// opened after the outer one closes is a real form.
func TestReview20261229bNestedFormIgnored(t *testing.T) {
	for _, body := range []string{
		`<form action="/search"><form action="/login"><input name="user"></form></form>`,
		`<form action="/search"><form action="/login"><input type="text" name="user"></form>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/search", "", body)})
		if len(entries) != 0 {
			t.Errorf("nested form body %s entries = %+v, want none", body, entries)
		}
	}
	// Positive controls: a sensitive form after the outer
	// form closes, and a plain sensitive form, stay loud.
	for _, body := range []string{
		`<form action="/search"><input name="q"></form><form action="/login"><input name="user"></form>`,
		`<form action="/login"><input name="user"></form>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/search", "", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha || !entries[0].Loud {
			t.Errorf("control body %s entries = %+v, want loud sensitive", body, entries)
		}
	}
}
