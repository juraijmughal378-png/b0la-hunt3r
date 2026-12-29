package loginform

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: the content-type gate matched the
// substrings "html"/"xml" anywhere in the header, so a
// JSON response whose parameter merely mentions html
// (or a text/htmlx lookalike) was judged as a document
// and its form-shaped data flagged loud. Only the
// media-type essence decides.
func TestReview20261229ContentTypeEssence(t *testing.T) {
	body := `<form method="get" action="/login">` +
		`<input type="password" name="p" autocomplete="current-password"></form>`
	for _, ct := range []string{
		"application/json; note=html",
		"text/htmlx",
		"application/json; profile=xml",
	} {
		ex := page("https://app.example.test/login", body)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: ct},
		}
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Errorf("content-type %q must stay quiet: %+v", ct, entries)
		}
	}
	// Positive controls: real document essences, with
	// parameters and case variation, still judge.
	for _, ct := range []string{
		"text/html; charset=utf-8",
		"application/xhtml+xml",
		"TEXT/HTML",
		"text/xml",
	} {
		ex := page("https://app.example.test/login", body)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: ct},
		}
		entries := Analyze([]models.Exchange{ex})
		if _, ok := verdicts(entries)[VerdictPasswordViaGET]; !ok {
			t.Errorf("content-type %q must still judge: %+v", ct, entries)
		}
	}
}
