package jslib

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): script text inside <noscript>
// is inert when scripting is enabled, and a JSON
// response carrying HTML as data loads nothing. Both
// read as a page loading an outdated library.
func TestReview20261228InertScriptShapesQuiet(t *testing.T) {
	src := "https://cdn.example.test/jquery-1.0.0.min.js"
	// noscript content never executes in a
	// scripting-enabled browser.
	entries := Analyze([]models.Exchange{
		page(`<html><noscript><script src="` + src + `"></script></noscript></html>`),
	})
	if len(entries) != 0 {
		t.Fatalf("noscript script must stay quiet: %+v", entries)
	}
	// A recorded non-HTML content type means the body
	// is data, not a document that loads scripts.
	e := page(`{"html":"<script src=\"` + src + `\"></script>"}`)
	e.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "application/json"},
	}
	if entries := Analyze([]models.Exchange{e}); len(entries) != 0 {
		t.Fatalf("JSON body must stay quiet: %+v", entries)
	}
	// Positive controls: the same script in a real
	// document, and with an HTML content type, flags.
	if entries := Analyze([]models.Exchange{page(script(src))}); len(entries) != 1 {
		t.Fatalf("plain script must still flag: %+v", entries)
	}
	e = page(script(src))
	e.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "text/html; charset=utf-8"},
	}
	if entries := Analyze([]models.Exchange{e}); len(entries) != 1 {
		t.Fatalf("HTML content type must still flag: %+v", entries)
	}
}
