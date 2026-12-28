package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: jQuery's .html(value) parses its
// argument as HTML — a classic DOM XSS sink that no
// existing sink pattern covered.
func TestReviewJQueryHTMLSink(t *testing.T) {
	for _, body := range []string{
		`<script>$("#out").html(location.hash.slice(1))</script>`,
		`<script>el["html"](document.referrer)</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		e, ok := verdicts(entries)[VerdictSourceAndSink]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: the .html() getter (no argument)
	// and lookalike method names stay unreported, even
	// beside a source.
	for _, body := range []string{
		`<script>var h = $("#out").html(); var q = location.hash;</script>`,
		`<script>el.htmlText(location.hash); el.myhtml(location.hash);</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 0 {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
