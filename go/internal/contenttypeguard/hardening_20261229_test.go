package contenttypeguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-29: <image> is rewritten to <img> by
// the HTML parser, so <image src=x onerror=...> is an
// HTML fragment with a live event handler, but it shaped
// as xml and never fired the loud verdict under a
// non-HTML type. The legacy <noembed>/<noframes>
// fragments (siblings of the already-listed <noscript>)
// shaped as xml the same way.
func TestHardening20261229LegacyHTMLFragmentsLoud(t *testing.T) {
	for _, body := range []string{
		`<image src=x onerror=alert(1)>`,
		`<noembed><p>x</p></noembed>`,
		`<noframes><p>x</p></noframes>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body,
				"text/plain; charset=utf-8"),
		})
		if e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok ||
			!e.Loud {
			t.Errorf("body %q entries = %+v, want loud html-body",
				body, entries)
		}
	}
	// Positive controls: the known-bad <img> fragment stays
	// loud, a MathML root stays non-HTML, a longer unknown
	// tag name is not the legacy element, and plain text
	// under text/plain still matches quietly.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<img src=x onerror=alert(1)>`, "text/plain; charset=utf-8"),
	})
	if e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok ||
		!e.Loud {
		t.Fatalf("img control entries = %+v", entries)
	}
	for _, body := range []string{
		`<math><mi>x</mi></math>`, `<imagex>hi</imagex>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body,
				"text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
			t.Fatalf("body %q flagged html: %+v", body, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/a", "plain text",
			"text/plain; charset=utf-8"),
	})
	if _, ok := verdicts(entries)[VerdictTypeMatchesBody]; !ok {
		t.Fatalf("text control entries = %+v", entries)
	}
}
