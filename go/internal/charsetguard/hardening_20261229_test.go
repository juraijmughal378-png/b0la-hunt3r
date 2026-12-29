package charsetguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-29: the body-shape gate ran before
// the header was judged, so a response declared
// text/html with a dangerous charset was skipped
// entirely whenever the body carried no <html>/<head>/
// doctype evidence (a <body>/<header> fragment, or plain
// text). The browser still decodes it as HTML in the
// declared charset. A captured HTML content type is
// itself the evidence; body shape only decides when no
// HTML type was captured.
func TestHardening20261229DeclaredHTMLWithoutBodyEvidence(t *testing.T) {
	for _, ex := range []models.Exchange{
		withCT(page("https://app.example.test/a",
			`<header>nav</header><p>x</p>`),
			"text/html; charset=utf-7"),
		withCT(page("https://app.example.test/a",
			`<body><p>x</p></body>`),
			"application/xhtml+xml; charset=x-user-defined"),
	} {
		entries := Analyze([]models.Exchange{ex})
		e, ok := verdicts(entries)[VerdictDangerousCharset]
		if !ok || !e.Loud {
			t.Errorf("entries = %+v, want loud dangerous charset", entries)
		}
	}
	// Declared UTF-8 over a fragment is the good shape,
	// not silence.
	entries := Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<body><p>x</p></body>`), "text/html; charset=utf-8"),
	})
	if e, ok := verdicts(entries)[VerdictUTF8Early]; !ok || e.Loud {
		t.Fatalf("utf-8 fragment entries = %+v", entries)
	}
	// Positive controls: with no captured HTML type the
	// body shape still decides (a bare fragment is not
	// judged), a non-HTML declared type is still skipped
	// even over an HTML body, and the ordinary declared
	// HTML page still reports UTF-8 early.
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<header>nav</header><p>x</p>`),
	}); len(entries) != 0 {
		t.Fatalf("no-header fragment entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`),
			"application/json; charset=utf-7"),
	}); len(entries) != 0 {
		t.Fatalf("json entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`), "text/html; charset=utf-8"),
	})
	if _, ok := verdicts(entries)[VerdictUTF8Early]; !ok {
		t.Fatalf("control entries = %+v", entries)
	}
}
