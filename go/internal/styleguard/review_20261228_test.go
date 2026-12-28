package styleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: image-set() accepts a plain string
// as an image option (image-set("x.png" 1x), likewise
// -webkit-image-set), and the browser fetches it. Only
// the url() spelling was judged, so a string-form http
// reference on an https page (mixed content) and a
// string-form javascript: reference produced no entry.
func TestReview28ImageSetStringRefs(t *testing.T) {
	review28 := func(body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body,
		}})
	}
	for name, body := range map[string]string{
		"style block": `<style>a{background:image-set("http://cdn.example.test/x.png" 1x)}</style>`,
		"webkit":      `<style>a{background:-webkit-image-set("http://cdn.example.test/x.png" 1x)}</style>`,
		"inline":      `<div style="background:image-set('http://cdn.example.test/x.png' 1x)"></div>`,
		"second opt":  `<style>a{background:image-set("https://cdn.example.test/x.png" 1x, "http://cdn.example.test/y.png" 2x)}</style>`,
	} {
		got := review28(body)
		if len(got) != 1 || got[0].Verdict != VerdictHTTPURLInHTTPS ||
			got[0].Loud || got[0].Hits != 1 {
			t.Errorf("%s: got %+v, want one quiet http-url entry", name, got)
		}
	}
	got := review28(`<style>a{background:image-set("javascript:alert(1)" 1x)}</style>`)
	if len(got) != 1 || got[0].Verdict != VerdictDangerousCSS || !got[0].Loud {
		t.Errorf("javascript image-set: %+v, want loud dangerous", got)
	}
	// Positive controls: url() form still counted once
	// (not double-counted by the string scan), https
	// string form stays silent, a type() MIME string is
	// not a reference, and a quoted lookalike is inert.
	got = review28(`<style>a{background:image-set(url("http://cdn.example.test/x.png") 1x)}</style>`)
	if len(got) != 1 || got[0].Hits != 1 {
		t.Errorf("url() control double-counted or lost: %+v", got)
	}
	for name, body := range map[string]string{
		"https string": `<style>a{background:image-set("https://cdn.example.test/x.png" 1x)}</style>`,
		"type mime":    `<style>a{background:image-set("https://cdn.example.test/x.png" type("image/png"))}</style>`,
		"quoted":       `<style>a{content:"image-set(\"http://cdn.example.test/x.png\")"}</style>`,
		"data string":  `<style>a{background:image-set("data:image/png;base64,AAAA" 1x)}</style>`,
	} {
		if got := review28(body); len(got) != 0 {
			t.Errorf("%s: got %+v, want no entries", name, got)
		}
	}
	got = review28(`<style>a{background:image-set("http://cdn.example.test/x.png" type("image/png"))}</style>`)
	if len(got) != 1 || got[0].Hits != 1 {
		t.Errorf("image-set with type(): %+v, want one hit", got)
	}
	got = review28(`<style>@import "http://cdn.example.test/x.css";</style>`)
	if len(got) != 1 || !got[0].Loud || got[0].Verdict != VerdictHTTPImport {
		t.Errorf("loud control broken: %+v", got)
	}
}
