package jslib

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ third pass (2026-12-28): http/https are
// WHATWG special schemes, so a browser resolves
// "https:jquery-1.0.0.min.js" and
// "https:/jquery-1.0.0.min.js" as relative paths on
// the page's host and loads the library. The opaque-
// scheme rejection treated both as data:/blob:
// payloads and missed the outdated library.
func TestReview20261228cSpecialSchemeRelativeSrc(t *testing.T) {
	for _, src := range []string{
		"https:jquery-1.0.0.min.js",
		"https:/jquery-1.0.0.min.js",
		"http:libs/jquery-1.0.0.min.js",
		"HTTPS:/jquery-1.0.0.min.js",
		// Positive control: the ordinary absolute
		// spelling still flags.
		"https://cdn.example.test/jquery-1.0.0.min.js",
	} {
		entries := Analyze([]models.Exchange{page(script(src))})
		if len(entries) != 1 || !entries[0].Loud ||
			len(entries[0].Libraries) != 1 ||
			entries[0].Libraries[0] != "jquery@1.0.0" {
			t.Errorf("src %q must flag loud jquery@1.0.0: %+v", src, entries)
		}
	}
	// Quiet lookalikes: genuinely opaque or non-http
	// schemes carry the library name as payload text,
	// not as a loaded file.
	for _, src := range []string{
		"data:text/javascript,jquery-1.0.0",
		"javascript:jquery-1.0.0",
		"blob:https://app.example.test/jquery-1.0.0.min.js",
		"ftp:jquery-1.0.0.min.js",
		"httpsx:jquery-1.0.0.min.js",
	} {
		if entries := Analyze([]models.Exchange{page(script(src))}); len(entries) != 0 {
			t.Errorf("src %q must stay quiet: %+v", src, entries)
		}
	}
}
