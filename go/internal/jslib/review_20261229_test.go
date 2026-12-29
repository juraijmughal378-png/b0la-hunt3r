package jslib

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a script type is a module only on
// an exact (case-insensitive) "module" match; padding or
// parameters make it neither a module nor a JavaScript
// MIME type, so the browser never fetches the src. A
// whitespace-only type is likewise inert, unlike the
// empty type. Trimming before the module check flagged
// all three as loading an outdated library.
func TestReview20261229InertScriptTypeSpellings(t *testing.T) {
	src := "https://cdn.example.test/jquery-1.0.0.min.js"
	for _, typ := range []string{
		" module ", "module;charset=utf-8", " ",
	} {
		body := `<script type="` + typ + `" src="` + src + `"></script>`
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("type %q must stay quiet: %+v", typ, entries)
		}
	}
	// Positive controls: exact module (any case), a
	// padded/parameterised JavaScript MIME type (MIME
	// parsing trims), and no type at all still load.
	for _, typ := range []string{
		"module", "MODULE", " text/javascript ; charset=utf-8",
	} {
		body := `<script type="` + typ + `" src="` + src + `"></script>`
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("type %q must still flag loud: %+v", typ, entries)
		}
	}
	if entries := Analyze([]models.Exchange{page(script(src))}); len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("no type must still flag loud: %+v", entries)
	}
}
