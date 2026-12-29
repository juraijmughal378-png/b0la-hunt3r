package jslib

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 third pass: Prototype.js (last release
// 1.7.3, long end-of-life) was not in the library table,
// so loading it was silent. Lodash still flags and a
// current jQuery stays quiet (positive controls).
func TestReview20261229cPrototypeLibrary(t *testing.T) {
	for _, src := range []string{
		"https://cdn.example.test/prototype-1.7.3.min.js",
		"https://cdn.example.test/libs/prototype/1.7.3/prototype.js",
	} {
		entries := Analyze([]models.Exchange{page(script(src))})
		if len(entries) != 1 || entries[0].Verdict != VerdictEOL ||
			!entries[0].Loud {
			t.Errorf("src %s = %+v, want loud EOL", src, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(script(
		"https://cdn.example.test/lodash-4.17.20.min.js"))})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("lodash control broke: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(script(
		"https://cdn.example.test/jquery-3.7.1.min.js"))})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("current jquery control broke: %+v", entries)
	}
}
