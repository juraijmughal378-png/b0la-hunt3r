package jslib

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: Underscore.js was not
// in the library table at all, so a pre-1.13.1 build
// (template RCE / prototype pollution) loaded silently.
// A current Underscore is quiet inventory and Lodash
// still flags (positive controls).
func TestReview20261229bUnderscoreLibrary(t *testing.T) {
	entries := Analyze([]models.Exchange{page(script(
		"https://cdn.example.test/underscore-1.8.3.min.js"))})
	if len(entries) != 1 || entries[0].Verdict != VerdictOutdatedVulnerable ||
		!entries[0].Loud {
		t.Fatalf("old underscore = %+v, want loud outdated", entries)
	}
	entries = Analyze([]models.Exchange{page(script(
		"https://cdn.example.test/libs/underscore/1.13.6/underscore-min.js"))})
	if len(entries) != 1 || entries[0].Verdict != VerdictVersioned ||
		entries[0].Loud {
		t.Fatalf("current underscore = %+v, want quiet versioned", entries)
	}
	entries = Analyze([]models.Exchange{page(script(
		"https://cdn.example.test/lodash-4.17.20.min.js"))})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("lodash control broke: %+v", entries)
	}
}
