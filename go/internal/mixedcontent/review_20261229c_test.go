package mixedcontent

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: in HTML content an <image> start
// tag is renamed to <img> by the parser (the one legacy
// alias), so its src/srcset load exactly like an img's.
// First duplicate attribute still wins.
func TestReview20261229cImageAlias(t *testing.T) {
	for _, body := range []string{
		`<image src="http://img.example.test/a.png">`,
		`<image srcset="http://img.example.test/a.png 1x">`,
		// Positive control: the img spelling itself.
		`<img src="http://img.example.test/a.png">`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if e, ok := verdicts(entries)[VerdictPassiveHTTP]; !ok || e.Loud {
			t.Errorf("image alias %q: %+v want passive http", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<image src="https://img.example.test/a.png" src="http://img.example.test/a.png">`)})
	for _, e := range entries {
		if e.Verdict == VerdictPassiveHTTP {
			t.Errorf("duplicate image src second won: %+v", entries)
		}
	}
}
