package sri

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: <link rel="prefetch"> is a real
// subresource fetch (like the preload/modulepreload
// fetches already judged), so an http prefetch on an
// https page is mixed content — blockable/active for a
// document/script destination, passive for an image.
// It executes nothing, so it never earns an SRI verdict.
func TestReview20261228PrefetchMixedContent(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<link rel="prefetch" href="http://cdn.example.net/next">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMixedActive ||
		!entries[0].Loud || len(entries[0].Hosts) != 1 ||
		entries[0].Hosts[0] != "cdn.example.net" {
		t.Fatalf("http prefetch not judged: %+v", entries)
	}

	entries = Analyze([]models.Exchange{
		page(`<link rel="prefetch" as="image" href="http://img.example.net/p.png">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMixedPassive ||
		entries[0].Loud {
		t.Fatalf("http image prefetch = %+v, want mixed passive", entries)
	}
}

// Positive controls: an https cross-origin prefetch
// executes nothing and earns no SRI verdict, and
// dns-prefetch (a hint, no fetch) stays inert.
func TestReview20261228PrefetchControls(t *testing.T) {
	for _, body := range []string{
		`<link rel="prefetch" href="https://cdn.example.net/next">`,
		`<link rel="prefetch" as="script" href="https://cdn.example.net/x.js">`,
		`<link rel="dns-prefetch" href="http://cdn.example.net">`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("benign carrier %q flagged: %+v", body, entries)
		}
	}
}
