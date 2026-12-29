package metarefresh

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a percent-encoded host in the
// refresh target (which a browser percent-decodes
// before host parsing, so %65vil is evil and %61pp is
// app) was never decoded here, so a cross-origin hop
// spelled that way evaded the loud verdict and a
// same-origin hop spelled that way was misjudged.
func TestReview20261229PercentEncodedHostTarget(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=https://%65vil.example.test/land">`),
	})
	if e, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok || !e.Loud {
		t.Fatalf("percent-encoded cross-origin host evaded: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=//%65vil.example.test/land">`),
	})
	if e, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok || !e.Loud {
		t.Fatalf("protocol-relative percent-encoded host evaded: %+v", entries)
	}
	// Positive controls: the same host percent-encoded
	// is same-origin and quiet, and the plain spellings
	// judge exactly as before.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=https://%61pp.example.test/next">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget ||
		entries[0].Loud {
		t.Fatalf("percent-encoded same host misjudged: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=https://evil.example.test/land">`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok {
		t.Fatalf("plain cross-origin control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=/next">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget {
		t.Fatalf("clean same-origin control changed: %+v", entries)
	}
}
