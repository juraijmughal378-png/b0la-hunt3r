package pathnorm

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a percent-encoded fullwidth slash or
// dot (%ef%bc%8f, %ef%bc%8e) canonicalised to the plain
// route but carried no shape — the raw spelling contains
// neither the unicode character nor %2f/%2e — so the
// variant was invisible and canonical-refused evidence
// never promoted it.
func TestReviewEncodedFullwidthSeparators(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin", 403),
		ex("alice", "GET", "https://h.test/x%ef%bc%8f..%ef%bc%8fadmin", 200),
	})
	e := only(t, entries)
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud ||
		e.Template != "/admin" || !hasShape(e, ShapeEncodedSlash) {
		t.Errorf("encoded fullwidth slash variant: %+v", e)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin", 403),
		ex("alice", "GET",
			"https://h.test/x/%ef%bc%8e%ef%bc%8e/admin", 200),
	})
	e = only(t, entries)
	if e.Verdict != VerdictVariantServedCanonicalRefused ||
		!hasShape(e, ShapeDotDotSegment) {
		t.Errorf("encoded fullwidth dotdot variant: %+v", e)
	}
	// Positive control: the plain canonical spelling served
	// emits nothing.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin", 200)}); len(got) != 0 {
		t.Errorf("canonical control: %+v", got)
	}
}
