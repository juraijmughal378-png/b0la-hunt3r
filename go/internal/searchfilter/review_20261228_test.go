package searchfilter

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): empty dot segments counted as
// filter nesting, so filter... read as a 3-level query
// builder. Only non-empty key segments nest.
func TestReview20261228EmptyDotSegmentsDoNotNest(t *testing.T) {
	for _, u := range []string{
		"https://h.test/search?filter...=1",
		"https://h.test/search?filter[a]..=1",
		"https://h.test/search?filter..a=1",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if verdicts(entries)[VerdictDeepFilter] {
			t.Fatalf("empty dot segments must not nest: %s -> %+v", u, entries)
		}
		if !verdicts(entries)[VerdictEndpoint] {
			t.Fatalf("endpoint inventory must remain: %s -> %+v", u, entries)
		}
	}
	// Positive control: genuine dotted nesting still flags.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/search?filter.spec.weight.gt=1", 200),
	})
	if !verdicts(entries)[VerdictDeepFilter] {
		t.Fatalf("filter.spec.weight.gt must still flag deep: %+v", entries)
	}
}
