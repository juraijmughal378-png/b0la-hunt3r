package searchfilter

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ (2026-12-28): empty bracket groups counted as
// filter nesting, so filter[][][] and the ordinary
// list-append shape filter[a][][] read as a 3-level
// query builder — the empty-dot-segment bug fixed
// earlier today, in brackets. Only non-empty key
// segments nest.
func TestReview20261228EmptyBracketsDoNotNest(t *testing.T) {
	for _, u := range []string{
		"https://h.test/search?filter[][][]=1",
		"https://h.test/search?filter[a][][]=1",
		"https://h.test/search?filter[][a][]=1",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if verdicts(entries)[VerdictDeepFilter] {
			t.Fatalf("empty bracket groups must not nest: %s -> %+v", u, entries)
		}
		if !verdicts(entries)[VerdictEndpoint] {
			t.Fatalf("endpoint inventory must remain: %s -> %+v", u, entries)
		}
	}
	// Positive controls: genuine named nesting still
	// flags, including a named level after an empty
	// list-append group.
	for _, u := range []string{
		"https://h.test/search?filter[spec][weight][gt]=1",
		"https://h.test/search?filter[][spec][weight][gt]=1",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if !verdicts(entries)[VerdictDeepFilter] {
			t.Fatalf("named nesting must still flag deep: %s -> %+v", u, entries)
		}
	}
}
