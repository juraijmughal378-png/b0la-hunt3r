package pageable

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (nested wrapper): LoopBack spells
// paging inside the filter object (filter[limit],
// filter[skip]) — neither nested name was a paging
// parameter, so a served filter[limit]=10000 /
// filter[skip]=20000 produced no verdict, exactly as
// filter[order] hid the sort verdict before searchfilter's
// second pass. (page[size] stays quiet: wave58 pin.)
func TestPageable20261229cNestedPagingParams(t *testing.T) {
	for _, tc := range []struct {
		query, verdict, param string
	}{
		{"filter[limit]=10000", VerdictLargePage, "limit"},
		{"filter[skip]=20000", VerdictDeepOffset, "skip"},
		{"filter.limit=10000", VerdictLargePage, "limit"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?"+tc.query, 200, `[]`),
		})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict || entries[0].Param != tc.param {
			t.Errorf("?%s entries=%+v, want %s via %s", tc.query, entries, tc.verdict, tc.param)
		}
	}
	// Positive control: the plain spelling still flags.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=10000", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLargePage {
		t.Fatalf("plain control entries=%+v, want large page", entries)
	}
	// Benign controls: a paging word nested under an
	// ordinary object, and a modest nested page, stay quiet.
	for _, q := range []string{"user[limit]=10000", "page[size]=10000", "filter[limit]=20&filter[skip]=2"} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?"+q, 200, `[]`),
		}); len(got) != 0 {
			t.Errorf("control ?%s entries=%+v, want none", q, got)
		}
	}
}
