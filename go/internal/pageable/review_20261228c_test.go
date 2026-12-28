package pageable

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ third pass (2026-12-28): pageable's parameter
// vocabulary lagged apicost's — Relay/Solr page sizes
// (first, rows) never flagged as large pages, and
// Google-style cursor tokens (page_token, prev_cursor)
// read as no paging at all, so a cursored list drew the
// unpaged verdict.
func TestReview20261228cSiblingParamSpellings(t *testing.T) {
	for _, u := range []string{
		"https://h.test/v1/orders?first=5000",
		"https://h.test/v1/orders?rows=5000",
		"https://h.test/v1/orders?batch_size=5000",
		"https://h.test/v1/orders?max_items=5000",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", u, 200, `[]`),
		})
		if !verdicts(entries)[VerdictLargePage] {
			t.Errorf("%s must flag large page: %+v", u, entries)
		}
	}
	list := `[1,2,3,4,5,6,7,8,9,10,11,12]`
	for _, u := range []string{
		"https://h.test/v1/orders?page_token=abc",
		"https://h.test/v1/orders?next_token=abc",
		"https://h.test/v1/orders?continuation_token=abc",
		"https://h.test/v1/orders?prev_cursor=abc",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", u, 200, list),
		})
		if verdicts(entries)[VerdictListUnpaged] {
			t.Errorf("cursored %s must not read unpaged: %+v", u, entries)
		}
	}
	// Positive controls: the classic spellings still
	// flag, an empty token is still no paging, and a
	// near-miss name stays quiet (pinned wave-58 rule).
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/v1/orders?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h.test/v1/items?page_token=", 200, list),
		ex("alice", "GET", "https://h.test/v1/things?limits=5000", 200, `[]`),
	})
	seen := verdicts(entries)
	if !seen[VerdictLargePage] || !seen[VerdictListUnpaged] || len(entries) != 2 {
		t.Fatalf("controls wrong: %+v", entries)
	}
}
