package pageable

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): limit=-1 is the "everything"
// sentinel apicost already flags; pageable ignored every
// negative, so an unbounded page read as no paging at
// all (and could even draw the unpaged-list verdict).
func TestReview20261228MinusOneSentinelIsLargePage(t *testing.T) {
	list := `[1,2,3,4,5,6,7,8,9,10,11,12]`
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/v1/orders?limit=-1", 200, list),
	})
	seen := verdicts(entries)
	if !seen[VerdictLargePage] {
		t.Fatalf("limit=-1 sentinel must flag large page: %+v", entries)
	}
	if seen[VerdictListUnpaged] {
		t.Fatalf("limit=-1 is paging, not unpaged: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictLargePage &&
			!strings.Contains(e.Detail(), "-1") {
			t.Fatalf("detail must name the sentinel: %s", e.Detail())
		}
	}
	// limit=0 sizes nothing: a list served despite it
	// was not bounded by paging (apicost's rule).
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/v1/orders?limit=0", 200, list),
	})
	if !verdicts(entries)[VerdictListUnpaged] {
		t.Fatalf("limit=0 must not suppress unpaged list: %+v", entries)
	}
	// Positive controls: an ordinary large page still
	// flags with its size, and a negative offset stays
	// quiet (pinned wave-58 behaviour).
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/v1/orders?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h.test/v1/orders?offset=-10000", 200, `[]`),
	})
	seen = verdicts(entries)
	if !seen[VerdictLargePage] || seen[VerdictDeepOffset] {
		t.Fatalf("controls wrong: %+v", entries)
	}
}
