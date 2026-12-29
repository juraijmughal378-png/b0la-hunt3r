package pageable

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: OData/LoopBack spell paging $-prefixed
// ($top/$skip/$limit, $skiptoken cursor). apicost already
// judges them as the same parameters; pageable did not, so
// a served $top=5000 produced no verdict at all and a
// modest $top=10 beside a list read as unpaged.
func TestPageable20261229ODataDollarPagingParams(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?$top=5000", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLargePage ||
		entries[0].MaxPageSize != 5000 || entries[0].Param != "$top" {
		t.Fatalf("$top=5000 entries=%+v, want large page via $top", entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?$skip=20000", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeepOffset ||
		entries[0].MaxOffset != 20000 || entries[0].Param != "$skip" {
		t.Fatalf("$skip=20000 entries=%+v, want deep offset via $skip", entries)
	}

	// Benign controls: a modest $top is paging, so it
	// neither flags large nor leaves the list "unpaged";
	// a $skiptoken cursor likewise counts as paging.
	list := "[" + strings.TrimSuffix(strings.Repeat("{},", 11), ",") + "]"
	for _, q := range []string{"$top=10", "$top=999", "$skiptoken=abc123"} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", fmt.Sprintf("https://api.example.test/v1/orders?%s", q), 200, list),
		})
		if len(entries) != 0 {
			t.Fatalf("?%s entries=%+v, want quiet paged list", q, entries)
		}
	}

	// Positive control: the plain spelling still flags.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?limit=5000", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLargePage {
		t.Fatalf("limit=5000 entries=%+v, want large page", entries)
	}
}
