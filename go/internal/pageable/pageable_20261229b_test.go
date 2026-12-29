package pageable

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (vocabulary): Solr spells the
// offset start (beside the rows page size already judged)
// and Elasticsearch spells it from (beside size) — neither
// was an offset parameter, so a served start=20000 /
// from=20000 produced no deep-offset verdict and a modest
// start=10 beside a list read as unpaged.
func TestPageable20261229bStartFromOffsetParams(t *testing.T) {
	for _, name := range []string{"start", "from"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?"+name+"=20000", 200, `[]`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictDeepOffset ||
			entries[0].MaxOffset != 20000 || entries[0].Param != name {
			t.Errorf("%s=20000 entries=%+v, want deep offset via %s", name, entries, name)
		}
	}
	// Benign control: a modest start is paging, so the
	// list beside it is not unpaged.
	list := "[" + strings.TrimSuffix(strings.Repeat("{},", 11), ",") + "]"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?start=10&rows=10", 200, list),
	})
	if len(entries) != 0 {
		t.Fatalf("start=10 entries=%+v, want quiet paged list", entries)
	}
	// Positive control: the plain offset spelling still flags.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?offset=20000", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeepOffset {
		t.Fatalf("offset=20000 entries=%+v, want deep offset", entries)
	}
	// Benign control: an unparseable start is not paging —
	// the unpaged list verdict still fires.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?start=abc", 200, list),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictListUnpaged {
		t.Fatalf("start=abc entries=%+v, want unpaged list", entries)
	}
}
