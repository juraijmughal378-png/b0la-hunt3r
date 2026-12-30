package enumeration

// Lane BT wave10 2026-12-30 second pass: duplicate
// context parameter order pooled distinct tenants
// (contextParts sorted values, erasing first-wins /
// last-wins order), and a lookalike-spelled context
// parameter name split one walk. Failing-first,
// positive controls pin same-order and plain walks.

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneBT20261230DuplicateContextOrderNotPooled(t *testing.T) {
	split := func(name string, mk func(id int, first, second string) string) {
		var exs []models.Exchange
		for id := 1; id <= 3; id++ {
			exs = append(exs, ex("alice", mk(id, "acme", "globex"), 200))
		}
		for id := 4; id <= 6; id++ {
			exs = append(exs, ex("alice", mk(id, "globex", "acme"), 200))
		}
		if got := Analyze(exs); len(got) != 0 {
			t.Errorf("%s: reversed duplicate context pooled: %+v", name, got)
		}
		// Positive control: same duplicate order throughout
		// is one consistently-resolved tenant and walks.
		exs = nil
		for id := 1; id <= 6; id++ {
			exs = append(exs, ex("alice", mk(id, "acme", "globex"), 200))
		}
		if got := Analyze(exs); len(got) != 1 ||
			got[0].Verdict != VerdictWalk || got[0].DistinctIDs != 6 {
			t.Errorf("%s same-order control: %+v", name, got)
		}
	}
	split("query tenant", func(id int, a, b string) string {
		return fmt.Sprintf("https://lab/docs/%d?tenant=%s&tenant=%s", id, a, b)
	})
	split("matrix tenant", func(id int, a, b string) string {
		return fmt.Sprintf("https://lab/docs/%d;tenant=%s;tenant=%s", id, a, b)
	})
	// Same-value repeat stays unambiguous and pools with
	// the single spelling.
	var exs []models.Exchange
	for id := 1; id <= 3; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?tenant=acme&tenant=acme", id), 200))
	}
	for id := 4; id <= 6; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?tenant=acme", id), 200))
	}
	if got := Analyze(exs); len(got) != 1 || got[0].DistinctIDs != 6 {
		t.Errorf("same-value duplicate context control: %+v", got)
	}
}

func TestLaneBT20261230LookalikeContextName(t *testing.T) {
	// tenаnt with Cyrillic а is the same parameter name
	// queryID already folds; it must not split the walk.
	var exs []models.Exchange
	for id := 1; id <= 3; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?tenant=acme", id), 200))
	}
	for id := 4; id <= 6; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?ten\u0430nt=acme", id), 200))
	}
	if got := Analyze(exs); len(got) != 1 ||
		got[0].Verdict != VerdictWalk || got[0].DistinctIDs != 6 {
		t.Errorf("lookalike context name split walk: %+v", got)
	}
	// Control: a genuinely different context name with a
	// different value still splits.
	exs = nil
	for id := 1; id <= 3; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?tenant=acme", id), 200))
	}
	for id := 4; id <= 6; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?tenant=globex", id), 200))
	}
	if got := Analyze(exs); len(got) != 0 {
		t.Errorf("distinct tenants pooled: %+v", got)
	}
}
