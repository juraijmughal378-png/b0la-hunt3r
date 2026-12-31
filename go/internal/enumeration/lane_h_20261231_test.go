package enumeration

// Lane H 2026-12-31: context-pooling spellings beyond
// lane F — duplicate tenant parameters in either order,
// array-shaped and case-variant context names, fragment
// noise that must not split a walk, and refused-row
// honesty (an all-refused walk narrates its refusals,
// never a success). Positive controls pin same-context
// walks still reporting.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func laneHWalkURLs(mk func(id int) string) []models.Exchange {
	var exs []models.Exchange
	for id := 1; id <= 6; id++ {
		exs = append(exs, ex("alice", mk(id), 200))
	}
	return exs
}

func TestLaneH20261231ContextSpellingsNotPooled(t *testing.T) {
	split := func(name string, mk func(id int, ctx string) string) {
		var exs []models.Exchange
		for id := 1; id <= 3; id++ {
			exs = append(exs, ex("alice", mk(id, "acme"), 200))
		}
		for id := 4; id <= 6; id++ {
			exs = append(exs, ex("alice", mk(id, "globex"), 200))
		}
		if got := Analyze(exs); len(got) != 0 {
			t.Errorf("%s: distinct contexts pooled: %+v", name, got)
		}
	}
	// Duplicate tenant key, order swapped between halves:
	// a first-wins/last-wins differential, never judged
	// through either spelling.
	var exs []models.Exchange
	for id := 1; id <= 3; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?tenant=acme&tenant=globex", id), 200))
	}
	for id := 4; id <= 6; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?tenant=globex&tenant=acme", id), 200))
	}
	if got := Analyze(exs); len(got) != 0 {
		t.Errorf("duplicate tenant order pooled: %+v", got)
	}
	split("array tenant", func(id int, ctx string) string {
		return fmt.Sprintf("https://lab/docs/%d?tenant[]=%s", id, ctx)
	})
	split("tenant value case is context", func(id int, ctx string) string {
		if ctx == "acme" {
			ctx = "ACME"
		}
		return fmt.Sprintf("https://lab/docs/%d?tenant=%s", id, ctx)
	})
	// Positive control: one tenant, full walk reports.
	got := Analyze(laneHWalkURLs(func(id int) string {
		return fmt.Sprintf("https://lab/docs/%d?tenant=acme", id)
	}))
	if len(got) != 1 || got[0].Verdict != VerdictWalk || got[0].DistinctIDs != 6 {
		t.Errorf("same-tenant walk lost: %+v", got)
	}
}

// Fragment noise is not subtree context: varying
// #sections must not split one genuine walk.
func TestLaneH20261231FragmentDoesNotSplit(t *testing.T) {
	got := Analyze(laneHWalkURLs(func(id int) string {
		return fmt.Sprintf("https://lab/docs/%d#section%d", id, id)
	}))
	if len(got) != 1 || got[0].Verdict != VerdictWalk {
		t.Errorf("fragment-varying walk split: %+v", got)
	}
}

// An all-refused walk is still a walk shape, but its
// narration must carry the refusals and claim no success.
func TestLaneH20261231AllRefusedHonesty(t *testing.T) {
	var exs []models.Exchange
	for id := 1; id <= 6; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d", id), 403))
	}
	got := Analyze(exs)
	if len(got) != 1 || got[0].Successes != 0 || got[0].Refusals != 6 {
		t.Fatalf("all-refused walk miscounted: %+v", got)
	}
	d := got[0].Detail()
	if !strings.Contains(d, "0 successes, 6 refusals") {
		t.Errorf("all-refused detail dishonest: %q", d)
	}
	// Hand-built walk label without the counts must not
	// narrate a walk.
	hand := Entry{Identity: "alice", Family: "/docs/{id}",
		Verdict: VerdictWalk, DistinctIDs: 3, LongestRun: 6}
	if d := hand.Detail(); strings.Contains(d, "walk shape") {
		t.Errorf("hand-built walk narrated without evidence: %q", d)
	}
}

// Encoded-slash routes and parent-segment matrix context
// do not pool; userinfo is not subtree context and must
// not split a walk.
func TestLaneH20261231RouteContextSpellings(t *testing.T) {
	split := func(name string, mk func(id int, ctx string) string) {
		var exs []models.Exchange
		for id := 1; id <= 3; id++ {
			exs = append(exs, ex("alice", mk(id, "a"), 200))
		}
		for id := 4; id <= 6; id++ {
			exs = append(exs, ex("alice", mk(id, "b"), 200))
		}
		if got := Analyze(exs); len(got) != 0 {
			t.Errorf("%s pooled: %+v", name, got)
		}
	}
	split("encoded slash route", func(id int, ctx string) string {
		if ctx == "a" {
			return fmt.Sprintf("https://lab/api%%2Fdocs/%d", id)
		}
		return fmt.Sprintf("https://lab/api/docs/%d", id)
	})
	split("parent matrix tenant", func(id int, ctx string) string {
		tenant := "acme"
		if ctx == "b" {
			tenant = "globex"
		}
		return fmt.Sprintf("https://lab/docs;tenant=%s/%d", tenant, id)
	})
	got := Analyze(laneHWalkURLs(func(id int) string {
		user := "alice"
		if id > 3 {
			user = "bob"
		}
		return fmt.Sprintf("https://%s@lab/docs/%d", user, id)
	}))
	if len(got) != 1 || got[0].Verdict != VerdictWalk {
		t.Errorf("userinfo split a walk: %+v", got)
	}
}

// Status classes count honestly: only 2xx succeeds,
// only 401/403/404 refuses; redirects, 429 and 5xx are
// neither, whatever the walk shape.
func TestLaneH20261231StatusClassHonesty(t *testing.T) {
	for _, tc := range []struct {
		status, successes, refusals int
	}{
		{200, 6, 0}, {204, 6, 0}, {301, 0, 0}, {400, 0, 0},
		{401, 0, 6}, {403, 0, 6}, {404, 0, 6}, {429, 0, 0},
		{500, 0, 0}, {0, 0, 0},
	} {
		var exs []models.Exchange
		for id := 1; id <= 6; id++ {
			exs = append(exs, ex("alice",
				fmt.Sprintf("https://lab/docs/%d", id), tc.status))
		}
		got := Analyze(exs)
		if len(got) != 1 || got[0].Successes != tc.successes ||
			got[0].Refusals != tc.refusals {
			t.Errorf("status %d miscounted: %+v", tc.status, got)
		}
	}
}

// Overflow-shaped IDs do not wrap into a fabricated
// walk, and negative IDs walk honestly.
func TestLaneH20261231OverflowAndNegativeIDs(t *testing.T) {
	var exs []models.Exchange
	for _, id := range []string{
		"9999999999999999999999", "9999999999999999999998",
		"9999999999999999999997", "9999999999999999999996",
		"9999999999999999999995", "9999999999999999999994",
	} {
		exs = append(exs, ex("alice", "https://lab/docs/"+id, 200))
	}
	if got := Analyze(exs); len(got) != 0 {
		t.Errorf("overflow IDs fabricated an entry: %+v", got)
	}
	exs = nil
	for id := -6; id <= -1; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d", id), 200))
	}
	got := Analyze(exs)
	if len(got) != 1 || got[0].Verdict != VerdictWalk ||
		got[0].DistinctIDs != 6 {
		t.Errorf("negative-ID walk lost: %+v", got)
	}
}
