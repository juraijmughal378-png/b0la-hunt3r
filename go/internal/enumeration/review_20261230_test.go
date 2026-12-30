package enumeration

// Adversarial lane F 2026-12-30: query-string and matrix
// (semicolon) context was invisible to aggregation, so
// two tenants'/categories' half-walks pooled into one
// fabricated enumeration_walk — the path-parent rule
// (2026-12-28) applied to the path only. A duplicated ID
// query parameter is a first-wins/last-wins differential
// and must not be judged through either spelling.
// Volatile tracking/session parameters must not split a
// real walk. Failing-first, with positive controls.

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func laneFEnumWalk(t *testing.T, name string, exs []models.Exchange) {
	t.Helper()
	got := Analyze(exs)
	if len(got) != 1 || got[0].Verdict != VerdictWalk ||
		got[0].DistinctIDs != 6 {
		t.Errorf("%s: %+v, want one 6-ID walk", name, got)
	}
}

func TestLaneF20261230QueryContextNotPooled(t *testing.T) {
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
	split("query tenant, query ID", func(id int, ctx string) string {
		return fmt.Sprintf("https://lab/docs?id=%d&tenant=%s", id, ctx)
	})
	split("query tenant, path ID", func(id int, ctx string) string {
		return fmt.Sprintf("https://lab/docs/%d?tenant=%s", id, ctx)
	})
	split("query category", func(id int, ctx string) string {
		return fmt.Sprintf("https://lab/items?id=%d&category=%s", id, ctx)
	})
	split("query principal beside object ID", func(id int, ctx string) string {
		uid := "10"
		if ctx == "globex" {
			uid = "20"
		}
		return fmt.Sprintf("https://lab/docs?document_id=%d&user_id=%s", id, uid)
	})
	split("matrix tenant on ID segment", func(id int, ctx string) string {
		return fmt.Sprintf("https://lab/docs/%d;tenant=%s", id, ctx)
	})
	split("matrix tenant on parent segment", func(id int, ctx string) string {
		return fmt.Sprintf("https://lab/orgs;tenant=%s/docs/%d", ctx, id)
	})
	// Positive controls: one context walked in full, and
	// volatile parameters rotating over a real walk.
	var exs []models.Exchange
	for id := 1; id <= 6; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs?id=%d&tenant=acme", id), 200))
	}
	laneFEnumWalk(t, "single tenant query walk", exs)
	exs = nil
	for id := 1; id <= 6; id++ {
		exs = append(exs, ex("alice", fmt.Sprintf(
			"https://lab/docs/%d?utm_source=x%d&ts=%d&session=s%d",
			id, id, 1000+id, id), 200))
	}
	laneFEnumWalk(t, "volatile params do not split", exs)
	exs = nil
	for id := 1; id <= 6; id++ {
		exs = append(exs, ex("alice", fmt.Sprintf(
			"https://lab/docs/%d;jsessionid=SECRET%d", id, id), 200))
	}
	laneFEnumWalk(t, "rotating jsessionid does not split", exs)
	// The context value never prints in the family.
	exs = nil
	for id := 1; id <= 6; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs/%d?tenant=acme", id), 200))
	}
	if got := Analyze(exs); len(got) == 1 &&
		(got[0].Family != "/docs/{id}") {
		t.Errorf("family leaked context: %q", got[0].Family)
	}
}

func TestLaneF20261230DuplicateIDQueryParam(t *testing.T) {
	// First-wins reads a walk, last-wins reads ID 1 six
	// times; the mirror image hides a walk. Neither
	// spelling may be judged.
	for _, format := range []string{
		"https://lab/docs?id=%d&id=1",
		"https://lab/docs?id=1&id=%d",
	} {
		var exs []models.Exchange
		for id := 1; id <= 6; id++ {
			exs = append(exs, ex("alice", fmt.Sprintf(format, id), 200))
		}
		if got := Analyze(exs); len(got) != 0 {
			t.Errorf("%s: duplicate ID param judged: %+v", format, got)
		}
	}
	// Control: a same-value duplicate is unambiguous.
	var exs []models.Exchange
	for id := 1; id <= 6; id++ {
		exs = append(exs, ex("alice",
			fmt.Sprintf("https://lab/docs?id=%d&id=%d", id, id), 200))
	}
	laneFEnumWalk(t, "same-value duplicate ID param", exs)
}
