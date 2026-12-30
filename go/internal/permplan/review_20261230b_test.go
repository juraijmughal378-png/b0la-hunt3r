package permplan

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-30 lane BU wave10 second pass: Verify
// recounts only aggregate totals (rows + skipped pairs +
// baselines == testable x identities^2, by-* maps). It
// never recounts pairs per operation nor the distinct
// identity labels the rows/skips name, so a hand-edited
// plan can drop a testable operation entirely and
// compensate with invented identities on the remaining
// operation while every total still balances — exactly
// the silent coverage loss the accounting exists to
// prevent.
func TestReview20261230bVerifyRecountsPerOperationAndIdentities(t *testing.T) {
	ids := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}
	twoOps := func() Plan {
		plan, err := BuildRequest(Request{
			Operations: []models.Operation{
				{Method: "GET", Path: "/a/{id}"},
				{Method: "GET", Path: "/b/{id}"},
			},
			Identities: ids,
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	// Positive controls: genuine plans verify, including
	// the single-identity shape (testable op, baselines
	// only, no rows or pair-skips) and a shared/anonymous
	// plan whose pair-skips carry part of the per-op count.
	if err := twoOps().Verify(); err != nil {
		t.Fatalf("genuine two-op plan failed Verify: %v", err)
	}
	single, err := BuildRequest(Request{
		Operations: []models.Operation{{Method: "GET", Path: "/a/{id}"}},
		Identities: ids[:1],
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := single.Verify(); err != nil {
		t.Fatalf("genuine single-identity plan failed Verify: %v", err)
	}
	shared, err := BuildRequest(Request{
		Operations: []models.Operation{{Method: "GET", Path: "/a/{id}"}},
		Identities: append(append([]Identity{}, ids...), Identity{Label: "anonymous"}),
		Options:    Options{Shared: []Sharing{{Owner: "alice", SharedWith: []string{"bob"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := shared.Verify(); err != nil {
		t.Fatalf("genuine shared/anonymous plan failed Verify: %v", err)
	}

	sortSkipped := func(p *Plan) {
		for i := 1; i < len(p.Skipped); i++ {
			for j := i; j > 0 && skippedLess(p.Skipped[j], p.Skipped[j-1]); j-- {
				p.Skipped[j], p.Skipped[j-1] = p.Skipped[j-1], p.Skipped[j]
			}
		}
	}

	// Dropped operation compensated by invented
	// identities: /b vanishes, carol/dave appear on /a.
	// Rows, baselines, by-* and the pair equation are
	// unchanged (4 + 0 + 4 == 2 ops x 2 identities^2),
	// but 4 distinct labels are named for 2 identities
	// and /a carries 4 pairs instead of 2.
	plan := twoOps()
	var kept []Row
	for _, row := range plan.Rows {
		if row.Path == "/a/{id}" {
			kept = append(kept, row)
		}
	}
	for _, pair := range [][2]string{{"alice", "carol"}, {"bob", "dave"}} {
		row := kept[0]
		row.Owner, row.AccessedAs = pair[0], pair[1]
		row.ID = rowID(row)
		kept = append(kept, row)
	}
	// Canonical row order: owner, then accessed-as.
	plan.Rows = []Row{kept[0], kept[2], kept[1], kept[3]}
	if err := plan.Verify(); err == nil {
		t.Fatal("plan dropping /b and inventing carol/dave passed Verify")
	}

	// Same trade through pair-skips instead of rows:
	// /b's two pairs become shared-baseline skips on /a
	// naming invented identities.
	plan = twoOps()
	plan.Rows = plan.Rows[:2] // the /a rows, canonical first
	plan.Summary.Rows = 2
	plan.Summary.SkippedPairs = 2
	plan.Summary.ByClass = map[string]int{ClassRead: 2}
	plan.Summary.ByRelation = map[string]int{RelationEqual: 2}
	plan.Summary.ByTier = map[string]int{plan.Rows[0].Tier: 2}
	for _, pair := range [][2]string{{"alice", "carol"}, {"bob", "dave"}} {
		plan.Skipped = append(plan.Skipped, Skipped{
			Method: "GET", Path: "/a/{id}",
			Owner: pair[0], AccessedAs: pair[1],
			Reason: ReasonSharedBaseline, Detail: "x",
		})
	}
	sortSkipped(&plan)
	if err := plan.Verify(); err == nil {
		t.Fatal("plan dropping /b via invented-identity pair-skips passed Verify")
	}

	// Invented identities with per-operation counts
	// intact: one op, two identities claimed, but the
	// two rows name four distinct labels.
	one, err := BuildRequest(Request{
		Operations: []models.Operation{{Method: "GET", Path: "/a/{id}"}},
		Identities: ids,
	})
	if err != nil {
		t.Fatal(err)
	}
	one.Rows[1].Owner, one.Rows[1].AccessedAs = "carol", "dave"
	one.Rows[1].ID = rowID(one.Rows[1])
	if err := one.Verify(); err == nil {
		t.Fatal("rows naming 4 labels for 2 identities passed Verify")
	}
}
