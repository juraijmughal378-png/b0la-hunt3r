package permplan

import (
	"math"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-30 lane P wave2: Verify's pair equation
// could be satisfied by overflowed or inflated summary
// arithmetic with no rows at all, and a shared-baseline
// skip could be relabelled shared_no_match by trading
// skipped_pairs against baselines. The summary must
// recount against the lists and the Build bounds.
func TestReview20261230VerifyRecountsSummary(t *testing.T) {
	empty := func() Summary {
		return Summary{ByClass: map[string]int{}, ByRelation: map[string]int{}, ByTier: map[string]int{}}
	}
	// Overflow: 2^62 testable x 2 identities wraps the
	// pair equation to 0 == 0 with an empty plan body.
	s := empty()
	s.Operations, s.TestableOperations, s.Identities = 1<<62, 1<<62, 2
	if err := (Plan{Notice: Notice, Summary: s}).Verify(); err == nil {
		t.Fatal("overflowed summary passed Verify")
	}
	// Inflated without overflow: MaxInt-1 testable ops,
	// one identity, baselines to match, no operations.
	s = empty()
	s.Operations, s.TestableOperations = math.MaxInt-1, math.MaxInt-1
	s.Identities, s.Baselines = 1, math.MaxInt-1
	p := Plan{Notice: Notice, Summary: s,
		Skipped: []Skipped{{Reason: ReasonSelfPair, Detail: "x"}}}
	if err := p.Verify(); err == nil {
		t.Fatal("inflated summary passed Verify")
	}

	ids := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
		{Label: "carol", Privilege: Level(10)},
	}
	sharedPlan := func() Plan {
		plan, err := BuildRequest(Request{
			Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
			Identities: ids,
			Options:    Options{Shared: []Sharing{{Owner: "alice", SharedWith: []string{"bob"}}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	// Relabel the shared skip and trade the counts so
	// every old equation still balances.
	plan := sharedPlan()
	for i := range plan.Skipped {
		if plan.Skipped[i].Reason == ReasonSharedBaseline {
			plan.Skipped[i].Reason = ReasonSharedNoMatch
		}
	}
	plan.Summary.SkippedPairs--
	plan.Summary.Baselines++
	if err := plan.Verify(); err == nil {
		t.Fatal("shared skip relabelled via baseline trade passed Verify")
	}
	// Duplicate a pair-skip over a distinct one: counts
	// unchanged, one skipped pair silently replaced.
	plan, err := BuildRequest(Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: append(ids, Identity{Label: "anonymous"}),
		Options:    Options{Shared: []Sharing{{Owner: "alice", SharedWith: []string{"bob", "carol"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var pairIdx []int
	for i, sk := range plan.Skipped {
		if sk.Reason == ReasonSharedBaseline || sk.Reason == ReasonAnonymousOwner {
			pairIdx = append(pairIdx, i)
		}
	}
	if len(pairIdx) < 2 {
		t.Fatalf("want >=2 pair skips, got %+v", plan.Skipped)
	}
	plan.Skipped[pairIdx[1]] = plan.Skipped[pairIdx[0]]
	// Restore canonical order after the copy.
	for i := 1; i < len(plan.Skipped); i++ {
		for j := i; j > 0 && skippedLess(plan.Skipped[j], plan.Skipped[j-1]); j-- {
			plan.Skipped[j], plan.Skipped[j-1] = plan.Skipped[j-1], plan.Skipped[j]
		}
	}
	if err := plan.Verify(); err == nil {
		t.Fatal("duplicated pair-skip passed Verify")
	}
	// Positive control: genuine plans verify.
	if err := sharedPlan().Verify(); err != nil {
		t.Fatalf("genuine plan failed Verify: %v", err)
	}
}

// Review 2026-12-30 lane P wave2: legacy verb-noun
// destructive GETs before the parameter (/delete-user/{id})
// and missing mutating verbs planned as harmless reads
// with no restore leg.
func TestReview20261230MutatingGetVerbNoun(t *testing.T) {
	ids := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}
	for _, tc := range []struct{ path, want string }{
		{"/delete-user/{id}", ClassDelete},
		{"/remove-account/{id}", ClassDelete},
		{"/admin/deleteUser/{id}", ClassDelete},
		{"/notes/delete.json/{id}", ClassDelete},
		{"/approve-order/{id}", ClassWrite},
		{"/reset-password/{id}", ClassWrite},
		{"/notes/{id}/trash", ClassWrite},
		{"/notes/{id}/mute", ClassWrite},
		{"/notes/{id}/hide", ClassWrite},
		{"/users/{id}/flag", ClassWrite},
		{"/wallet/{id}/recharge", ClassWrite},
		{"/wallet/{id}/topup", ClassWrite},
	} {
		plan, err := Build([]models.Operation{{Method: "GET", Path: tc.path}}, ids, nil)
		if err != nil || len(plan.Rows) == 0 {
			t.Fatalf("%s: err=%v rows=%d", tc.path, err, len(plan.Rows))
		}
		for _, row := range plan.Rows {
			if row.Class != tc.want || !row.RequiresRestore {
				t.Fatalf("%s planned as %s restore=%v, want %s with restore",
					tc.path, row.Class, row.RequiresRestore, tc.want)
			}
		}
	}
	// Positive controls: plural noun compounds and plain
	// reads stay read.
	for _, path := range []string{
		"/delete-requests/{id}", "/merge-requests/{id}",
		"/deleted-items/{id}", "/notes/{id}",
	} {
		plan, err := Build([]models.Operation{{Method: "GET", Path: path}}, ids, nil)
		if err != nil || len(plan.Rows) == 0 {
			t.Fatalf("%s: err=%v rows=%d", path, err, len(plan.Rows))
		}
		for _, row := range plan.Rows {
			if row.Class != ClassRead || row.RequiresRestore {
				t.Fatalf("%s misplanned as %s restore=%v", path, row.Class, row.RequiresRestore)
			}
		}
	}
}
