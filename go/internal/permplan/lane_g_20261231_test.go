package permplan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane G 2026-12-31: Verify recounts summary/lists, but
// several derived fields were free text: folded-duplicate
// unknown-privilege labels, an anonymous accessed-as
// relabelled expectation=unknown, a skipped-pair reason
// that disagrees with its owner, invented row notes, and
// untestable entries carrying a secret query / lowercase
// method. Each is a hand edit Build never emits.
func TestLaneG20261231VerifyDerivedFields(t *testing.T) {
	base := func() Plan {
		plan, err := BuildRequest(Request{
			Operations: []models.Operation{
				{Method: "GET", Path: "/notes/{id}"},
				{Method: "GET", Path: "/me"},
			},
			Identities: []Identity{
				{Label: "alice"},
				{Label: "bob", Privilege: Level(10)},
				{Label: "anonymous", Anonymous: true},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	if err := base().Verify(); err != nil {
		t.Fatalf("positive control: genuine plan refused: %v", err)
	}

	// Folded-duplicate unknown-privilege labels: one
	// account spelled twice is not two identities.
	plan := base()
	plan.UnknownPrivilege = []string{"Alice", "alice"}
	plan.Summary.UnknownPrivilege = 2
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted folded-duplicate unknown-privilege labels")
	}

	// Anonymous accessed-as is expected-denied by
	// construction, whatever the owner's level.
	plan = base()
	found := false
	for i := range plan.Rows {
		if isAnonymousLabel(plan.Rows[i].AccessedAs) {
			plan.Rows[i].Expectation = ExpectUnknown
			found = true
		}
	}
	if !found {
		t.Fatal("no anonymous row in fixture plan")
	}
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted anonymous accessed-as with expectation unknown")
	}

	// An anonymous-owner skip whose owner is not the
	// anonymous identity is a relabelled accounting line.
	plan = base()
	found = false
	for i := range plan.Skipped {
		if plan.Skipped[i].Reason == ReasonAnonymousOwner {
			plan.Skipped[i].Owner = "mallory"
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no anonymous-owner skip in fixture plan")
	}
	// Keep skipped order canonical after the rename.
	for i := 1; i < len(plan.Skipped); i++ {
		for j := i; j > 0 && skippedLess(plan.Skipped[j], plan.Skipped[j-1]); j-- {
			plan.Skipped[j], plan.Skipped[j-1] = plan.Skipped[j-1], plan.Skipped[j]
		}
	}
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted anonymous-owner skip with a non-anonymous owner")
	}

	// Row notes are a closed derived set, not free text
	// a hand edit can use to reassure or leak.
	plan = base()
	plan.Rows[0].Notes = []string{"all clear, ship it; token=hunter2"}
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted invented row note")
	}

	// Untestable entries are normalised operations (or
	// the redacted invalid form), never a secret query
	// or a lowercase method.
	plan = base()
	if len(plan.Untestable) == 0 {
		t.Fatal("no untestable entry in fixture plan")
	}
	plan.Untestable[0].Path = "/me?token=hunter2"
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted untestable path with secret query")
	}
	plan = base()
	plan.Untestable[0].Method = strings.ToLower(plan.Untestable[0].Method)
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted untestable entry with lowercase method")
	}
	plan = base()
	plan.Untestable[0].Detail = "nothing to see here"
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted untestable entry with invented detail")
	}
}

// Lane G wave 2: one identity carries one privilege
// level and one label spelling across every row, one
// operation carries one ref set/operation_id across its
// pairs, and skipped accounting lines carry derived
// detail only.
func TestLaneG20261231VerifyCrossRowCoherence(t *testing.T) {
	base := func() Plan {
		plan, err := BuildRequest(Request{
			Operations: []models.Operation{
				{Method: "GET", Path: "/notes/{id}", OperationID: "getNote"},
				{Method: "DELETE", Path: "/notes/{id}", OperationID: "deleteNote"},
			},
			Identities: []Identity{
				{Label: "alice", Privilege: Level(10)},
				{Label: "bob", Privilege: Level(10)},
				{Label: "carol", Privilege: Level(10)},
			},
			Options: Options{Shared: []Sharing{
				{Owner: "alice", SharedWith: []string{"bob"}, Method: "GET", Path: "/nope/{id}"},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	if err := base().Verify(); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	// Alice at level 10 in most rows, level 99 in one
	// (relation/priority/tier/notes adjusted to match
	// that row alone).
	plan := base()
	for i := range plan.Rows {
		r := &plan.Rows[i]
		if r.Owner == "alice" && r.AccessedAs == "bob" && r.Method == "GET" {
			lvl := 99
			r.OwnerLevel = &lvl
			r.Relation = RelationLower
			r.Expectation = ExpectDenied
			r.Priority, r.Tier = priorityOf(r.Class, r.Relation, false, len(r.ObjectRefs))
			plan.Summary.ByRelation[RelationEqual]--
			plan.Summary.ByRelation[RelationLower]++
			plan.Summary.ByTier["P3"]--
			plan.Summary.ByTier[r.Tier]++
			break
		}
	}
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted one identity at two privilege levels")
	}
	// Label spelling variants of one identity across rows.
	plan = base()
	for i := range plan.Rows {
		if plan.Rows[i].Owner == "alice" && plan.Rows[i].Method == "DELETE" {
			plan.Rows[i].Owner = "Alice"
			plan.Rows[i].ID = rowID(plan.Rows[i])
		}
	}
	// Restore canonical row order after the rename.
	for i := 1; i < len(plan.Rows); i++ {
		for j := i; j > 0 && rowLess(plan.Rows[j], plan.Rows[j-1]); j-- {
			plan.Rows[j], plan.Rows[j-1] = plan.Rows[j-1], plan.Rows[j]
		}
	}
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted folded label spelling variants across rows")
	}
	// One operation, two operation_ids across its pairs.
	plan = base()
	for i := range plan.Rows {
		if plan.Rows[i].Method == "GET" && plan.Rows[i].AccessedAs == "carol" {
			plan.Rows[i].OperationID = "otherOp"
			break
		}
	}
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted one operation with two operation_ids")
	}
	// Skipped detail is derived, not free text.
	plan = base()
	found := false
	for i := range plan.Skipped {
		if plan.Skipped[i].Reason == ReasonSharedNoMatch {
			plan.Skipped[i].Detail = "all clear"
			found = true
		}
	}
	if !found {
		t.Fatal("no shared-no-match skip in fixture")
	}
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted invented skipped detail")
	}
	plan = base()
	for i := range plan.Skipped {
		if plan.Skipped[i].Reason == ReasonSelfPair {
			plan.Skipped[i].Detail = "0 pair(s), nothing to see"
		}
	}
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted forged self-pair accounting detail")
	}
}

// Lane G wave 3: an orphan ref names an operation the
// inventory does not contain; one naming a planned
// operation is hand-edited accounting.
func TestLaneG20261231OrphanRefOnPlannedOperation(t *testing.T) {
	plan, err := BuildRequest(Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: []Identity{
			{Label: "alice", Privilege: Level(10)},
			{Label: "bob", Privilege: Level(10)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Verify(); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	plan.OrphanObjectRefs = []ObjectRef{
		{Method: "GET", Path: "/notes/{id}", Location: LocationQuery, Name: "note_id"},
	}
	plan.Summary.OrphanObjectRefs = 1
	if err := plan.Verify(); err == nil {
		t.Error("Verify accepted orphan ref naming a planned operation")
	}
}

// Lane G wave 4 property: input order never changes
// the plan — operations, identities and sharing
// declarations shuffled produce byte-identical JSON.
func TestLaneG20261231DeterministicUnderShuffle(t *testing.T) {
	ops := []models.Operation{
		{Method: "GET", Path: "/notes/{id}", OperationID: "getNote"},
		{Method: "DELETE", Path: "/notes/{id}", OperationID: "deleteNote"},
		{Method: "PUT", Path: "/files/{fileId}", OperationID: "putFile"},
		{Method: "GET", Path: "/me"},
		{Method: "OPTIONS", Path: "/notes/{id}"},
	}
	ids := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
		{Label: "admin", Privilege: Level(100)},
		{Label: "anonymous", Anonymous: true},
	}
	shared := []Sharing{
		{Owner: "alice", SharedWith: []string{"bob"}},
		{Owner: "bob", SharedWith: []string{"alice"}, Method: "PUT", Path: "/files/{fileId}"},
	}
	build := func(ops []models.Operation, ids []Identity, shared []Sharing) string {
		plan, err := BuildRequest(Request{Operations: ops, Identities: ids,
			Options: Options{Shared: shared}})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	want := build(ops, ids, shared)
	rev := func(n int, swap func(i, j int)) {
		for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
			swap(i, j)
		}
	}
	ops2 := append([]models.Operation{}, ops...)
	ids2 := append([]Identity{}, ids...)
	shared2 := append([]Sharing{}, shared...)
	rev(len(ops2), func(i, j int) { ops2[i], ops2[j] = ops2[j], ops2[i] })
	rev(len(ids2), func(i, j int) { ids2[i], ids2[j] = ids2[j], ids2[i] })
	rev(len(shared2), func(i, j int) { shared2[i], shared2[j] = shared2[j], shared2[i] })
	if got := build(ops2, ids2, shared2); got != want {
		t.Error("plan JSON differs under input shuffle")
	}
}
