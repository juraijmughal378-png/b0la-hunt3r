package permplan

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane BI (fourth pass): identity
// folding. Every downstream surface (permcoverage,
// permdiff, permtrend, oracle, bfla) folds identity
// labels with proofcontract.FoldIdentityLabel — accents,
// combining marks and fullwidth spellings are one
// identity. permplan folded only case (foldKey/EqualFold/
// ToLower), so "alice" + "álice" planned as two identities
// (a self-pair planned as cross-identity rows), a
// fullwidth "ａnonymous" escaped the anonymous-owner ban,
// and a hand-edited plan whose row IDs were recomputed
// passed Verify with a folded self-pair / folded
// duplicate tuple.
func TestReview20261229dFoldedDuplicateIdentities(t *testing.T) {
	op := []models.Operation{{Method: "GET", Path: "/notes/{id}"}}
	for _, twin := range []string{
		"álice",  // precomposed accent
		"alicé", // combining acute on the e
		"ａlice",  // fullwidth a
		"ALICE",  // control: case twin already rejected
	} {
		_, err := Build(op, []Identity{
			{Label: "alice", Privilege: Level(10)},
			{Label: twin, Privilege: Level(10)},
			{Label: "bob", Privilege: Level(10)},
		}, nil)
		if err == nil {
			t.Fatalf("identities alice + %q accepted as distinct; downstream fold treats them as one identity", twin)
		}
	}
	// A combining-marks-only label folds to no identity.
	if _, err := Build(op, []Identity{
		{Label: "́", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}, nil); err == nil {
		t.Fatal("combining-marks-only label accepted")
	}
	// Positive control: genuinely distinct labels still plan.
	plan, err := Build(op, []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}, nil)
	if err != nil || len(plan.Rows) != 2 {
		t.Fatalf("distinct identities: err=%v rows=%d", err, len(plan.Rows))
	}
}

func TestReview20261229dFoldedAnonymousLabel(t *testing.T) {
	op := []models.Operation{{Method: "GET", Path: "/notes/{id}"}}
	// Fullwidth anonymous declaring an authenticated role
	// must hit the same contradiction as plain "anonymous".
	_, err := Build(op, []Identity{
		{Label: "ａnonymous", Role: "user"},
		{Label: "alice", Privilege: Level(10)},
	}, nil)
	if err == nil {
		t.Fatal("fullwidth anonymous with authenticated role accepted")
	}
	// And without a role it is the unauthenticated identity:
	// never a row owner.
	plan, err := Build(op, []Identity{
		{Label: "ａnonymous"},
		{Label: "alice", Privilege: Level(10)},
	}, nil)
	if err != nil {
		t.Fatalf("fullwidth anonymous alone: %v", err)
	}
	for _, row := range plan.Rows {
		if row.Owner == "ａnonymous" {
			t.Fatalf("anonymous identity planned as owner: %+v", row)
		}
	}
	if len(plan.Rows) != 1 {
		t.Fatalf("want exactly the alice-owned row, got %d rows", len(plan.Rows))
	}
}

func TestReview20261229dHandEditedFoldedRowsVerify(t *testing.T) {
	op := []models.Operation{{Method: "GET", Path: "/notes/{id}"}}
	ids := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}
	// Folded self-pair with a recomputed row ID.
	plan, err := Build(op, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range plan.Rows {
		if plan.Rows[i].Owner == "alice" {
			plan.Rows[i].AccessedAs = "álice"
			plan.Rows[i].ID = rowID(plan.Rows[i])
		}
	}
	if err := plan.Verify(); err == nil {
		t.Fatal("hand-edited plan with folded self-pair (alice/álice) passed Verify")
	}
	// Folded duplicate tuple: bob-owned row respelled so
	// both rows are alice->bob under the downstream fold.
	plan, err = Build(op, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range plan.Rows {
		if plan.Rows[i].Owner == "bob" {
			plan.Rows[i].Owner = "álice"
			plan.Rows[i].AccessedAs = "bob"
			plan.Rows[i].ID = rowID(plan.Rows[i])
		}
	}
	// Keep canonical order after the respelling.
	if rowLess(plan.Rows[1], plan.Rows[0]) {
		plan.Rows[0], plan.Rows[1] = plan.Rows[1], plan.Rows[0]
	}
	if err := plan.Verify(); err == nil {
		t.Fatal("hand-edited plan with folded duplicate tuple passed Verify")
	}
	// Positive control: untouched plan verifies.
	plan, err = Build(op, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Verify(); err != nil {
		t.Fatalf("untouched plan failed Verify: %v", err)
	}
}
