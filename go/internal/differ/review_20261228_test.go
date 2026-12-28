package differ

import "testing"

// Wave W second pass (2026-12-28): flattenJSON decoded numbers
// as float64, so distinct integers above 2^53 merged into one
// value, and joined object keys into paths unescaped, so a
// literal "a/b" key collided with nested a.b (and "a[]" with
// an array element). Both made Equivalent report a real
// difference as noise even with no volatile path learned.
func TestReviewVarianceFlattenIdentity(t *testing.T) {
	prof, err := LearnVariance([]string{
		`{"balance":9007199254740993,"ts":1}`,
		`{"balance":9007199254740993,"ts":2}`,
		`{"balance":9007199254740993,"ts":3}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: only the learned-volatile ts differs.
	eq, diffs, err := prof.Equivalent(
		`{"balance":9007199254740993,"ts":1}`,
		`{"balance":9007199254740993,"ts":9}`)
	if err != nil || !eq || len(diffs) != 0 {
		t.Fatalf("volatile-only pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}
	// A one-unit balance change above 2^53 is a real difference.
	eq, diffs, err = prof.Equivalent(
		`{"balance":9007199254740993,"ts":1}`,
		`{"balance":9007199254740992,"ts":1}`)
	if err != nil || eq || len(diffs) != 1 || diffs[0] != "/balance" {
		t.Fatalf("big-int pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}
	// Number spellings of one value still merge.
	eq, diffs, err = prof.Equivalent(
		`{"balance":100,"ts":1}`, `{"balance":1e2,"ts":1}`)
	if err != nil || !eq || len(diffs) != 0 {
		t.Fatalf("number-spelling pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}

	stable, err := LearnVariance([]string{
		`{"a":{"b":1}}`, `{"a":{"b":1}}`, `{"a":{"b":1}}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A literal slash key is not the nested object.
	eq, diffs, err = stable.Equivalent(
		`{"a":{"b":1}}`, `{"a/b":1}`)
	if err != nil || eq || len(diffs) == 0 {
		t.Fatalf("slash-key pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}
	// A literal bracket key is not an array element.
	eq, diffs, err = stable.Equivalent(
		`{"a":[1]}`, `{"a[]":1}`)
	if err != nil || eq || len(diffs) == 0 {
		t.Fatalf("bracket-key pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}
	// Positive control: identical nested structure stays equal.
	eq, diffs, err = stable.Equivalent(
		`{"a":{"b":1}}`, `{"a":{"b":1}}`)
	if err != nil || !eq || len(diffs) != 0 {
		t.Fatalf("identical pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}
}
