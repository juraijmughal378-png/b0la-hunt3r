package differ

import "testing"

// Wave AO third pass (2026-12-28): flattenJSON gave every
// array element one shared [] path and suppressed repeat
// values at that path, with no length recorded anywhere.
// A stable-length baseline therefore judged a duplicated
// element, a split/merged object element and a regrouped
// nested array as no difference at all.
func TestReview20261228cVarianceArrayMultiplicity(t *testing.T) {
	prof, err := LearnVariance([]string{
		`{"items":[1,1],"objs":[{"x":1},{"y":2}],"grid":[[1,2]],"ts":1}`,
		`{"items":[1,1],"objs":[{"x":1},{"y":2}],"grid":[[1,2]],"ts":2}`,
		`{"items":[1,1],"objs":[{"x":1},{"y":2}],"grid":[[1,2]],"ts":3}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	base := `{"items":[1,1],"objs":[{"x":1},{"y":2}],"grid":[[1,2]],"ts":1}`
	// Positive control: only the learned-volatile ts differs.
	eq, diffs, err := prof.Equivalent(base,
		`{"items":[1,1],"objs":[{"x":1},{"y":2}],"grid":[[1,2]],"ts":9}`)
	if err != nil || !eq || len(diffs) != 0 {
		t.Fatalf("volatile-only pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}
	for name, other := range map[string]string{
		// One copy of a duplicated element removed.
		"duplicate removed": `{"items":[1],"objs":[{"x":1},{"y":2}],"grid":[[1,2]],"ts":1}`,
		// Two object elements merged into one.
		"elements merged": `{"items":[1,1],"objs":[{"x":1,"y":2}],"grid":[[1,2]],"ts":1}`,
		// One nested array regrouped into two.
		"nested regrouped": `{"items":[1,1],"objs":[{"x":1},{"y":2}],"grid":[[1],[2]],"ts":1}`,
	} {
		eq, diffs, err := prof.Equivalent(base, other)
		if err != nil || eq || len(diffs) == 0 {
			t.Errorf("%s: eq=%v diffs=%v err=%v, want a real difference",
				name, eq, diffs, err)
		}
	}
	// Positive control: length that genuinely varied in
	// the baseline is still learned volatile, values too.
	noisy, err := LearnVariance([]string{
		`{"ads":["a1"]}`, `{"ads":["a1","a2"]}`, `{"ads":["a3"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	eq, diffs, err = noisy.Equivalent(
		`{"ads":["x"]}`, `{"ads":["x","y","z"]}`)
	if err != nil || !eq || len(diffs) != 0 {
		t.Fatalf("learned length-noise pair eq=%v diffs=%v err=%v",
			eq, diffs, err)
	}
	// Guard: a literal key spelled like the length leaf
	// is not an array.
	stable, err := LearnVariance([]string{
		`{"a":[1,2]}`, `{"a":[1,2]}`, `{"a":[1,2]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	eq, diffs, err = stable.Equivalent(`{"a":[1,2]}`, `{"a#len":2}`)
	if err != nil || eq || len(diffs) == 0 {
		t.Fatalf("literal length-key pair eq=%v diffs=%v err=%v",
			eq, diffs, err)
	}
}
