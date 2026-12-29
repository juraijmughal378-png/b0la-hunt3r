package calibrate

import "testing"

// Duplicate cases for one subject conflict only when
// their labels actually disagree, and verdict sameness
// is the lookalike fold plus case pattern everywhere
// else (matching, dedup): expected "open" beside its
// Cyrillic twin "оpen" is the same label, not a
// conflict. The duplicate check compared the raw
// strings, so the twin pair hard-errored as conflicting
// ground truth and no scorecard was produced at all.
func TestDuplicateCaseFoldEqualVerdict20261229b(t *testing.T) {
	rep, err := Analyze(
		[]Case{
			{ID: "c1", Module: "m", Subject: "/x",
				Expected: ExpectedSignal, ExpectedVerdict: "open"},
			{ID: "c2", Module: "m", Subject: "/x",
				Expected: ExpectedSignal, ExpectedVerdict: "оpen"},
		},
		[]Signal{{Module: "m", Subject: "/x", Verdict: "open",
			Loud: boolPtr(true)}},
	)
	if err != nil {
		t.Fatalf("fold-equal duplicate verdicts rejected: %v", err)
	}
	if rep.Overall.TruePositives != 1 || rep.DuplicateCases != 1 ||
		len(rep.VerdictMismatches) != 0 {
		t.Fatalf("TP=%d dup=%d mismatches=%d, want 1/1/0",
			rep.Overall.TruePositives, rep.DuplicateCases,
			len(rep.VerdictMismatches))
	}

	// Positive controls: a case-different verdict is a
	// different label (case stays significant), and a
	// genuinely different verdict still conflicts; an
	// exact duplicate still dedupes quietly.
	for _, verdict := range []string{"Open", "closed"} {
		if _, err := Analyze(
			[]Case{
				{ID: "c1", Module: "m", Subject: "/x",
					Expected: ExpectedSignal, ExpectedVerdict: "open"},
				{ID: "c2", Module: "m", Subject: "/x",
					Expected: ExpectedSignal, ExpectedVerdict: verdict},
			}, nil,
		); err == nil {
			t.Fatalf("duplicate verdict %q must still conflict", verdict)
		}
	}
	rep, err = Analyze(
		[]Case{
			{ID: "c1", Module: "m", Subject: "/x",
				Expected: ExpectedSignal, ExpectedVerdict: "open"},
			{ID: "c2", Module: "m", Subject: "/x",
				Expected: ExpectedSignal, ExpectedVerdict: "open"},
		}, nil,
	)
	if err != nil || rep.DuplicateCases != 1 {
		t.Fatalf("exact duplicate: dup=%d err=%v, want 1/nil",
			rep.DuplicateCases, err)
	}
}
