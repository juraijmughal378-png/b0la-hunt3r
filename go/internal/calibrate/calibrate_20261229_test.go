package calibrate

import "testing"

// Case is significant everywhere else in matching (the
// fold lowercases, so casePattern rides along for
// module/subject and for verdict dedup), but the
// expected-verdict check compared only the folded form:
// expected "Open" silently matched observed "open", so a
// real verdict mismatch was scored as a clean true
// positive with no mismatch entry.
func TestExpectedVerdictCaseSignificant20261229(t *testing.T) {
	for _, pair := range [][2]string{{"Open", "open"}, {"open", "OPEN"}} {
		rep, err := Analyze(
			[]Case{{ID: "c1", Module: "m", Subject: "/x",
				Expected: ExpectedSignal, ExpectedVerdict: pair[0]}},
			[]Signal{{Module: "m", Subject: "/x", Verdict: pair[1],
				Loud: boolPtr(true)}},
		)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Overall.TruePositives != 1 || len(rep.VerdictMismatches) != 1 {
			t.Fatalf("expected %q observed %q: TP=%d mismatches=%d, want 1/1",
				pair[0], pair[1], rep.Overall.TruePositives,
				len(rep.VerdictMismatches))
		}
	}

	// Positive controls: the exact spelling matches, and
	// a same-case lookalike twin (Cyrillic о) still
	// matches under the fold — only case differs.
	for _, observed := range []string{"open", "оpen"} {
		rep, err := Analyze(
			[]Case{{ID: "c1", Module: "m", Subject: "/x",
				Expected: ExpectedSignal, ExpectedVerdict: "open"}},
			[]Signal{{Module: "m", Subject: "/x", Verdict: observed,
				Loud: boolPtr(true)}},
		)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Overall.TruePositives != 1 || len(rep.VerdictMismatches) != 0 {
			t.Fatalf("observed %q: TP=%d mismatches=%d, want 1/0",
				observed, rep.Overall.TruePositives,
				len(rep.VerdictMismatches))
		}
	}
}
