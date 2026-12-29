package calibrate

import "testing"

// The lookalike fold already treats the NFC and NFD
// spellings of an accented letter as one identity (the
// combining mark is dropped, the precomposed letter
// folds to its base), but casePattern counted the
// combining mark as an extra caseless rune: a signal
// recorded in NFD beside an NFC case split into a
// false negative plus an unlabelled signal, and its
// verdict mismatched, purely from the encoding.
func TestNFDSpellingMatchesNFC20261229c(t *testing.T) {
	rep, err := Analyze(
		[]Case{{ID: "c1", Module: "m", Subject: "/café",
			Expected: ExpectedSignal, ExpectedVerdict: "café-open"}},
		[]Signal{{Module: "m", Subject: "/cafe\u0301",
			Verdict: "cafe\u0301-open", Loud: boolPtr(true)}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Overall.TruePositives != 1 ||
		rep.Overall.FalseNegatives != 0 ||
		len(rep.Unlabelled) != 0 ||
		len(rep.VerdictMismatches) != 0 {
		t.Fatalf("NFD signal vs NFC case: TP=%d FN=%d unlabelled=%d mismatches=%d, want 1/0/0/0",
			rep.Overall.TruePositives, rep.Overall.FalseNegatives,
			len(rep.Unlabelled), len(rep.VerdictMismatches))
	}

	// Positive controls: the plain NFC spelling still
	// matches, case stays significant in NFD (an
	// upper-case verdict still mismatches), and a
	// genuinely different subject stays unmatched.
	rep, err = Analyze(
		[]Case{{ID: "c1", Module: "m", Subject: "/café",
			Expected: ExpectedSignal, ExpectedVerdict: "café-open"}},
		[]Signal{{Module: "m", Subject: "/café",
			Verdict: "café-open", Loud: boolPtr(true)}},
	)
	if err != nil || rep.Overall.TruePositives != 1 ||
		len(rep.VerdictMismatches) != 0 {
		t.Fatalf("plain NFC: TP=%d mismatches=%d err=%v, want 1/0/nil",
			rep.Overall.TruePositives, len(rep.VerdictMismatches), err)
	}
	rep, err = Analyze(
		[]Case{{ID: "c1", Module: "m", Subject: "/café",
			Expected: ExpectedSignal, ExpectedVerdict: "café-open"}},
		[]Signal{{Module: "m", Subject: "/cafe\u0301",
			Verdict: "Cafe\u0301-open", Loud: boolPtr(true)}},
	)
	if err != nil || rep.Overall.TruePositives != 1 ||
		len(rep.VerdictMismatches) != 1 {
		t.Fatalf("NFD case difference: TP=%d mismatches=%d err=%v, want 1/1/nil",
			rep.Overall.TruePositives, len(rep.VerdictMismatches), err)
	}
	rep, err = Analyze(
		[]Case{{ID: "c1", Module: "m", Subject: "/café",
			Expected: ExpectedSignal, ExpectedVerdict: "café-open"}},
		[]Signal{{Module: "m", Subject: "/caféx",
			Verdict: "cafe-open", Loud: boolPtr(true)}},
	)
	if err != nil || rep.Overall.TruePositives != 0 ||
		rep.Overall.FalseNegatives != 1 || len(rep.Unlabelled) != 1 {
		t.Fatalf("different subject: TP=%d FN=%d unlabelled=%d err=%v, want 0/1/1/nil",
			rep.Overall.TruePositives, rep.Overall.FalseNegatives,
			len(rep.Unlabelled), err)
	}
}
