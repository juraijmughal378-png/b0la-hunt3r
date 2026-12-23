package calibrate

import (
	"strings"
	"testing"
)

// Lane W (2026-12-23) adversarial review: calibration
// scoring honesty and report-line integrity.

// A note carrying U+2028/U+2029 (line/paragraph
// separators) forges extra report lines exactly like an
// embedded newline, but validNote only rejected controls
// and format characters, so the separators were accepted
// and printed raw via Entry.Detail.
func TestLaneWNoteLineSeparatorsRejected(t *testing.T) {
	for _, note := range []string{"x\u2028forged line", "x\u2029forged line"} {
		_, err := Analyze([]Case{
			{ID: "c1", Module: "m", Subject: "/a", Expected: ExpectedSignal, Note: note},
		}, nil)
		if err == nil {
			t.Errorf("note %q accepted, want rejection", note)
		}
	}
	// An ordinary note still scores and surfaces on the FN.
	report, err := Analyze([]Case{
		{ID: "c1", Module: "m", Subject: "/a", Expected: ExpectedSignal, Note: "seeded leak"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.FalseNegatives) != 1 ||
		report.FalseNegatives[0].Detail != "seeded leak" {
		t.Fatalf("false negatives = %+v", report.FalseNegatives)
	}
}

// One verdict observed loud and quiet is one verdict:
// the mismatch entry listed it as "noise,noise", reading
// as two different verdicts. Distinct verdicts still all
// list, sorted.
func TestLaneWMismatchVerdictsDeduplicated(t *testing.T) {
	report, err := Analyze(
		[]Case{{ID: "c1", Module: "m", Subject: "/a",
			Expected: ExpectedSignal, ExpectedVerdict: "open"}},
		[]Signal{
			{Module: "m", Subject: "/a", Verdict: "noise", Loud: boolPtr(true)},
			{Module: "m", Subject: "/a", Verdict: "noise", Loud: boolPtr(false)},
			{Module: "m", Subject: "/a", Verdict: "zeta", Loud: boolPtr(false)},
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.VerdictMismatches) != 1 ||
		report.VerdictMismatches[0].Verdict != "noise,zeta" {
		t.Fatalf("mismatches = %+v, want one entry with verdict noise,zeta",
			report.VerdictMismatches)
	}
	if report.Overall.TruePositives != 1 {
		t.Fatalf("matrix = %+v, want the subject scored once as TP", report.Overall)
	}
}

// Loud and quiet variants of one unlabelled verdict are
// two distinct signals; their entries were byte-identical,
// so the unlabelled count could not be reconciled with
// the lines shown. The detail now names the loudness,
// and unlabelled signals still stay out of the matrix.
func TestLaneWUnlabelledEntriesDistinguishLoudness(t *testing.T) {
	report, err := Analyze(nil, []Signal{
		{Module: "m", Subject: "/u", Verdict: "noise", Loud: boolPtr(true)},
		{Module: "m", Subject: "/u", Verdict: "noise", Loud: boolPtr(false)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Unlabelled) != 2 {
		t.Fatalf("unlabelled = %+v, want 2 entries", report.Unlabelled)
	}
	if report.Unlabelled[0] == report.Unlabelled[1] {
		t.Fatalf("unlabelled entries identical: %+v", report.Unlabelled)
	}
	details := report.Unlabelled[0].Detail + "|" + report.Unlabelled[1].Detail
	if !strings.Contains(details, "loud=true") ||
		!strings.Contains(details, "loud=false") {
		t.Errorf("unlabelled details = %q, want loudness named", details)
	}
	m := report.Overall
	if m.TruePositives+m.FalsePositives+m.FalseNegatives+m.TrueNegatives != 0 {
		t.Errorf("unlabelled signals entered the matrix: %+v", m)
	}
	if m.Precision != nil || m.Recall != nil || m.F1 != nil {
		t.Errorf("empty matrix defines scores: %+v", m)
	}
}
