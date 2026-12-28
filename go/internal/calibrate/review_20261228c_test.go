package calibrate

import (
	"reflect"
	"testing"
)

// Review 2026-12-28 wave AO third pass: signal dedup
// matched module+subject under the lookalike fold but
// compared verdicts byte-for-byte, so a lookalike twin
// of one verdict counted as a second signal — two
// visually identical unlabelled entries, and the
// surviving spelling depended on input order.
func TestReview20261228cVerdictTwinDedup(t *testing.T) {
	plain := Signal{Module: "admin", Subject: "/api",
		Verdict: "served", Loud: boolPtr(true)}
	twin := Signal{Module: "\u0430dmin", Subject: "/\u0430pi",
		Verdict: "s\u0435rved", Loud: boolPtr(true)}
	forward, err := Analyze(nil, []Signal{plain, twin})
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := Analyze(nil, []Signal{twin, plain})
	if err != nil {
		t.Fatal(err)
	}
	if forward.DuplicateSignals != 1 || len(forward.Unlabelled) != 1 {
		t.Fatalf("verdict twin not deduplicated: dup=%d unlabelled=%+v",
			forward.DuplicateSignals, forward.Unlabelled)
	}
	if !reflect.DeepEqual(forward, reversed) {
		t.Fatalf("input order changed the report:\nforward=%+v\nreversed=%+v",
			forward, reversed)
	}
	if e := forward.Unlabelled[0]; e.Module != "admin" ||
		e.Subject != "/api" || e.Verdict != "served" {
		t.Errorf("canonical spelling not kept: %+v", e)
	}
	// A false positive names the verdict once, not its twin.
	report, err := Analyze(
		[]Case{{ID: "c1", Module: "admin", Subject: "/api",
			Expected: ExpectedQuiet}},
		[]Signal{plain, twin})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.FalsePositives) != 1 ||
		report.FalsePositives[0].Verdict != "served" ||
		report.DuplicateSignals != 1 {
		t.Errorf("FP verdict twin mishandled: %+v dup=%d",
			report.FalsePositives, report.DuplicateSignals)
	}
	// Positive controls: a genuinely different verdict,
	// and the same verdict at the other loudness, are
	// still distinct signals.
	report, err = Analyze(nil, []Signal{
		plain,
		{Module: "admin", Subject: "/api", Verdict: "refused",
			Loud: boolPtr(true)},
		{Module: "admin", Subject: "/api", Verdict: "served",
			Loud: boolPtr(false)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.DuplicateSignals != 0 || len(report.Unlabelled) != 3 {
		t.Errorf("distinct signals merged: dup=%d unlabelled=%+v",
			report.DuplicateSignals, report.Unlabelled)
	}
}
