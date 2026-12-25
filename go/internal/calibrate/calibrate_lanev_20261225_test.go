package calibrate

import (
	"strings"
	"testing"
)

// Lane V (2026-12-25): calibration labels are seeded
// signal expectations, not findings or benchmark proof.
// Parse must validate what its doc comment claims, and
// every report must carry that caveat with the numbers.

func TestLaneVParseValidatesEntries(t *testing.T) {
	for name, data := range map[string]string{
		"bogus expected": `{"schema_version":1,"cases":[{"id":"c1","module":"m","subject":"/a","expected":"confirmed-finding"}]}`,
		"empty id":       `{"schema_version":1,"cases":[{"id":"","module":"m","subject":"/a","expected":"signal"}]}`,
		"empty module":   `{"schema_version":1,"cases":[{"id":"c1","module":"","subject":"/a","expected":"quiet"}]}`,
		"empty subject":  `{"schema_version":1,"cases":[{"id":"c1","module":"m","subject":" ","expected":"quiet"}]}`,
	} {
		if _, err := ParseTruth([]byte(data)); err == nil {
			t.Errorf("ParseTruth %s: accepted", name)
		}
	}
	for name, data := range map[string]string{
		"missing loud":  `{"schema_version":1,"signals":[{"module":"m","verdict":"v","subject":"/a"}]}`,
		"empty verdict": `{"schema_version":1,"signals":[{"module":"m","verdict":"","subject":"/a","loud":true}]}`,
		"empty module":  `{"schema_version":1,"signals":[{"module":"","verdict":"v","subject":"/a","loud":true}]}`,
	} {
		if _, err := ParseSignals([]byte(data)); err == nil {
			t.Errorf("ParseSignals %s: accepted", name)
		}
	}
	// Valid entries come back normalised (trimmed), so a
	// caller using Parse alone sees what Analyze scores.
	cases, err := ParseTruth([]byte(
		`{"schema_version":1,"cases":[{"id":" c1 ","module":" m ","subject":" /a ","expected":"signal"}]}`))
	if err != nil || len(cases) != 1 || cases[0].ID != "c1" ||
		cases[0].Module != "m" || cases[0].Subject != "/a" {
		t.Fatalf("ParseTruth normalised = %+v err=%v", cases, err)
	}
}

func TestLaneVReportCarriesNotFindingsCaveat(t *testing.T) {
	loud := true
	report, err := Analyze(
		[]Case{{ID: "c1", Module: "mlrank", Subject: "/a",
			Expected: ExpectedSignal, ExpectedVerdict: "rank_first"}},
		[]Signal{{Module: "mlrank", Subject: "/a",
			Verdict: "rank_first", Loud: &loud}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.TruePositives != 1 {
		t.Fatalf("matrix = %+v", report.Overall)
	}
	// The TP is a seeded-label match only; the report
	// itself must say so wherever the numbers travel.
	if !strings.Contains(report.Note, "not findings") ||
		!strings.Contains(report.Note, "seeded") {
		t.Fatalf("report note = %q, want seeded/not-findings caveat", report.Note)
	}
	// Even an empty calibration carries the caveat.
	empty, err := Analyze(nil, nil)
	if err != nil || empty.Note == "" {
		t.Fatalf("empty report note = %q err=%v", empty.Note, err)
	}
	if empty.Overall.Precision != nil || empty.Overall.Recall != nil ||
		empty.Overall.F1 != nil {
		t.Fatal("empty calibration must leave scores undefined (nil)")
	}
}
