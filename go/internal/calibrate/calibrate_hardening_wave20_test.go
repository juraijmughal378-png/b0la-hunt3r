package calibrate

// Wave20 hardening (2026-12-20): input/field/depth
// caps (the CLI reads calibration files uncapped)
// and note line-forging.

import (
	"strings"
	"testing"
)

func TestWave20ParseInputAndDepthCaps(t *testing.T) {
	big := `{"schema_version":1,"cases":[],"pad":"` +
		strings.Repeat("a", maxInputBytes) + `"}`
	if _, err := ParseTruth([]byte(big)); err == nil {
		t.Fatal("oversized truth accepted")
	}
	if _, err := ParseSignals([]byte(big)); err == nil {
		t.Fatal("oversized signals accepted")
	}
	deep := `{"schema_version":1,"cases":` +
		strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`
	if _, err := ParseTruth([]byte(deep)); err == nil ||
		!strings.Contains(err.Error(), "nested too deeply") {
		t.Fatalf("deep nesting: %v", err)
	}
}

func TestWave20FieldLengthCaps(t *testing.T) {
	long := strings.Repeat("a", maxFieldLen+1)
	if _, err := Analyze([]Case{{ID: "c1", Module: "m",
		Subject: long, Expected: ExpectedSignal}}, nil); err == nil {
		t.Fatal("oversized case subject accepted")
	}
	if _, err := Analyze(nil, []Signal{{Module: "m",
		Verdict: long, Subject: "/x", Loud: boolPtr(true)}}); err == nil {
		t.Fatal("oversized signal verdict accepted")
	}
	// At the cap is still fine.
	if _, err := Analyze([]Case{{ID: "c1", Module: "m",
		Subject:  strings.Repeat("a", maxFieldLen),
		Expected: ExpectedQuiet}}, nil); err != nil {
		t.Fatalf("at-cap subject rejected: %v", err)
	}
}

func TestWave20NoteCannotForgeReportLines(t *testing.T) {
	for _, note := range []string{
		"ok\nfalse positives: 0", "ok\tforged", "ok\ufffd",
	} {
		_, err := Analyze([]Case{{ID: "c1", Module: "m",
			Subject: "/x", Expected: ExpectedSignal,
			Note: note}}, nil)
		if err == nil {
			t.Errorf("note %q accepted", note)
		}
	}
}

func TestWave20AnalyzeSizeCaps(t *testing.T) {
	if _, err := Analyze(make([]Case, maxCases+1), nil); err == nil {
		t.Fatal("oversized cases accepted")
	}
	if _, err := Analyze(nil, make([]Signal, maxSignals+1)); err == nil {
		t.Fatal("oversized signals accepted")
	}
}
