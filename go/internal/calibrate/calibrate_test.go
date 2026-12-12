package calibrate

import (
	"math"
	"testing"
)

func boolPtr(value bool) *bool { return &value }

func sampleCases() []Case {
	return []Case{
		{ID: "c1", Module: "adminpath", Subject: "/admin/users", Expected: ExpectedSignal, ExpectedVerdict: "privileged_route_open"},
		{ID: "c2", Module: "adminpath", Subject: "/admin/reports", Expected: ExpectedSignal},
		{ID: "c3", Module: "fieldvis", Subject: "GET /dashboard", Expected: ExpectedQuiet},
		{ID: "c4", Module: "fieldvis", Subject: "GET /profile", Expected: ExpectedQuiet},
	}
}

func sampleSignals() []Signal {
	return []Signal{
		{Module: "adminpath", Subject: "/admin/users", Verdict: "privileged_route_open", Loud: boolPtr(true)},
		{Module: "fieldvis", Subject: "GET /dashboard", Verdict: "sensitive_fields_exposed", Loud: boolPtr(true)},
		{Module: "rebind", Subject: "POST /orders owner_id", Verdict: "rebind_cross_served", Loud: boolPtr(true)},
	}
}

func TestAnalyzeConfusionMatrix(t *testing.T) {
	report, err := Analyze(sampleCases(), sampleSignals())
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.TruePositives != 1 || report.Overall.FalsePositives != 1 ||
		report.Overall.FalseNegatives != 1 || report.Overall.TrueNegatives != 1 {
		t.Fatalf("unexpected matrix: %+v", report.Overall)
	}
	if len(report.Unlabelled) != 1 || report.Unlabelled[0].Module != "rebind" {
		t.Fatalf("unexpected unlabelled: %+v", report.Unlabelled)
	}
}

func TestAnalyzeMetrics(t *testing.T) {
	report, err := Analyze(sampleCases(), sampleSignals())
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]*float64{
		"precision": report.Overall.Precision,
		"recall":    report.Overall.Recall,
		"f1":        report.Overall.F1,
	} {
		if value == nil || math.Abs(*value-0.5) > 0.000001 {
			t.Fatalf("%s = %v, want 0.5", name, value)
		}
	}
}

func TestAnalyzePerModuleSorted(t *testing.T) {
	report, err := Analyze(sampleCases(), sampleSignals())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Modules) != 3 || report.Modules[0].Module != "adminpath" ||
		report.Modules[1].Module != "fieldvis" || report.Modules[2].Module != "rebind" {
		t.Fatalf("unexpected modules: %+v", report.Modules)
	}
	if !report.Modules[1].Metrics.HighNoise {
		t.Fatal("fieldvis should be high noise when FP > TP")
	}
}

func TestAnalyzeVerdictMismatchStillTruePositive(t *testing.T) {
	cases := sampleCases()
	signals := sampleSignals()
	signals[0].Verdict = "privileged_route_inconclusive"
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.TruePositives != 1 || len(report.VerdictMismatches) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestAnalyzeDuplicatesDeduped(t *testing.T) {
	cases := append(sampleCases(), sampleCases()[0])
	signals := append(sampleSignals(), sampleSignals()[0])
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	if report.DuplicateCases != 1 || report.DuplicateSignals != 1 {
		t.Fatalf("duplicates = %d/%d", report.DuplicateCases, report.DuplicateSignals)
	}
	if report.Overall.TruePositives != 1 {
		t.Fatalf("duplicate changed TP: %+v", report.Overall)
	}
}

func TestAnalyzeConflictingTruthRejected(t *testing.T) {
	cases := append(sampleCases(), Case{
		ID: "c9", Module: "adminpath", Subject: "/admin/users", Expected: ExpectedQuiet,
	})
	if _, err := Analyze(cases, nil); err == nil {
		t.Fatal("expected conflict error")
	}
}

// Multi-verdict subjects are legitimate (2026-12-12):
// one module can emit several verdicts on one subject.
func TestAnalyzeMultiVerdictSignalsAccepted(t *testing.T) {
	signals := append(sampleSignals(), Signal{
		Module: "adminpath", Subject: "/admin/users", Verdict: "other", Loud: boolPtr(false),
	})
	report, err := Analyze(nil, signals)
	if err != nil {
		t.Fatalf("multi-verdict subject must score, not error: %v", err)
	}
	found := 0
	for _, u := range report.Unlabelled {
		if u.Module == "adminpath" && u.Subject == "/admin/users" {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("both verdicts unlabelled: %+v", report.Unlabelled)
	}
}

func TestAnalyzeReusedIDRejected(t *testing.T) {
	cases := append(sampleCases(), Case{
		ID: "c1", Module: "other", Subject: "/x", Expected: ExpectedQuiet,
	})
	if _, err := Analyze(cases, nil); err == nil {
		t.Fatal("expected reused id error")
	}
}

func TestAnalyzeEmptyUndefinedMetrics(t *testing.T) {
	report, err := Analyze(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.Precision != nil || report.Overall.Recall != nil || report.Overall.F1 != nil {
		t.Fatalf("empty metrics should be undefined: %+v", report.Overall)
	}
}

func TestAnalyzeWhitespaceTrimmedCasePreserved(t *testing.T) {
	cases := []Case{{ID: "c1", Module: " adminpath ", Subject: " /Admin ", Expected: ExpectedSignal}}
	signals := []Signal{{Module: "adminpath", Subject: "/admin", Verdict: "open", Loud: boolPtr(true)}}
	report, err := Analyze(cases, signals)
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall.FalseNegatives != 1 || len(report.Unlabelled) != 1 {
		t.Fatalf("case near-miss should be FN + unlabelled: %+v", report)
	}
}

func TestAnalyzeInvalidExpectedRejected(t *testing.T) {
	cases := []Case{{ID: "c1", Module: "m", Subject: "s", Expected: "finding"}}
	if _, err := Analyze(cases, nil); err == nil {
		t.Fatal("expected invalid expected error")
	}
}

func TestAnalyzeMissingLoudRejected(t *testing.T) {
	signals := []Signal{{Module: "m", Subject: "s", Verdict: "v"}}
	if _, err := Analyze(nil, signals); err == nil {
		t.Fatal("expected missing loud error")
	}
}

func TestParseVersionedEnvelopes(t *testing.T) {
	cases, err := ParseTruth([]byte(`{"schema_version":1,"cases":[]}`))
	if err != nil || len(cases) != 0 {
		t.Fatalf("truth parse: %v %v", cases, err)
	}
	signals, err := ParseSignals([]byte(`{"schema_version":1,"signals":[]}`))
	if err != nil || len(signals) != 0 {
		t.Fatalf("signals parse: %v %v", signals, err)
	}
}

func TestParseRejectsUnknownAndUnsupported(t *testing.T) {
	if _, err := ParseTruth([]byte(`{"schema_version":2,"cases":[]}`)); err == nil {
		t.Fatal("expected unsupported version error")
	}
	if _, err := ParseSignals([]byte(`{"schema_version":1,"signals":[],"extra":true}`)); err == nil {
		t.Fatal("expected unknown field error")
	}
	if _, err := ParseTruth([]byte(`null`)); err == nil {
		t.Fatal("expected null envelope error")
	}
}
