package calibrate

import (
	"strings"
	"testing"
)

func loudPtr(b bool) *bool { return &b }

// Review 2026-12-28 wave E: module rows are report
// output too — a secret-shaped module name must be
// scrubbed there as it is in entries, lookalike module
// spellings must not split one module's metrics into
// two visually identical rows, and a false-positive
// entry must name every verdict observed, not only the
// first.
func TestReview20261228ModuleRowsAndFPVerdicts(t *testing.T) {
	report, err := Analyze(
		[]Case{
			{ID: "c1", Module: "ghp_secretvalue123", Subject: "/a", Expected: ExpectedQuiet},
			{ID: "c2", Module: "admin", Subject: "/b", Expected: ExpectedSignal},
			{ID: "c3", Module: "\u0430dmin", Subject: "/c", Expected: ExpectedQuiet},
		},
		[]Signal{
			{Module: "ghp_secretvalue123", Subject: "/a", Verdict: "noise", Loud: loudPtr(true)},
			{Module: "ghp_secretvalue123", Subject: "/a", Verdict: "extra", Loud: loudPtr(false)},
			{Module: "admin", Subject: "/b", Verdict: "hit", Loud: loudPtr(true)},
		})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range report.Modules {
		if strings.Contains(m.Module, "ghp_") || strings.Contains(m.Module, "secretvalue") {
			t.Errorf("module row leaked secret-shaped name: %q", m.Module)
		}
	}
	if len(report.Modules) != 2 {
		t.Fatalf("modules = %+v, want secret module + one merged admin row", report.Modules)
	}
	for _, m := range report.Modules {
		if m.Module == "admin" &&
			(m.Metrics.TruePositives != 1 || m.Metrics.TrueNegatives != 1) {
			t.Errorf("admin metrics split across lookalikes: %+v", m)
		}
	}
	if len(report.FalsePositives) != 1 {
		t.Fatalf("FP = %+v, want one", report.FalsePositives)
	}
	if v := report.FalsePositives[0].Verdict; !strings.Contains(v, "extra") ||
		!strings.Contains(v, "noise") {
		t.Errorf("FP verdict %q hides an observed verdict", v)
	}
	// Positive control: distinct modules stay distinct.
	report, err = Analyze(
		[]Case{
			{ID: "c1", Module: "alpha", Subject: "/a", Expected: ExpectedQuiet},
			{ID: "c2", Module: "beta", Subject: "/b", Expected: ExpectedQuiet},
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Modules) != 2 || report.Modules[0].Module != "alpha" ||
		report.Modules[1].Module != "beta" {
		t.Errorf("distinct modules merged: %+v", report.Modules)
	}
}
