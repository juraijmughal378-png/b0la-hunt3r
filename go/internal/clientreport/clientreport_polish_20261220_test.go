package clientreport

import (
	"math"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

func f64(v float64) *float64 { return &v }

func TestExecutiveSummaryDecisionLayer(t *testing.T) {
	r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack(), bflaPack()}})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		for _, want := range []string{
			"Highest confirmed severity: critical (1 of 2 confirmed finding(s) at that level).",
			"use a privileged function reserved for a higher-privilege role",
			"read another identity",
			"not evidence that real",
			"Fix first, in this order: F1 ",
			"F2 ",
			"Recommended decision: fix the confirmed finding(s) above, then retest",
			"## Fix recommendations (priority order)",
			"Closure rule: a finding closes only after its retest",
			"Recommended fix (standard pattern)",
			"governs if",
		} {
			// HTML heading differs in markup only.
			if name == "html" && strings.HasPrefix(want, "## ") {
				want = ">" + strings.TrimPrefix(want, "## ") + "</h2>"
			}
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		// Priority order is severity order: F1 critical
		// function_level before F2 high object_read.
		f1 := strings.Index(out, "F1")
		pri := strings.Index(out, "Fix recommendations (priority order)")
		if pri < 0 || !strings.Contains(out[pri:], "function_level") ||
			strings.Index(out[pri:], "function_level") > strings.Index(out[pri:], "object_read") {
			t.Errorf("%s priority table not severity-ordered (f1=%d pri=%d)", name, f1, pri)
		}
	}
}

func TestExecutiveSummaryNoFindingsIsNotCleanBill(t *testing.T) {
	r, err := Build(Input{Matrix: matrixRows(), Owner: "alice", AccessedAs: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		for _, want := range []string{
			"Highest confirmed severity: none. This is not a clean bill of health",
			"supply evidence packs for the 1 reportable",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		if strings.Contains(out, "Fix recommendations (priority order)") {
			t.Errorf("%s rendered fix table with no findings", name)
		}
	}
}

func TestFixRecommendationsPerClass(t *testing.T) {
	wantFirst := map[string]string{
		"object_read":      "Scope the lookup by owner/tenant",
		"object_write":     "Scope the update by owner/tenant",
		"object_delete":    "Scope the delete by owner/tenant",
		"function_level":   "Require the privileged role server-side",
		"state_transition": "allowed transition table",
		"cache_leak":       "Cache-Control: private, no-store",
		"access_control":   "deny by default",
		"unknown_future":   "deny by default",
	}
	for class, want := range wantFirst {
		recs := fixRecommendations(class)
		if len(recs) < 5 || !strings.Contains(recs[0], want) {
			t.Errorf("%s recs=%v, want first containing %q", class, recs, want)
		}
		joined := strings.Join(recs, "\n")
		for _, common := range []string{"server-side on every request",
			"two-identity regression test", "unguessable IDs"} {
			if !strings.Contains(joined, common) {
				t.Errorf("%s missing common recommendation %q", class, common)
			}
		}
	}
}

func TestMLV5CalibrationNumbersRenderSynthetic(t *testing.T) {
	s := validMLSummary()
	s.AUC = V5SyntheticAUC
	s.CalibrationMethod = V5CalibrationMethod
	s.CalibrationECE = f64(V5TemperatureECE)
	s.ConformalAlpha = f64(0.05)
	s.ConformalAbstainRate = f64(0.024)
	s.DataLabel = "synthetic holdout (v5)"
	md, err := RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"| AUC (synthetic evaluation) | 0.97462 |", // not rounded to 0.975
		"Calibration ECE after temperature scaling (synthetic evaluation) | 0.00201 |",
		"Conformal abstention alpha (synthetic evaluation) | 0.050 |",
		"Conformal abstention rate at that alpha (synthetic evaluation) | 2.4% |",
		"expected calibration error (ECE) was 0.00201 on the synthetic evaluation",
		"does not make a score a probability on a live target",
		"ambiguous candidates are deferred rather than auto-cleared",
		"deferred candidates are still tested",
		"drift breaks it",
		"**The model did not confirm any finding in this report**",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown ML section missing %q\n%s", want, md)
		}
	}
	// HTML twin carries the same numbers (it previously
	// omitted the ML section entirely).
	r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack()}, MLRanking: &s})
	if err != nil {
		t.Fatal(err)
	}
	html := HTML(r)
	for _, want := range []string{
		"Candidate ranking (ML, test-order only)",
		"0.97462", "0.00201", "temperature scaling",
		"The model did not confirm any finding in this report",
		"synthetic holdout (v5)",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html ML section missing %q", want)
		}
	}
	if !strings.Contains(Markdown(r), "0.97462") {
		t.Error("markdown report missing v5 AUC")
	}
}

func TestMLCalibrationValidationRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*MLRankingSummary)
		want   string
	}{
		{"method without ECE", func(s *MLRankingSummary) {
			s.CalibrationMethod = "temperature scaling"
		}, "must be supplied together"},
		{"ECE without method", func(s *MLRankingSummary) {
			s.CalibrationECE = f64(0.00201)
		}, "must be supplied together"},
		{"ECE above 1", func(s *MLRankingSummary) {
			s.CalibrationMethod, s.CalibrationECE = "temperature scaling", f64(1.5)
		}, "calibration ECE"},
		{"ECE NaN", func(s *MLRankingSummary) {
			s.CalibrationMethod, s.CalibrationECE = "temperature scaling", f64(math.NaN())
		}, "must be finite"},
		{"abstain without alpha", func(s *MLRankingSummary) {
			s.ConformalAbstainRate = f64(0.02)
		}, "requires the conformal alpha"},
		{"alpha zero", func(s *MLRankingSummary) { s.ConformalAlpha = f64(0) }, "conformal alpha"},
		{"alpha one", func(s *MLRankingSummary) { s.ConformalAlpha = f64(1) }, "conformal alpha"},
		{"abstain above 1", func(s *MLRankingSummary) {
			s.ConformalAlpha, s.ConformalAbstainRate = f64(0.05), f64(1.2)
		}, "abstain rate"},
		{"method claims ML confirmed", func(s *MLRankingSummary) {
			s.CalibrationMethod, s.CalibrationECE = "model confirmed scaling", f64(0.01)
		}, "claims ML confirmed"},
	}
	for _, c := range cases {
		s := validMLSummary()
		c.mutate(&s)
		if md, err := RenderMLRankingSection(&s); err == nil ||
			!strings.Contains(err.Error(), c.want) || md != "" {
			t.Errorf("%s: md=%q err=%v, want substring %q", c.name, md, err, c.want)
		}
	}
}

func TestFormatMetricKeepsPrecision(t *testing.T) {
	for v, want := range map[float64]string{
		0.97462: "0.97462", 0.00201: "0.00201", 0.976: "0.976",
		1: "1.000", 0.05: "0.050", 0: "0.000", 0.5: "0.500",
	} {
		if got := formatMetric(v); got != want {
			t.Errorf("formatMetric(%v)=%s want %s", v, got, want)
		}
	}
}

func TestHTMLMLInvalidSummaryOmittedExplicitly(t *testing.T) {
	s := validMLSummary()
	s.DataLabel = "live field data" // bypasses Build validation
	r := Report{Title: "T", MLRanking: &s,
		BySeverity: map[string]int{}, ByClass: map[string]int{}}
	html := HTML(r)
	if !strings.Contains(html, "ML ranking summary omitted: it failed validation") ||
		strings.Contains(html, "0.976") {
		t.Fatalf("invalid ML summary not omitted explicitly:\n%s", html)
	}
}

func TestExecutiveAndCalibrationEscapeOperatorText(t *testing.T) {
	p := bolaPack()
	p.Finding.Title = "BOLA: bob accessed alice's private object <script>alert(1)</script>"
	s := validMLSummary()
	s.CalibrationMethod = "temperature <script>alert(2)</script> scaling"
	s.CalibrationECE = f64(V5TemperatureECE)
	r, err := Build(Input{Packs: []proofcontract.Pack{p}, MLRanking: &s})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		if strings.Contains(out, "<script>alert") {
			t.Errorf("%s leaked unescaped script", name)
		}
	}
}
