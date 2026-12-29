package verdictbench

import (
	"math"
	"strings"
	"testing"
)

// Lane Y second pass (2026-12-29): Text clamped corpus,
// vulnerable and iteration figures for a hand-built
// Report but printed its Metrics counts raw, so one case
// could render TP 999 beside "cases: 1", and duplicate
// sensitivity rows printed the same line twice.
func TestHandBuiltReportMetricsBoundedByCorpus20261229b(t *testing.T) {
	maxInt := math.MaxInt
	r := Report{
		CorpusSize: 1, VulnerableCount: 1, Iterations: 1,
		Cases:      []CaseResult{{ID: "only", Vulnerable: true}},
		Similarity: Metrics{TruePositives: maxInt, FalsePositives: 999},
		Oracle:     Metrics{TruePositives: 999, Indeterminate: 999},
		Sensitivity: []SensitivityRow{
			{Label: "dup-row", Metrics: Metrics{TruePositives: 999}},
			{Label: "dup-row", Metrics: Metrics{TruePositives: 999}},
		},
	}
	text := r.Text()
	for _, bad := range []string{"999", "9223372036854775807"} {
		if strings.Contains(text, bad) {
			t.Errorf("Text renders impossible count %q:\n%s", bad, text)
		}
	}
	if strings.Count(text, "dup-row:") != 1 {
		t.Errorf("duplicate sensitivity row printed twice:\n%s", text)
	}
	// Control: an in-corpus hand-built report renders its
	// counts unchanged.
	r.Similarity = Metrics{TruePositives: 1}
	r.Oracle = Metrics{TruePositives: 1}
	r.Sensitivity = []SensitivityRow{{Label: "only-row", Metrics: Metrics{TruePositives: 1}}}
	text = r.Text()
	if !strings.Contains(text, "similarity baseline: TP 1") ||
		!strings.Contains(text, "only-row: TP 1") {
		t.Errorf("control counts changed:\n%s", text)
	}
}
