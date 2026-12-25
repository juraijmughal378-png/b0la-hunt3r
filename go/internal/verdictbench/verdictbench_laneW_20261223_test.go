package verdictbench

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

// Lane W (2026-12-23) adversarial review: denominator
// honesty in the printed metrics, undefined metrics, and
// report-forging characters in case IDs/labels.

// Rounding must not manufacture a perfect or zero score:
// precision/recall/F1 of 2499/2500 printed as "1.000"
// beside FP 1, and a defined 0.0004 printed as "0.000".
// Exact endpoints and undefined (n/a) are unchanged.
func TestLaneWMetricsNeverRoundToEndpoints(t *testing.T) {
	nearPerfect := 2499.0 / 2500.0
	nearZero := 1.0 / 2500.0
	exactOne, exactZero := 1.0, 0.0
	r := Report{
		CorpusSize: 2500, VulnerableCount: 2500, Iterations: 1,
		Similarity: Metrics{TruePositives: 2499, FalsePositives: 1,
			Precision: &nearPerfect, Recall: &nearPerfect, F1: &nearPerfect},
		Oracle: Metrics{TruePositives: 1, FalsePositives: 2499,
			Precision: &nearZero, Recall: &exactOne, F1: &exactZero},
	}
	text := r.Text()
	if !strings.Contains(text, "precision <1.000, recall <1.000, F1 <1.000") {
		t.Errorf("near-perfect metrics rounded to perfect:\n%s", text)
	}
	if !strings.Contains(text, "precision >0.000, recall 1.000, F1 0.000") {
		t.Errorf("near-zero/exact metrics misrendered:\n%s", text)
	}
	// Undefined stays n/a, never 0 or 1.
	if got := formatMetric(nil, 0, 1); got != "n/a" {
		t.Errorf("undefined metric = %q, want n/a", got)
	}
}

// A per-case similarity just below the frozen 0.85
// threshold must not print as 0.850 beside
// "Is enforced??", and 0.9996 must not print as
// identical-body 1.000. Exact values keep short form.
func TestLaneWPerCaseSimilarityNeverRoundsToThreshold(t *testing.T) {
	r := Report{CorpusSize: 3, Iterations: 1, Cases: []CaseResult{
		{ID: "a-below", Similarity: similarity.Result{Verdict: similarity.EnforcedUnknown, Similarity: 0.8496}},
		{ID: "b-near-identical", Similarity: similarity.Result{Verdict: similarity.Bypassed, Similarity: 0.9996}},
		{ID: "c-exact", Similarity: similarity.Result{Verdict: similarity.Bypassed, Similarity: 0.85}},
	}}
	text := r.Text()
	for _, want := range []string{"(sim 0.8496)", "(sim 0.9996)", "(sim 0.850)"} {
		if !strings.Contains(text, want) {
			t.Errorf("Text missing %q:\n%s", want, text)
		}
	}
}

// C1 controls (NEL U+0085, CSI U+009B) and the Unicode
// line/paragraph separators forge report lines exactly
// like ASCII controls, but the old r < 0x20 check missed
// them: Run accepted such case IDs and Text emitted them
// raw. They are now rejected in IDs and folded in Text,
// while ordinary unicode IDs stay legal.
func TestLaneWReportForgingCharactersRejectedAndFolded(t *testing.T) {
	for _, id := range []string{
		"case\u0085evil", "case\u009b31m", "case\u2028evil", "case\u2029evil",
	} {
		if _, err := Run([]Case{wave28Case(id, false)},
			similarity.DefaultConfig(), 1, nil); err == nil {
			t.Errorf("case ID %q accepted, want rejection", id)
		}
	}
	if _, err := Run([]Case{wave28Case("cäsé-ü", false)},
		similarity.DefaultConfig(), 1, nil); err != nil {
		t.Fatalf("valid unicode case ID rejected: %v", err)
	}
	r := Report{CorpusSize: 1, Iterations: 1, Cases: []CaseResult{
		{ID: "evil\u2028forged", OracleRule: "rule\u009bhidden"},
	}, Sensitivity: []SensitivityRow{
		{Label: "row\u2029forged"},
	}}
	text := r.Text()
	if strings.ContainsAny(text, "\u0085\u009b\u2028\u2029") {
		t.Fatalf("Text carries report-forging characters:\n%q", text)
	}
}

// Denominator honesty pins: oracle recall counts an
// indeterminate vulnerable case in its denominator (it
// was not found) while the FN column does not absorb it;
// the excluded sensitivity treatment removes it from
// both. Precision is undefined with no flags, recall
// undefined with no vulnerable cases — neither prints
// as 0 or 1 through score().
func TestLaneWScoreDenominatorsAndUndefined(t *testing.T) {
	outcomes := []outcome{
		{vulnerable: true, class: classPositive},
		{vulnerable: true, class: classIndeterminate},
		{vulnerable: false, class: classIndeterminate},
		{vulnerable: false, class: classNegative},
	}
	separate := score(outcomes, treatIndeterminateSeparate)
	if separate.TruePositives != 1 || separate.FalseNegatives != 0 ||
		separate.Indeterminate != 2 {
		t.Fatalf("separate metrics = %+v", separate)
	}
	if separate.Recall == nil || *separate.Recall != 0.5 {
		t.Errorf("separate recall = %v, want 1/2 (indeterminate vulnerable in denominator)",
			separate.Recall)
	}
	if separate.Precision == nil || *separate.Precision != 1 {
		t.Errorf("separate precision = %v, want 1 (indeterminate is not a flag)",
			separate.Precision)
	}
	excluded := score(outcomes, treatIndeterminateExcluded)
	if excluded.Recall == nil || *excluded.Recall != 1 {
		t.Errorf("excluded recall = %v, want 1 (indeterminate removed from denominator)",
			excluded.Recall)
	}

	noFlags := score([]outcome{{vulnerable: true, class: classNegative}},
		treatIndeterminateSeparate)
	if noFlags.Precision != nil || noFlags.F1 != nil || noFlags.FlagsPerTP != nil {
		t.Errorf("no-flag metrics define precision/F1/flags: %+v", noFlags)
	}
	if noFlags.Recall == nil || *noFlags.Recall != 0 {
		t.Errorf("no-flag recall = %v, want defined 0", noFlags.Recall)
	}
	noVulnerable := score([]outcome{{vulnerable: false, class: classPositive}},
		treatIndeterminateSeparate)
	if noVulnerable.Recall != nil {
		t.Errorf("no-vulnerable metrics define recall: %+v", noVulnerable)
	}
	// F1 is exactly 0 here (2026-12-25 alignment with
	// autorizeimport/benchmanifest): every positive
	// claim was wrong, and the worst score must not
	// hide behind recall's n/a.
	if noVulnerable.F1 == nil || *noVulnerable.F1 != 0 {
		t.Errorf("no-vulnerable F1 = %v, want defined 0", noVulnerable.F1)
	}
	if noVulnerable.Precision == nil || *noVulnerable.Precision != 0 {
		t.Errorf("no-vulnerable precision = %v, want defined 0", noVulnerable.Precision)
	}
}
