package verdictbench

import (
	"math"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

// Lane N 2026-12-31 wave3.
//
// Overflow: Text clamped iterations to MaxIterations
// but never corpus to MaxCases, so a hand-built
// Report with CorpusSize=MaxInt printed that corpus
// and bounded TP/FP to it — TP+FP then overflowed
// negative in metricsLine and precision/recall
// rendered from wrapped counts.
func TestLaneNTextCorpusOverflow20261231(t *testing.T) {
	half := 0.5
	r := Report{
		CorpusSize: math.MaxInt, VulnerableCount: math.MaxInt,
		Iterations: 1,
		Similarity: Metrics{TruePositives: math.MaxInt,
			FalsePositives: math.MaxInt,
			Precision:      &half, Recall: &half},
	}
	text := r.Text()
	if strings.Contains(text, "9223372036854775807") {
		t.Errorf("MaxInt corpus/counts rendered:\n%s", text)
	}
	if !strings.Contains(text, "cases: 10000") {
		t.Errorf("corpus not clamped to MaxCases:\n%s", text)
	}
	// Positive control: a real-sized report is unchanged.
	r.CorpusSize, r.VulnerableCount = 2, 1
	r.Similarity = Metrics{TruePositives: 1, FalsePositives: 1,
		Precision: &half, Recall: &half}
	if text = r.Text(); !strings.Contains(text, "cases: 2 (1 ground-truth") ||
		!strings.Contains(text, "precision 0.500") {
		t.Errorf("control report changed:\n%s", text)
	}
}

// Ratio recount: metricsLine derived precision from
// TP/FP but only endpoint-checked recall, so recall
// 0.500 printed beside TP 1 / FN 99 (true recall at
// most 1/100 under every treatment), and a stated
// narrow Wilson interval printed beside TP=1/FP=1.
// Recall is bounded above by TP/(TP+FN) and below by
// TP/vulnerable under every treatment this package
// scores; intervals must be the Wilson interval of
// a denominator the counts allow.
func TestLaneNRecallAndWilsonRecount20261231(t *testing.T) {
	half := 0.5
	r := Report{
		CorpusSize: 100, VulnerableCount: 100, Iterations: 1,
		Similarity: Metrics{TruePositives: 1, FalseNegatives: 99,
			Recall: &half},
		Oracle: Metrics{TruePositives: 1, FalsePositives: 1,
			Precision:         &half,
			PrecisionWilson95: &Interval{Low: 0.49, High: 0.51},
			Recall:            &half,
			RecallWilson95:    &Interval{Low: 0.49, High: 0.51}},
	}
	text := r.Text()
	if strings.Contains(text, "similarity baseline: TP 1, FP 0, FN 99, TN 0, indeterminate 0, precision 1.000, recall 0.500") {
		t.Errorf("recall contradicting TP/FN rendered:\n%s", text)
	}
	if strings.Contains(text, "0.490-0.510") {
		t.Errorf("fake narrow Wilson interval rendered:\n%s", text)
	}
	// Positive controls: recall inside its bounds and
	// an exact Wilson interval render unchanged.
	exact := wilson95(1, 2)
	r.Similarity = Metrics{TruePositives: 1, FalsePositives: 1,
		Precision: &half, Recall: &half,
		PrecisionWilson95: exact, RecallWilson95: exact}
	r.Oracle = Metrics{}
	r.CorpusSize, r.VulnerableCount = 2, 2
	text = r.Text()
	if !strings.Contains(text, "recall 0.500") ||
		!strings.Contains(text, "Wilson 95% CI 0.095-0.905") {
		t.Errorf("control recall/Wilson changed:\n%s", text)
	}
}

// Secret labels: a secret-shaped case ID or
// sensitivity label printed verbatim in Text (Run
// only refuses whitespace/control in IDs), so a
// token pasted as a case ID rode into the report.
func TestLaneNSecretLabelRedacted20261231(t *testing.T) {
	secret := "ghp_plantedsecretvalue"
	r := Report{
		CorpusSize: 1, VulnerableCount: 1, Iterations: 1,
		Cases:       []CaseResult{{ID: secret, Vulnerable: true}},
		Sensitivity: []SensitivityRow{{Label: secret}},
	}
	text := r.Text()
	if strings.Contains(text, secret) {
		t.Errorf("secret-shaped label rendered verbatim:\n%s", text)
	}
	// Control: ordinary IDs/labels still print.
	r.Cases[0].ID = "read-bola-1"
	r.Sensitivity[0].Label = "similarity, indeterminate excluded"
	text = r.Text()
	if !strings.Contains(text, "read-bola-1") ||
		!strings.Contains(text, "indeterminate excluded") {
		t.Errorf("control labels missing:\n%s", text)
	}
}

// Wave 2 secret labels: Run accepted a secret-shaped
// case ID and echoed it in duplicate/divergence
// errors. Run must refuse it without echoing, while
// ordinary IDs run unchanged (Text redaction above
// covers hand-built reports).
func TestLaneNRunSecretCaseID20261231(t *testing.T) {
	secret := "ghp_plantedsecretvalue"
	c := wave28Case(secret, false)
	if _, err := Run([]Case{c, c}, similarity.DefaultConfig(), 1, nil); err == nil {
		t.Error("secret-shaped case ID accepted by Run")
	} else if strings.Contains(err.Error(), secret) {
		t.Errorf("secret case ID echoed in error: %v", err)
	}
}

// Wave 3 secret labels: hand-built verdict strings
// printed with only control folding, so a token in
// the similarity/oracle verdict field rode into
// Text beside the redacted ID/rule.
func TestLaneNSecretVerdictString20261231(t *testing.T) {
	secret := "ghp_plantedsecretvalue"
	r := Report{CorpusSize: 1, VulnerableCount: 1, Iterations: 1,
		Cases: []CaseResult{{ID: "case-1", Vulnerable: true,
			Similarity:    similarity.Result{Verdict: similarity.Verdict(secret)},
			OracleVerdict: "CONFIRMED"}}}
	if text := r.Text(); strings.Contains(text, secret) {
		t.Errorf("secret verdict string rendered:\n%s", text)
	}
	r.Cases[0].Similarity.Verdict = similarity.Bypassed
	if text := r.Text(); !strings.Contains(text, "Bypassed!") {
		t.Errorf("control verdict missing:\n%s", text)
	}
}
