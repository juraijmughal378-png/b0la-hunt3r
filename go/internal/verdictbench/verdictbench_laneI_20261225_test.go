package verdictbench

// Wave 2 lane I (2026-12-25): Wilson 95% CIs
// (protocol §8), F1 at precision 0 with undefined
// recall, unknown verdicts never scored negative,
// and corpus/ID caps. Offline synthetic scoring
// only: real Autorize was not run.

import (
	"math"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

func TestLaneIWilsonAndF1(t *testing.T) {
	for _, tc := range []struct {
		x, n   int
		lo, hi float64
	}{
		{0, 10, 0, 0.277533},
		{10, 10, 0.722467, 1},
		{5, 10, 0.236593, 0.763407},
	} {
		iv := wilson95(tc.x, tc.n)
		if iv == nil || math.Abs(iv.Low-tc.lo) > 1e-6 || math.Abs(iv.High-tc.hi) > 1e-6 {
			t.Errorf("wilson95(%d,%d) = %+v, want [%v %v]", tc.x, tc.n, iv, tc.lo, tc.hi)
		}
	}
	if wilson95(0, 0) != nil {
		t.Error("wilson95 defined for n=0")
	}
	// All-safe corpus, one FP: precision 0, recall
	// undefined, F1 exactly 0 (not n/a), precision CI
	// present, recall CI nil.
	m := score([]outcome{{false, classPositive}}, treatIndeterminateSeparate)
	if m.Precision == nil || *m.Precision != 0 || m.Recall != nil ||
		m.F1 == nil || *m.F1 != 0 {
		t.Errorf("all-safe FP metrics wrong: %+v", m)
	}
	if m.PrecisionWilson95 == nil || m.RecallWilson95 != nil {
		t.Errorf("all-safe FP CIs wrong: %+v", m)
	}
	// Report text carries the CI beside precision/recall.
	r, err := Run(Corpus(), similarity.DefaultConfig(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Text(), "Wilson 95% CI") {
		t.Errorf("Text missing Wilson CI:\n%s", r.Text())
	}
	if r.Similarity.PrecisionWilson95 == nil || r.Oracle.RecallWilson95 == nil {
		t.Errorf("corpus CIs missing: %+v / %+v", r.Similarity, r.Oracle)
	}
}

// A verdict outside the known vocabulary is
// indeterminate, never silently a negative (TN/FN);
// the known decided verdicts keep their classes,
// including confirmed-but-not-reportable.
func TestLaneIUnknownVerdictNotNegative(t *testing.T) {
	if got := similarityClass(similarity.Result{Verdict: "garbage"}); got != classIndeterminate {
		t.Errorf("unknown similarity verdict -> %v, want indeterminate", got)
	}
	if got := similarityClass(similarity.Result{Verdict: similarity.NotBypassed}); got != classNegative {
		t.Errorf("NotBypassed -> %v, want negative", got)
	}
	if got := oracleClass(oracle.Decision{Verdict: "garbage"}); got != classIndeterminate {
		t.Errorf("unknown oracle verdict -> %v, want indeterminate", got)
	}
	if got := oracleClass(oracle.Decision{Verdict: oracle.Confirmed}); got != classNegative {
		t.Errorf("confirmed-not-reportable -> %v, want negative", got)
	}
	if got := oracleClass(oracle.Decision{Verdict: oracle.NotConfirmed}); got != classNegative {
		t.Errorf("NotConfirmed -> %v, want negative", got)
	}
}

// Corpus size, ID length and internal-whitespace
// caps; ordinary unicode and case-differing IDs
// stay legal (wave 28).
func TestLaneIRunCaps(t *testing.T) {
	base := Corpus()[0]
	huge := base
	huge.ID = strings.Repeat("a", MaxCaseIDRunes+1)
	if _, err := Run([]Case{huge}, similarity.DefaultConfig(), 1, nil); err == nil {
		t.Error("over-long case ID accepted")
	}
	spaced := base
	spaced.ID = "case 1"
	if _, err := Run([]Case{spaced}, similarity.DefaultConfig(), 1, nil); err == nil {
		t.Error("internal-whitespace case ID accepted")
	}
	many := make([]Case, MaxCases+1)
	for i := range many {
		many[i] = base
	}
	if _, err := Run(many, similarity.DefaultConfig(), 1, nil); err == nil {
		t.Error("over-cap corpus accepted")
	}
}
