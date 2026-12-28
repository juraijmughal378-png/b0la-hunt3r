package verdictbench

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

// Hardening wave 28 (2026-12-17). Corpus cases and pinned
// metrics are untouched; these tests cover the harness
// around them.

func wave28Case(id string, vulnerable bool) Case {
	return hardeningCase(id, vulnerable,
		similarity.Response{Status: 200, Body: "alpha bravo charlie delta"},
		similarity.Response{Status: 403, Body: "forbidden"})
}

// Bidi and zero-width format characters in a case ID can
// visually forge or reorder report text even though they
// are not ASCII controls; Run rejects them and Text folds
// them in a hand-built report.
func TestWave28FormatCharCaseIDsRejectedAndFolded(t *testing.T) {
	for _, id := range []string{"case\u202eevil", "case\u200bzero", "\ufeffcase", "case\u2066x"} {
		if _, err := Run([]Case{wave28Case(id, false)},
			similarity.DefaultConfig(), 1, nil); err == nil {
			t.Errorf("case ID %q accepted", id)
		}
	}
	r := Report{CorpusSize: 1, Iterations: 1, Cases: []CaseResult{
		{ID: "evil\u202eforged", OracleRule: "rule\u200bhidden"},
	}}
	text := r.Text()
	if strings.ContainsAny(text, "\u202e\u200b") {
		t.Fatalf("Text carries format characters:\n%q", text)
	}
}

// A hand-built Report with impossible figures must not
// render negative counts, negative timing or NaN/Inf
// metrics.
func TestWave28TextClampsImpossibleReport(t *testing.T) {
	nan, inf := math.NaN(), math.Inf(1)
	r := Report{
		CorpusSize: -5, VulnerableCount: 99, Iterations: -2,
		Similarity:        Metrics{TruePositives: -1, Precision: &nan, Recall: &inf, F1: &nan, FlagsPerTP: &inf},
		Oracle:            Metrics{FalsePositives: -3, Indeterminate: -1},
		SimilarityElapsed: -time.Second, OracleElapsed: -time.Second,
	}
	text := r.Text()
	for _, bad := range []string{"NaN", "Inf", "-5", "-1", "-3", "-2", "1000.000"} {
		if strings.Contains(text, bad) {
			t.Errorf("Text contains %q:\n%s", bad, text)
		}
	}
}

// Every treatment scores every outcome combination with
// bounded metrics: counts never negative, defined ratios
// within [0,1] (flags/TP at least 1 when defined).
func TestWave28ScoreTreatmentsBounded(t *testing.T) {
	var outcomes []outcome
	for _, vulnerable := range []bool{true, false} {
		for _, class := range []outcomeClass{classPositive, classNegative, classIndeterminate} {
			outcomes = append(outcomes, outcome{vulnerable, class})
		}
	}
	for _, treat := range []treatment{
		treatIndeterminateAsFlag, treatIndeterminateSeparate,
		treatIndeterminateExcluded, treatIndeterminateAsNegative,
	} {
		m := score(outcomes, treat)
		if m.TruePositives < 0 || m.FalsePositives < 0 ||
			m.FalseNegatives < 0 || m.TrueNegatives < 0 || m.Indeterminate != 2 {
			t.Errorf("treatment %d metrics = %+v", treat, m)
		}
		for _, v := range []*float64{m.Precision, m.Recall, m.F1} {
			if v != nil && (*v < 0 || *v > 1 || math.IsNaN(*v)) {
				t.Errorf("treatment %d ratio out of bounds: %v", treat, *v)
			}
		}
		if m.FlagsPerTP != nil && *m.FlagsPerTP < 1 {
			t.Errorf("treatment %d flags/TP = %v", treat, *m.FlagsPerTP)
		}
		scored := m.TruePositives + m.FalsePositives + m.FalseNegatives + m.TrueNegatives
		if treat == treatIndeterminateExcluded && scored != 4 {
			t.Errorf("excluded treatment scored %d, want 4", scored)
		}
		if treat == treatIndeterminateAsFlag && scored != 6 {
			t.Errorf("flag treatment scored %d, want 6", scored)
		}
	}
	if m := score(nil, treatIndeterminateAsFlag); m.Precision != nil ||
		m.Recall != nil || m.F1 != nil || m.FlagsPerTP != nil {
		t.Errorf("empty score defines ratios: %+v", m)
	}
}

// Run leaves cases untouched, is deterministic under a fake
// clock, keeps body/note/shape secrets out of Text, and
// treats case IDs differing only by case as distinct.
func TestWave28RunDeterministicNoLeaks(t *testing.T) {
	cases := []Case{wave28Case("Case-A", true), wave28Case("case-a", false)}
	cases[0].Note = "FAKESECRET28"
	cases[0].Shape = "FAKESECRET28"
	cases[0].Cross.Body += " FAKESECRET28"
	cases[0].Oracle.Replay.Exchange.ResponseBody = cases[0].Cross.Body
	before := append([]Case(nil), cases...)
	tick := func() func() time.Time {
		times := []time.Time{time.Unix(100, 0), time.Unix(100, 0).Add(4 * time.Millisecond),
			time.Unix(200, 0), time.Unix(200, 0).Add(6 * time.Millisecond)}
		i := 0
		return func() time.Time { v := times[i]; i++; return v }
	}
	first, err := Run(cases, similarity.DefaultConfig(), 3, tick())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Run(cases, similarity.DefaultConfig(), 3, tick())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatal("identical runs differ")
	}
	if first.SimilarityElapsed != 4*time.Millisecond ||
		first.OracleElapsed != 6*time.Millisecond {
		t.Fatalf("elapsed = %v / %v", first.SimilarityElapsed, first.OracleElapsed)
	}
	if !reflect.DeepEqual(cases, before) {
		t.Fatal("Run mutated its cases")
	}
	if strings.Contains(first.Text(), "FAKESECRET28") {
		t.Fatalf("Text leaks case content:\n%s", first.Text())
	}
	if len(first.Sensitivity) != 4 {
		t.Fatalf("sensitivity rows = %d, want 4", len(first.Sensitivity))
	}
}

// Run boundaries and Text stability for equal case IDs in a
// hand-built report (stable order, no map/sort drift).
func TestWave28RunBoundariesAndStableText(t *testing.T) {
	for _, iterations := range []int{0, -1, MaxIterations + 1} {
		if _, err := Run([]Case{wave28Case("c1", false)},
			similarity.DefaultConfig(), iterations, nil); err == nil {
			t.Errorf("iterations %d accepted", iterations)
		}
	}
	if _, err := Run(nil, similarity.DefaultConfig(), 1, nil); err == nil {
		t.Error("nil cases accepted")
	}
	if _, err := Run([]Case{wave28Case("c1", false)},
		similarity.Config{}, 1, nil); err == nil {
		t.Error("zero similarity config accepted")
	}
	dup := []Case{wave28Case("same", false), wave28Case("same", true)}
	if _, err := Run(dup, similarity.DefaultConfig(), 1, nil); err == nil {
		t.Error("duplicate case IDs accepted")
	}
	r := Report{CorpusSize: 3, Iterations: 1, Cases: []CaseResult{
		{ID: "same", OracleRule: "first"},
		{ID: "aaa", OracleRule: "middle"},
		{ID: "same", OracleRule: "second"},
	}}
	text := r.Text()
	if strings.Index(text, "first") > strings.Index(text, "second") {
		t.Fatalf("equal-ID order not stable:\n%s", text)
	}
	for i := 0; i < 20; i++ {
		if r.Text() != text {
			t.Fatal("Text not deterministic")
		}
	}
}
