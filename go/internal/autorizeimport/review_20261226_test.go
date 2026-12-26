package autorizeimport

// Adversarial review 2026-12-26 (wave 4): benchmark
// scoring honesty. Offline label scoring only; no
// Autorize was run and none is claimed.

import (
	"errors"
	"strings"
	"testing"
)

// A homoglyph field name must not dodge the checks
// the plain spelling trips: "tоken" (Cyrillic о) is
// a credential column, and a second verdict column
// spelled "vеrdict" (Cyrillic е) is a duplicate
// verdict, not a droppable extra that lets the
// first column's label win silently.
func TestReview20261226HomoglyphFieldNames(t *testing.T) {
	if _, err := Parse(strings.NewReader(
		"case_id,verdict,tоken\nc1,Bypassed!,x\n")); !errors.Is(err, ErrCredentialField) {
		t.Errorf("homoglyph credential column: err=%v", err)
	}
	if _, err := Parse(strings.NewReader(
		"case_id,verdict,vеrdict\nc1,Bypassed!,Is enforced??\n")); err == nil {
		t.Error("homoglyph second verdict column dropped silently")
	}
	if _, err := Parse(strings.NewReader(
		`[{"case_id":"c1","verdict":"Bypassed!","vеrdict":"Is enforced??"}]`)); err == nil {
		t.Error("homoglyph duplicate verdict key dropped silently")
	}
	if _, err := Parse(strings.NewReader(
		`[{"case_id":"c1","verdict":"Bypassed!","tоken":"x"}]`)); !errors.Is(err, ErrCredentialField) {
		t.Errorf("homoglyph credential key: err=%v", err)
	}
	// The plain export still imports.
	res, err := Parse(strings.NewReader("case_id,verdict\nc1,Bypassed!\n"))
	if err != nil || res.Map()["c1"] != Positive {
		t.Errorf("plain export refused: err=%v map=%v", err, res.Map())
	}
	// A homoglyph verdict LABEL still refuses: folding
	// field names must not upgrade a disguised label.
	if _, _, err := NormaliseVerdict("Bypаssed!"); err == nil {
		t.Error("homoglyph verdict label upgraded to positive")
	}
}

// IDs and classes differing only by separator are
// one label to the JSON-map importer (already
// refused there); ground truth, verdict sets and
// the CSV/row paths must refuse them too, or a
// sealed set is ambiguous in one shape and
// unscorable in another.
func TestReview20261226SeparatorFoldIDsAndClasses(t *testing.T) {
	if _, err := ScoreVerdicts(Result{}, []GroundTruth{
		{CaseID: "case-1", Vulnerable: true},
		{CaseID: "case_1", Vulnerable: false},
	}); err == nil {
		t.Error("separator-fold ground-truth IDs scored")
	}
	if _, err := ScoreVerdicts(Result{Verdicts: []Verdict{
		{CaseID: "case-1", Label: Positive},
		{CaseID: "case.1", Label: Negative},
	}}, []GroundTruth{{CaseID: "case-1", Vulnerable: true}}); err == nil {
		t.Error("separator-fold verdict IDs scored")
	}
	if _, err := Parse(strings.NewReader(
		"case_id,verdict\ncase-1,Bypassed!\ncase_1,Is enforced!\n")); err == nil {
		t.Error("separator-fold CSV verdict IDs imported")
	}
	if _, err := ScoreVerdicts(Result{}, []GroundTruth{
		{CaseID: "a", Vulnerable: true, Class: "read-bola"},
		{CaseID: "b", Vulnerable: false, Class: "read_bola"},
	}); err == nil {
		t.Error("separator-fold classes scored as two strata")
	}
	// Hand-built rows poison both spellings in Map.
	m := Result{Verdicts: []Verdict{
		{CaseID: "case-1", Label: Positive},
		{CaseID: "case_1", Label: Negative},
	}}.Map()
	if m["case-1"] != "" || m["case_1"] != "" {
		t.Errorf("separator-fold rows not poisoned: %v", m)
	}
}

// Positive control: a plain scored set is unchanged,
// uncertain still its own bucket.
func TestReview20261226SampleScoreUnchanged(t *testing.T) {
	sc, err := ScoreVerdicts(Result{Verdicts: []Verdict{
		{CaseID: "c1", Label: Positive},
		{CaseID: "c2", Label: Negative},
		{CaseID: "c3", Label: Indeterminate},
	}}, []GroundTruth{
		{CaseID: "c1", Vulnerable: true, Class: "read"},
		{CaseID: "c2", Vulnerable: false, Class: "read"},
		{CaseID: "c3", Vulnerable: true, Class: "read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.TP != 1 || sc.TN != 1 || sc.FP != 0 || sc.FN != 0 ||
		sc.Uncertain != 1 || sc.UncertainVulnerable != 1 ||
		sc.Matched != 3 || sc.Total != 3 || sc.Extra != 0 {
		t.Fatalf("sample confusion changed: %+v", sc.Confusion)
	}
	if sc.Precision == nil || *sc.Precision != 1 ||
		sc.Recall == nil || *sc.Recall != 0.5 ||
		sc.Coverage == nil || *sc.Coverage != 1 {
		t.Fatalf("sample ratios changed: %+v", sc.Metrics)
	}
}
