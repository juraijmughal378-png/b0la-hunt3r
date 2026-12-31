package autorizeimport

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Lane N continuation 2026-12-31 (wave 4 overall).
//
// Secret labels in hand-built scores: ScoreVerdicts
// refuses secret-shaped case IDs/classes, but a
// hand-built BenchmarkScore printed them verbatim in
// Markdown (missing/extra ID lists, per-class rows)
// and serialised them in JSON beside the honesty
// labels. Markdown must redact; JSON must refuse.
func TestLaneN2SecretLabelsHandBuilt20261231(t *testing.T) {
	secret := "ghp_" + "plantedsecretvalue"
	s := BenchmarkScore{Extra: 1,
		MissingIDs: []string{secret}, ExtraIDs: []string{secret},
		ByClass:              []ClassScore{{Class: secret}},
		UncertainSensitivity: []UncertainSensitivity{{Treatment: secret}}}
	s.Missing = 1
	if md := s.Markdown(); strings.Contains(md, secret) {
		t.Errorf("secret label rendered in Markdown:\n%s", md)
	}
	if _, err := json.Marshal(s); err == nil {
		t.Error("secret-labelled score marshalled")
	}
	// Each surface alone must also refuse in JSON.
	for name, bad := range map[string]BenchmarkScore{
		"missing id": {MissingIDs: []string{secret}},
		"extra id":   {Extra: 1, ExtraIDs: []string{secret}},
		"class":      {ByClass: []ClassScore{{Class: secret}}},
		"treatment":  {UncertainSensitivity: []UncertainSensitivity{{Treatment: secret}}},
	} {
		if _, err := json.Marshal(bad); err == nil {
			t.Errorf("%s: secret label marshalled", name)
		}
	}
	// Positive control: a scored result renders its
	// missing ID and marshals; NoClass stays legal.
	sc, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "c1", Label: Positive}}},
		[]GroundTruth{{CaseID: "c1", Vulnerable: true, Class: "read-bola"},
			{CaseID: "c2", Vulnerable: false}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sc.Markdown(), "c2") ||
		!strings.Contains(sc.Markdown(), NoClass) {
		t.Errorf("control Markdown changed:\n%s", sc.Markdown())
	}
	if _, err := json.Marshal(sc); err != nil {
		t.Errorf("control score no longer marshals: %v", err)
	}
}

// Overflow: ByClass was the one unbounded list in a
// hand-built score — 10001+ class rows serialised
// and rendered, though ScoreVerdicts can produce at
// most MaxGroundTruth classes. Sensitivity rows
// likewise: only three treatments exist.
func TestLaneN2ByClassAndSensitivityCaps20261231(t *testing.T) {
	s := BenchmarkScore{}
	for i := 0; i <= MaxGroundTruth; i++ {
		s.ByClass = append(s.ByClass,
			ClassScore{Class: fmt.Sprintf("class-%d", i)})
	}
	if _, err := json.Marshal(s); err == nil {
		t.Error("over-cap ByClass marshalled")
	}
	if n := strings.Count(s.Markdown(), "| class-"); n > MaxGroundTruth {
		t.Errorf("Markdown printed %d class rows, want <= %d", n, MaxGroundTruth)
	}
	s = BenchmarkScore{}
	for i := 0; i < 64; i++ {
		s.UncertainSensitivity = append(s.UncertainSensitivity,
			UncertainSensitivity{Treatment: fmt.Sprintf("treatment-%d", i)})
	}
	if _, err := json.Marshal(s); err == nil {
		t.Error("over-cap sensitivity rows marshalled")
	}
	// Control: the three real treatments marshal.
	sc, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "c1", Label: Positive}}},
		[]GroundTruth{{CaseID: "c1", Vulnerable: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(sc); err != nil {
		t.Errorf("control sensitivity refused: %v", err)
	}
}

// Wave 2 ratio recount: Markdown printed the stated
// Missing/Extra counts beside ID lists of a
// different length (Missing 5, one ID listed).
// When the list is present it is the count a reader
// can verify; scored results always agree already.
func TestLaneN2MarkdownIDCountRecount20261231(t *testing.T) {
	s := BenchmarkScore{Extra: 5, ExtraIDs: []string{"extra-1"},
		MissingIDs: []string{"missing-1"}}
	s.Missing = 5
	md := s.Markdown()
	if strings.Contains(md, "Missing: 5") ||
		strings.Contains(md, "excluded): 5") ||
		strings.Contains(md, "| Missing | 5 |") ||
		strings.Contains(md, "| Extra | 5 |") {
		t.Errorf("stated ID counts contradict listed IDs:\n%s", md)
	}
	if !strings.Contains(md, "missing-1") ||
		!strings.Contains(md, "extra-1") {
		t.Errorf("control IDs missing:\n%s", md)
	}
	// Control: counts without lists still print, and
	// a scored result is unchanged.
	s = BenchmarkScore{Extra: 3}
	s.Missing = 2
	if md = s.Markdown(); !strings.Contains(md, "Missing: 2") ||
		!strings.Contains(md, "excluded): 3") {
		t.Errorf("listless counts changed:\n%s", md)
	}
}

// Wave 2 secret labels: the expanded token shapes
// (ya29./JWT) as ground-truth classes refuse, as
// ghp_ classes already did; jwt-none stays legal.
func TestLaneN2SecretClassShapesWave2_20261231(t *testing.T) {
	for _, class := range []string{
		"ya29." + "plantedsecretvalue",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.plantedsecret",
		"xoxs-" + "plantedsecretvalue",
	} {
		_, err := ScoreVerdicts(
			Result{Verdicts: []Verdict{{CaseID: "case-1", Label: Positive}}},
			[]GroundTruth{{CaseID: "case-1", Vulnerable: true, Class: class}})
		if err == nil {
			t.Errorf("class %q accepted, want refusal", class)
		} else if strings.Contains(err.Error(), class) {
			t.Errorf("class %q echoed in error: %v", class, err)
		}
	}
	if _, err := ScoreVerdicts(
		Result{Verdicts: []Verdict{{CaseID: "case-1", Label: Positive}}},
		[]GroundTruth{{CaseID: "case-1", Vulnerable: true, Class: "jwt-none"}}); err != nil {
		t.Errorf("control jwt-none class refused: %v", err)
	}
}

// Wave 3 overflow: each confusion count was capped
// alone, so TP=6000 beside FP=6000 serialised a
// 12000-case score no ground-truth set can hold
// (TP+FP+TN+FN+Uncertain == Matched <= cap).
func TestLaneN2ConfusionSumCap20261231(t *testing.T) {
	s := BenchmarkScore{}
	s.TP, s.FP = 6000, 6000
	if _, err := json.Marshal(s); err == nil {
		t.Error("over-cap confusion sum marshalled")
	}
	s = BenchmarkScore{ByClass: []ClassScore{{Class: "read-bola"}}}
	s.ByClass[0].TP, s.ByClass[0].TN = 6000, 6000
	if _, err := json.Marshal(s); err == nil {
		t.Error("over-cap per-class confusion sum marshalled")
	}
	// Control: partial scores still marshal.
	s = BenchmarkScore{}
	s.TP = 1
	if _, err := json.Marshal(s); err != nil {
		t.Errorf("control partial refused: %v", err)
	}
}
