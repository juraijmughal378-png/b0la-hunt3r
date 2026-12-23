package autorizeimport

// Undefined-metric hardening (2026-12-22, wave7C):
// positive claims that are all wrong must score
// F1 = 0 even when recall itself is undefined
// (one-sided all-safe truth, or a safe-only class).
// Precision is exactly 0 there, and the count form
// 2TP/(2TP+FP+FN) is 0 with a non-zero denominator;
// reporting F1 as n/a would let the worst possible
// precision hide behind an undefined recall, against
// the rule stated on Metrics. The narrow converse
// stays undefined: no positive claims at all means
// precision (and therefore F1) is genuinely n/a.

import (
	"encoding/json"
	"strings"
	"testing"
)

// All-safe truth, one false positive: precision 0,
// recall/decided-recall undefined (no vulnerable
// cases), F1 exactly 0 — in the struct, in JSON
// (numeric 0, distinct from recall's null), and in
// Markdown (0.000 next to recall's n/a).
func TestScoreWave7CAllSafeFalsePositiveF1Zero(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("s1", Positive, "s2", Negative),
		[]GroundTruth{{CaseID: "s1"}, {CaseID: "s2"}})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.FP != 1 || s.TN != 1 || s.TP != 0 || s.Vulnerable != 0 {
		t.Errorf("confusion = %+v", s.Confusion)
	}
	approx(t, "precision", s.Precision, 0)
	if s.Recall != nil || s.DecidedRecall != nil {
		t.Errorf("recall/decided-recall must stay undefined: %+v", s.Metrics)
	}
	approx(t, "F1", s.F1, 0)
	approx(t, "specificity", s.Specificity, 0.5)

	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if string(decoded["f1"]) != "0" || string(decoded["precision"]) != "0" {
		t.Errorf("f1/precision = %s/%s, want numeric 0: %s",
			decoded["f1"], decoded["precision"], raw)
	}
	if string(decoded["recall"]) != "null" {
		t.Errorf("recall = %s, want null: %s", decoded["recall"], raw)
	}
	md := s.Markdown()
	if !strings.Contains(md, "| F1 | 0.000 |") ||
		!strings.Contains(md, "| Recall | n/a (undefined") {
		t.Errorf("markdown must show F1 0.000 with recall n/a:\n%s", md)
	}
}

// The same rule per class: a safe-only class whose
// only claim is a false positive (soft-200 shape)
// gets class F1 = 0 with class recall undefined,
// while a found vulnerable class keeps F1 = 1.
func TestScoreWave7CSafeOnlyClassFalsePositiveF1Zero(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("s1", Positive, "v1", Positive),
		[]GroundTruth{
			{CaseID: "s1", Class: "soft-200"},
			{CaseID: "v1", Vulnerable: true, Class: "read-bola"},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	byClass := map[string]ClassScore{}
	for _, cs := range s.ByClass {
		byClass[cs.Class] = cs
	}
	soft, ok := byClass["soft-200"]
	if !ok {
		t.Fatalf("no soft-200 class: %+v", s.ByClass)
	}
	approx(t, "soft-200 precision", soft.Precision, 0)
	if soft.Recall != nil {
		t.Errorf("soft-200 recall = %v, want undefined", *soft.Recall)
	}
	approx(t, "soft-200 F1", soft.F1, 0)
	read, ok := byClass["read-bola"]
	if !ok {
		t.Fatalf("no read-bola class: %+v", s.ByClass)
	}
	approx(t, "read-bola F1", read.F1, 1)
}

// Narrow converse pin: no positive claims at all
// keeps precision and F1 undefined even though
// recall is a real 0 — the fix must not turn every
// degenerate run into F1 = 0.
func TestScoreWave7CNoPositiveClaimsF1StaysUndefined(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("v1", Negative, "s1", Negative),
		[]GroundTruth{{CaseID: "v1", Vulnerable: true}, {CaseID: "s1"}})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	approx(t, "recall", s.Recall, 0)
	if s.Precision != nil || s.F1 != nil {
		t.Errorf("precision/F1 must stay undefined with no positive claims: %+v", s.Metrics)
	}
}
