package autorizeimport

// Scoring edge cases (2026-12-20, module B): perfect
// and one-sided label sets, extra-only verdicts,
// order invariance, per-class uncertain-only buckets,
// and undefined metrics staying JSON null.

import (
	"encoding/json"
	"strings"
	"testing"
)

func verdicts(pairs ...string) Result {
	res := Result{}
	for i := 0; i < len(pairs); i += 2 {
		res.Verdicts = append(res.Verdicts, Verdict{CaseID: pairs[i], Label: pairs[i+1]})
	}
	return res
}

// Perfect run: every defined metric is exactly 1.
func TestScorePerfect(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("v1", Positive, "v2", Positive, "s1", Negative, "s2", Negative),
		[]GroundTruth{
			{CaseID: "v1", Vulnerable: true}, {CaseID: "v2", Vulnerable: true},
			{CaseID: "s1", Vulnerable: false}, {CaseID: "s2", Vulnerable: false},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	for name, m := range map[string]*float64{
		"precision": s.Precision, "recall": s.Recall,
		"decided recall": s.DecidedRecall, "F1": s.F1,
		"specificity": s.Specificity, "accuracy decided": s.AccuracyDecided,
		"coverage": s.Coverage,
	} {
		approx(t, name, m, 1)
	}
	approx(t, "uncertain rate", s.UncertainRate, 0)
	if s.Extra != 0 || len(s.MissingIDs) != 0 {
		t.Errorf("extra/missing = %d/%v, want none", s.Extra, s.MissingIDs)
	}
}

// One-sided truth, all safe and all correctly
// enforced: recall/F1/precision are undefined (no
// vulnerable cases, no positive claims) — never
// reported as 1 or 0 to flatter the run.
func TestScoreAllSafeAllEnforced(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("s1", Negative, "s2", Negative),
		[]GroundTruth{{CaseID: "s1"}, {CaseID: "s2"}})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.TN != 2 {
		t.Errorf("confusion=%+v", s.Confusion)
	}
	if s.Precision != nil || s.Recall != nil || s.DecidedRecall != nil || s.F1 != nil {
		t.Errorf("precision/recall/F1 must be undefined: %+v", s.Metrics)
	}
	approx(t, "specificity", s.Specificity, 1)
	approx(t, "accuracy decided", s.AccuracyDecided, 1)
	approx(t, "coverage", s.Coverage, 1)
}

// One-sided truth, all vulnerable and all found:
// specificity undefined, the rest exactly 1.
func TestScoreAllVulnerableAllFound(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("v1", Positive, "v2", Positive),
		[]GroundTruth{{CaseID: "v1", Vulnerable: true}, {CaseID: "v2", Vulnerable: true}})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.Specificity != nil {
		t.Errorf("specificity=%v, want undefined (no safe cases)", *s.Specificity)
	}
	approx(t, "precision", s.Precision, 1)
	approx(t, "recall", s.Recall, 1)
	approx(t, "F1", s.F1, 1)
}

// Extra-only verdicts: nothing matched, coverage and
// recall exactly 0, uncertain rate undefined, and
// the extras never enter the confusion counts even
// though they claim bypasses.
func TestScoreExtraOnlyVerdicts(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("x1", Positive, "x2", Positive),
		[]GroundTruth{{CaseID: "v1", Vulnerable: true}, {CaseID: "s1"}})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.TP != 0 || s.FP != 0 || s.Matched != 0 || s.Missing != 2 || s.Extra != 2 {
		t.Errorf("confusion=%+v extra=%d", s.Confusion, s.Extra)
	}
	if s.Precision != nil || s.UncertainRate != nil || s.AccuracyDecided != nil {
		t.Errorf("precision/uncertain/accuracy must be undefined: %+v", s.Metrics)
	}
	approx(t, "recall", s.Recall, 0)
	approx(t, "coverage", s.Coverage, 0)
	if strings.Join(s.ExtraIDs, ",") != "x1,x2" {
		t.Errorf("extra IDs=%v", s.ExtraIDs)
	}
}

// Input order changes nothing: shuffled verdicts and
// shuffled truth produce the identical score and
// byte-identical Markdown.
func TestScoreOrderInvariant(t *testing.T) {
	truth := []GroundTruth{
		{CaseID: "v1", Vulnerable: true, Class: "read"},
		{CaseID: "v2", Vulnerable: true, Class: "write"},
		{CaseID: "s1", Class: "read"},
		{CaseID: "s2", Class: "soft-200"},
		{CaseID: "s3", Class: "read"},
	}
	res := verdicts("v1", Positive, "v2", Indeterminate, "s1", Negative, "s2", Positive, "x1", Positive)
	first, err := ScoreVerdicts(res, truth)
	if err != nil {
		t.Fatal(err)
	}
	shuffledTruth := []GroundTruth{truth[3], truth[0], truth[4], truth[1], truth[2]}
	shuffledRes := verdicts("x1", Positive, "s2", Positive, "v2", Indeterminate, "s1", Negative, "v1", Positive)
	second, err := ScoreVerdicts(shuffledRes, shuffledTruth)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, first)
	checkInvariants(t, second)
	if first.Confusion != second.Confusion || first.Extra != second.Extra {
		t.Errorf("confusion differs by order: %+v vs %+v", first.Confusion, second.Confusion)
	}
	if first.Markdown() != second.Markdown() {
		t.Errorf("markdown differs by order:\n%s\nvs\n%s", first.Markdown(), second.Markdown())
	}
}

// A class whose only verdict is uncertain: precision
// undefined, recall exactly 0 (found nothing), and
// the uncertain verdict is not an FP in its class.
func TestScoreClassUncertainOnly(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("v1", Indeterminate, "s1", Negative),
		[]GroundTruth{
			{CaseID: "v1", Vulnerable: true, Class: "delete"},
			{CaseID: "s1", Class: "read"},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	var del *ClassScore
	for i := range s.ByClass {
		if s.ByClass[i].Class == "delete" {
			del = &s.ByClass[i]
		}
	}
	if del == nil {
		t.Fatalf("no delete class: %+v", s.ByClass)
	}
	if del.UncertainVulnerable != 1 || del.FP != 0 || del.FN != 0 || del.TP != 0 {
		t.Errorf("delete class=%+v", del.Confusion)
	}
	if del.Precision != nil || del.F1 != nil {
		t.Errorf("delete precision/F1 must be undefined: %+v", del.Metrics)
	}
	approx(t, "delete recall", del.Recall, 0)
	approx(t, "delete uncertain rate", del.UncertainRate, 1)
}

// Undefined metrics marshal as JSON null with the key
// present, so a downstream reader cannot mistake an
// absent metric for 0.
func TestScoreUndefinedMetricsJSONNull(t *testing.T) {
	s, err := ScoreVerdicts(Result{}, []GroundTruth{{CaseID: "v1", Vulnerable: true}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"precision", "decided_recall", "f1", "specificity", "accuracy_decided", "uncertain_rate"} {
		v, ok := decoded[key]
		if !ok {
			t.Errorf("metric %q absent from JSON: %s", key, raw)
		} else if string(v) != "null" {
			t.Errorf("metric %q=%s, want null", key, v)
		}
	}
	// Defined-but-zero stays numeric 0, distinct from null.
	if string(decoded["recall"]) != "0" || string(decoded["coverage"]) != "0" {
		t.Errorf("recall/coverage=%s/%s, want numeric 0", decoded["recall"], decoded["coverage"])
	}
}

// Scoring must not mutate its inputs: verdict and
// truth slices keep their order and content.
func TestScoreDoesNotMutateInputs(t *testing.T) {
	res := verdicts("s1", Negative, "v1", Positive)
	truth := []GroundTruth{{CaseID: "v1", Vulnerable: true}, {CaseID: "s1"}}
	if _, err := ScoreVerdicts(res, truth); err != nil {
		t.Fatal(err)
	}
	if res.Verdicts[0].CaseID != "s1" || truth[0].CaseID != "v1" {
		t.Errorf("inputs mutated: %+v %+v", res.Verdicts, truth)
	}
}
