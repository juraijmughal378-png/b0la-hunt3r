package autorizeimport

// Uncertain-bucket edge cases (2026-12-22, wave 1B):
// an all-uncertain run, uncertain extras, uncertain
// safe-only classes, and the verdict spellings that
// must land in (or stay out of) the indeterminate
// bucket. Uncertain is neither correct nor an FP —
// these pins keep a degenerate run from flattering
// itself through undefined metrics.

import (
	"errors"
	"strings"
	"testing"
)

// Every verdict uncertain: nothing decided, so
// precision/decided-recall/specificity/accuracy/F1
// are undefined, recall is exactly 0 (found nothing),
// uncertain rate and coverage are exactly 1.
func TestScoreAllUncertain(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("v1", Indeterminate, "v2", Indeterminate, "s1", Indeterminate),
		[]GroundTruth{
			{CaseID: "v1", Vulnerable: true, Class: "read"},
			{CaseID: "v2", Vulnerable: true, Class: "read"},
			{CaseID: "s1", Class: "soft-200"},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.Uncertain != 3 || s.UncertainVulnerable != 2 || s.UncertainSafe != 1 ||
		s.TP+s.FP+s.TN+s.FN != 0 || s.Matched != 3 || s.Missing != 0 {
		t.Errorf("confusion = %+v", s.Confusion)
	}
	if s.Precision != nil || s.DecidedRecall != nil || s.Specificity != nil ||
		s.AccuracyDecided != nil || s.F1 != nil {
		t.Errorf("decided metrics must be undefined: %+v", s.Metrics)
	}
	approx(t, "recall", s.Recall, 0)
	approx(t, "uncertain rate", s.UncertainRate, 1)
	approx(t, "coverage", s.Coverage, 1)
	md := s.Markdown()
	for _, want := range []string{"neither correct nor a false positive", "n/a (undefined"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	// Per-class buckets follow the same rule.
	for _, cs := range s.ByClass {
		if cs.Uncertain != cs.Total || cs.FP != 0 || cs.FN != 0 {
			t.Errorf("class %s = %+v", cs.Class, cs.Confusion)
		}
	}
}

// An uncertain verdict for a case with no ground truth
// is Extra, not Uncertain: it must not inflate the
// uncertain rate or enter any confusion count.
func TestScoreUncertainExtraExcluded(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("v1", Positive, "x1", Indeterminate, "x2", Indeterminate),
		[]GroundTruth{{CaseID: "v1", Vulnerable: true}, {CaseID: "s1"}})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.Uncertain != 0 || s.Extra != 2 || s.Matched != 1 || s.MissingSafe != 1 {
		t.Errorf("confusion = %+v extra=%d", s.Confusion, s.Extra)
	}
	approx(t, "uncertain rate", s.UncertainRate, 0)
	approx(t, "precision", s.Precision, 1)
}

// A safe-only class judged only uncertain: recall and
// F1 undefined (no vulnerable cases), specificity
// undefined (no decided safe verdicts — uncertain is
// not a TN), uncertain rate 1.
func TestScoreClassUncertainSafeOnly(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("s1", Indeterminate, "v1", Positive),
		[]GroundTruth{
			{CaseID: "s1", Class: "shared-data"},
			{CaseID: "v1", Vulnerable: true, Class: "read"},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	var shared *ClassScore
	for i := range s.ByClass {
		if s.ByClass[i].Class == "shared-data" {
			shared = &s.ByClass[i]
		}
	}
	if shared == nil {
		t.Fatalf("no shared-data class: %+v", s.ByClass)
	}
	if shared.UncertainSafe != 1 || shared.TN != 0 || shared.FP != 0 {
		t.Errorf("shared-data = %+v", shared.Confusion)
	}
	if shared.Recall != nil || shared.F1 != nil || shared.Specificity != nil ||
		shared.Precision != nil {
		t.Errorf("shared-data metrics must be undefined: %+v", shared.Metrics)
	}
	approx(t, "shared-data uncertain rate", shared.UncertainRate, 1)
	approx(t, "shared-data coverage", shared.Coverage, 1)
}

// Uncertain spellings: wrapping quotes and the Excel
// apostrophe marker do not change the bucket, hedged
// operator labels are ambiguous (a decision is
// needed), and "unknown"/"n/a" stay unknown — only an
// explicit indeterminate verdict counts.
func TestNormaliseVerdictUncertainSpellings(t *testing.T) {
	for raw, want := range map[string]string{
		`"Is enforced??"`: Indeterminate,
		`'Is enforced??'`: Indeterminate,
		"“Is enforced??”": Indeterminate,
		"'Is enforced??":  Indeterminate, // Excel text marker
		"Is enforced??.":  Indeterminate,
		"uncertain?":      Indeterminate,
		"inconclusive!":   Indeterminate,
		`"Bypassed!"`:     Positive,
		"'Is enforced!":   Negative,
	} {
		label, _, err := NormaliseVerdict(raw)
		if err != nil || label != want {
			t.Errorf("NormaliseVerdict(%q) = %q, %v; want %q", raw, label, err, want)
		}
	}
	for _, raw := range []string{
		"not sure", "cannot tell", "can't tell", "undetermined",
		"needs review", "manual review", "tbd", "pending",
		"borderline", "Is enforced？!", `"Bypassed?"`,
	} {
		if _, _, err := NormaliseVerdict(raw); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("NormaliseVerdict(%q) err = %v, want ErrAmbiguous", raw, err)
		}
	}
	for _, raw := range []string{"unknown", "n/a", `"unknown"`} {
		if _, _, err := NormaliseVerdict(raw); !errors.Is(err, ErrUnknownVerdict) {
			t.Errorf("NormaliseVerdict(%q) err = %v, want ErrUnknownVerdict", raw, err)
		}
	}
}

// An uncertain-only result round-trips through CSV
// rendering and re-import without collapsing, and the
// summary keeps its own bucket.
func TestUncertainOnlyRoundTrip(t *testing.T) {
	res, err := ParseCSV(strings.NewReader(
		"case_id,verdict\ncase-1,Is enforced??\ncase-2,Is Enforced???\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Summary(); got != "2 verdict(s): 0 positive, 0 negative, 2 indeterminate" {
		t.Errorf("summary = %q", got)
	}
	raw, err := res.CSV()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseCSV(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if again.Counts().Indeterminate != 2 || again.Map()["case-1"] != Indeterminate {
		t.Errorf("round trip = %+v", again.Verdicts)
	}
	for id, canon := range res.CanonicalMap() {
		if canon != "Is enforced??" {
			t.Errorf("canonical %s = %q, want Is enforced??", id, canon)
		}
	}
}
