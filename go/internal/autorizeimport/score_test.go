package autorizeimport

import (
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

func approx(t *testing.T, name string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Errorf("%s = nil, want %v", name, want)
		return
	}
	if math.Abs(*got-want) > 1e-9 {
		t.Errorf("%s = %v, want %v", name, *got, want)
	}
}

func checkInvariants(t *testing.T, s BenchmarkScore) {
	t.Helper()
	c := s.Confusion
	if c.TP+c.FP+c.TN+c.FN+c.Uncertain != c.Matched {
		t.Errorf("decided+uncertain != matched: %+v", c)
	}
	if c.Matched+c.Missing != c.Total || c.Total != c.Vulnerable+c.Safe {
		t.Errorf("matched+missing/total mismatch: %+v", c)
	}
	if c.Uncertain != c.UncertainVulnerable+c.UncertainSafe ||
		c.Missing != c.MissingVulnerable+c.MissingSafe {
		t.Errorf("uncertain/missing split mismatch: %+v", c)
	}
	if s.Extra != len(s.ExtraIDs) || c.Missing != len(s.MissingIDs) {
		t.Errorf("extra/missing IDs mismatch: %+v", s)
	}
	// Per-class buckets must sum back to the overall.
	if len(s.ByClass) > 0 {
		var sum Confusion
		for _, cs := range s.ByClass {
			sum.TP += cs.TP
			sum.FP += cs.FP
			sum.TN += cs.TN
			sum.FN += cs.FN
			sum.Uncertain += cs.Uncertain
			sum.Missing += cs.Missing
			sum.Matched += cs.Matched
			sum.Total += cs.Total
			sum.Vulnerable += cs.Vulnerable
			sum.Safe += cs.Safe
		}
		if sum.TP != c.TP || sum.FP != c.FP || sum.TN != c.TN || sum.FN != c.FN ||
			sum.Uncertain != c.Uncertain || sum.Missing != c.Missing ||
			sum.Matched != c.Matched || sum.Total != c.Total ||
			sum.Vulnerable != c.Vulnerable || sum.Safe != c.Safe {
			t.Errorf("per-class sum %+v != overall %+v", sum, c)
		}
	}
}

// The benchmark-shaped scenario: a real read BOLA
// found, a write BOLA missed, Autorize's two classic
// false positives (soft-200 error page and
// intentionally shared data, both "Bypassed!"),
// uncertain on both sides, missing on both sides,
// and an extra verdict with no ground truth.
func TestScoreVerdictsBenchmarkScenario(t *testing.T) {
	res, err := Parse(strings.NewReader(
		"case_id,verdict\n" +
			"read-1,Bypassed!\n" +
			"write-1,Is enforced!\n" +
			"read-2,Is enforced??\n" +
			"safe-1,Is enforced!\n" +
			"soft200-1,Bypassed!\n" +
			"shared-1,Bypassed!\n" +
			"safe-2,Is enforced??\n" +
			"extra-1,Bypassed!\n"))
	if err != nil {
		t.Fatal(err)
	}
	truth := []GroundTruth{
		{CaseID: "read-1", Vulnerable: true, Class: "read-bola"},
		{CaseID: "write-1", Vulnerable: true, Class: "write-bola"},
		{CaseID: "read-2", Vulnerable: true, Class: "read-bola"},
		{CaseID: "delete-1", Vulnerable: true, Class: "delete-bola"}, // missing
		{CaseID: "safe-1", Vulnerable: false, Class: "defended"},
		{CaseID: "soft200-1", Vulnerable: false, Class: "soft-200"},
		{CaseID: "shared-1", Vulnerable: false, Class: "shared-data"},
		{CaseID: "safe-2", Vulnerable: false, Class: "defended"},
		{CaseID: "safe-3", Vulnerable: false, Class: "defended"}, // missing
	}
	s, err := ScoreVerdicts(res, truth)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	c := s.Confusion
	want := Confusion{
		TP: 1, FP: 2, TN: 1, FN: 1,
		Uncertain: 2, UncertainVulnerable: 1, UncertainSafe: 1,
		Missing: 2, MissingVulnerable: 1, MissingSafe: 1,
		Matched: 7, Total: 9, Vulnerable: 4, Safe: 5,
	}
	if c != want {
		t.Errorf("confusion = %+v, want %+v", c, want)
	}
	if s.Extra != 1 || len(s.ExtraIDs) != 1 || s.ExtraIDs[0] != "extra-1" {
		t.Errorf("extra = %d %v, want [extra-1]", s.Extra, s.ExtraIDs)
	}
	if strings.Join(s.MissingIDs, ",") != "delete-1,safe-3" {
		t.Errorf("missing IDs = %v", s.MissingIDs)
	}
	approx(t, "precision", s.Precision, 1.0/3)
	approx(t, "recall", s.Recall, 1.0/4)
	approx(t, "decided recall", s.DecidedRecall, 1.0/2)
	approx(t, "F1", s.F1, 2*(1.0/3)*(1.0/4)/((1.0/3)+(1.0/4)))
	approx(t, "specificity", s.Specificity, 1.0/3)
	approx(t, "accuracy decided", s.AccuracyDecided, 2.0/5)
	approx(t, "uncertain rate", s.UncertainRate, 2.0/7)
	approx(t, "coverage", s.Coverage, 7.0/9)

	byClass := map[string]ClassScore{}
	for _, cs := range s.ByClass {
		byClass[cs.Class] = cs
	}
	// Soft-200 and shared-data look-alikes are FPs,
	// full stop: precision 0 in their classes.
	for _, class := range []string{"soft-200", "shared-data"} {
		cs, ok := byClass[class]
		if !ok || cs.FP != 1 || cs.TP != 0 {
			t.Errorf("class %s = %+v, want one FP", class, cs)
		}
		approx(t, class+" precision", cs.Precision, 0)
		if cs.Recall != nil {
			t.Errorf("class %s recall = %v, want nil (no vulnerable cases)", class, *cs.Recall)
		}
	}
	if cs := byClass["read-bola"]; cs.TP != 1 || cs.UncertainVulnerable != 1 || cs.Total != 2 {
		t.Errorf("read-bola = %+v", cs)
	}
	if cs := byClass["delete-bola"]; cs.MissingVulnerable != 1 || cs.Matched != 0 {
		t.Errorf("delete-bola = %+v", cs)
	}

	md := s.Markdown()
	for _, frag := range []string{
		"neither correct nor a false positive",
		"soft-200 / shared-data",
		"never judged, not counted as enforced",
		"excluded from all counts",
		"| soft-200 |", "| shared-data |",
		"Missing case IDs: delete-1, safe-3",
		"Extra case IDs (excluded): extra-1",
		"TP/all vulnerable = 1/4",
	} {
		if !strings.Contains(md, frag) {
			t.Errorf("markdown missing %q:\n%s", frag, md)
		}
	}
	// Deterministic rendering.
	if md != s.Markdown() {
		t.Error("markdown not deterministic")
	}
}

// Uncertain is neither correct nor an FP: a run of
// only "Is enforced??" has no TP/FP/TN/FN, undefined
// precision, recall 0 (nothing found), uncertain
// rate 1.
func TestScoreUncertainIsNeitherCorrectNorFP(t *testing.T) {
	res := Result{Verdicts: []Verdict{
		{CaseID: "v1", Label: Indeterminate, Source: "Is enforced??"},
		{CaseID: "s1", Label: Indeterminate, Source: "Is enforced??"},
	}}
	s, err := ScoreVerdicts(res, []GroundTruth{
		{CaseID: "v1", Vulnerable: true},
		{CaseID: "s1", Vulnerable: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.TP != 0 || s.FP != 0 || s.TN != 0 || s.FN != 0 || s.Uncertain != 2 {
		t.Errorf("confusion = %+v", s.Confusion)
	}
	if s.Precision != nil || s.F1 != nil || s.AccuracyDecided != nil {
		t.Errorf("precision/F1/accuracy should be undefined: %+v", s.Metrics)
	}
	approx(t, "recall", s.Recall, 0)
	approx(t, "uncertain rate", s.UncertainRate, 1)
	if len(s.ByClass) != 0 || strings.Contains(s.Markdown(), "Per class") {
		t.Error("no classes in labels, want no per-class breakdown")
	}
	if !strings.Contains(s.Markdown(), "n/a (undefined: denominator 0)") {
		t.Errorf("markdown should label undefined metrics:\n%s", s.Markdown())
	}
}

// All positive claims wrong: precision and F1 are
// exactly 0, never hidden behind n/a.
func TestScoreAllFalsePositivesF1Zero(t *testing.T) {
	res := Result{Verdicts: []Verdict{
		{CaseID: "soft200-1", Label: Positive, Source: "Bypassed!"},
		{CaseID: "shared-1", Label: Positive, Source: "Bypassed!"},
	}}
	s, err := ScoreVerdicts(res, []GroundTruth{
		{CaseID: "soft200-1", Vulnerable: false, Class: "soft-200"},
		{CaseID: "shared-1", Vulnerable: false, Class: "shared-data"},
		{CaseID: "v1", Vulnerable: true, Class: "read-bola"},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	approx(t, "precision", s.Precision, 0)
	approx(t, "recall", s.Recall, 0)
	approx(t, "F1", s.F1, 0)
	if s.MissingVulnerable != 1 {
		t.Errorf("missing vulnerable = %d, want 1", s.MissingVulnerable)
	}
}

// No verdicts at all: everything missing, nothing
// counted as enforced, precision/uncertain-rate
// undefined, recall and coverage exactly 0.
func TestScoreNoVerdictsAllMissing(t *testing.T) {
	s, err := ScoreVerdicts(Result{}, []GroundTruth{
		{CaseID: "v1", Vulnerable: true},
		{CaseID: "s1", Vulnerable: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.Missing != 2 || s.TN != 0 || s.FN != 0 || s.Matched != 0 {
		t.Errorf("confusion = %+v", s.Confusion)
	}
	if s.Precision != nil || s.UncertainRate != nil {
		t.Errorf("precision/uncertain rate should be undefined: %+v", s.Metrics)
	}
	approx(t, "recall", s.Recall, 0)
	approx(t, "coverage", s.Coverage, 0)
}

// Partial classes: unclassed cases group under
// NoClass rather than vanishing from the breakdown.
func TestScorePartialClasses(t *testing.T) {
	res := Result{Verdicts: []Verdict{
		{CaseID: "a", Label: Positive},
		{CaseID: "b", Label: Negative},
	}}
	s, err := ScoreVerdicts(res, []GroundTruth{
		{CaseID: "a", Vulnerable: true, Class: "read-bola"},
		{CaseID: "b", Vulnerable: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if len(s.ByClass) != 2 || s.ByClass[0].Class != NoClass {
		t.Errorf("byClass = %+v, want (%s) first then read-bola", s.ByClass, NoClass)
	}
}

func TestScoreValidationRefusals(t *testing.T) {
	goodTruth := []GroundTruth{{CaseID: "a", Vulnerable: true}, {CaseID: "b", Vulnerable: false}}
	goodRes := Result{Verdicts: []Verdict{{CaseID: "a", Label: Positive, Source: "Bypassed!"}}}

	cases := []struct {
		name  string
		res   Result
		truth []GroundTruth
		want  error // nil = any error
	}{
		{"empty truth", goodRes, nil, nil},
		{"duplicate truth", goodRes, []GroundTruth{{CaseID: "a", Vulnerable: true}, {CaseID: "a", Vulnerable: false}}, ErrDuplicate},
		{"case-fold duplicate truth", goodRes, []GroundTruth{{CaseID: "CaseA", Vulnerable: true}, {CaseID: "casea", Vulnerable: false}}, ErrAmbiguous},
		{"bad truth ID", goodRes, []GroundTruth{{CaseID: "https://lab.example/x", Vulnerable: true}}, ErrBadCaseID},
		{"bad class", goodRes, []GroundTruth{{CaseID: "a", Vulnerable: true, Class: "read bola!"}}, nil},
		{"credential class", goodRes, []GroundTruth{{CaseID: "a", Vulnerable: true, Class: "auth-token"}}, ErrCredentialField},
		{"class case clash", goodRes, []GroundTruth{
			{CaseID: "a", Vulnerable: true, Class: "Read-Bola"},
			{CaseID: "b", Vulnerable: false, Class: "read-bola"}}, ErrAmbiguous},
		{"duplicate verdict", Result{Verdicts: []Verdict{
			{CaseID: "a", Label: Positive}, {CaseID: "a", Label: Positive}}}, goodTruth, ErrDuplicate},
		{"case-fold duplicate verdict", Result{Verdicts: []Verdict{
			{CaseID: "A", Label: Positive}, {CaseID: "a", Label: Negative}}}, goodTruth, ErrAmbiguous},
		{"unknown label", Result{Verdicts: []Verdict{
			{CaseID: "a", Label: "maybe"}}}, goodTruth, ErrUnknownVerdict},
		{"source disagrees with label", Result{Verdicts: []Verdict{
			{CaseID: "a", Label: Negative, Source: "Bypassed!"}}}, goodTruth, nil},
		{"bad verdict ID", Result{Verdicts: []Verdict{
			{CaseID: "a b", Label: Positive}}}, goodTruth, ErrBadCaseID},
	}
	for _, tc := range cases {
		_, err := ScoreVerdicts(tc.res, tc.truth)
		if err == nil {
			t.Errorf("%s: no error", tc.name)
		} else if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestParseGroundTruth(t *testing.T) {
	truth, err := ParseGroundTruth(strings.NewReader(
		`[{"case_id":"read-1","vulnerable":true,"class":"read-bola"},` +
			`{"case_id":"soft200-1","vulnerable":false,"class":"soft-200"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(truth) != 2 || !truth[0].Vulnerable || truth[1].Class != "soft-200" {
		t.Errorf("truth = %+v", truth)
	}

	refusals := []struct {
		name string
		raw  string
		want error
	}{
		{"absent vulnerable is not safe", `[{"case_id":"a"}]`, nil},
		{"non-bool vulnerable", `[{"case_id":"a","vulnerable":"yes"}]`, nil},
		{"unknown field", `[{"case_id":"a","vulnerable":true,"note":"x"}]`, nil},
		{"credential field", `[{"case_id":"a","vulnerable":true,"authorization":"Bearer FAKE-VALUE-123"}]`, ErrCredentialField},
		{"cookie field", `[{"case_id":"a","vulnerable":true,"cookie":"FAKE-VALUE-123"}]`, ErrCredentialField},
		{"duplicate key", `[{"case_id":"a","case_id":"b","vulnerable":true}]`, nil},
		{"duplicate case", `[{"case_id":"a","vulnerable":true},{"case_id":"a","vulnerable":false}]`, ErrDuplicate},
		{"trailing data", `[{"case_id":"a","vulnerable":true}] {}`, nil},
		{"not an array", `{"case_id":"a","vulnerable":true}`, nil},
		{"empty array", `[]`, nil},
		{"nested class", `[{"case_id":"a","vulnerable":true,"class":{"x":1}}]`, nil},
	}
	for _, tc := range refusals {
		_, err := ParseGroundTruth(strings.NewReader(tc.raw))
		if err == nil {
			t.Errorf("%s: no error", tc.name)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
		if strings.Contains(err.Error(), "FAKE-VALUE-123") {
			t.Errorf("%s: error echoes field value: %v", tc.name, err)
		}
	}
}

// Reconciliation with benchmanifest.ScoreExternal,
// which folds uncertain/missing vulnerable into FN:
// its FN must equal this package's FN + uncertain
// vulnerable + missing vulnerable, and TP/FP/TN must
// agree exactly on the same matched verdicts.
func TestScoreReconcilesWithBenchmanifest(t *testing.T) {
	vuln, safe := true, false
	mk := func(id string, v *bool) benchmanifest.Case {
		return benchmanifest.Case{
			ID: id, Lab: "lab", Method: "GET",
			EndpointTemplate: "/x/" + id, ObjectRef: "obj-" + id,
			Owner: "alice", Attacker: "bob", AccessType: "read",
			Vulnerable: v,
		}
	}
	m := benchmanifest.Manifest{
		Version: "corpus-skeleton-test", Protocol: "protocol.md",
		ProtocolHash: strings.Repeat("a", 64),
		SealedAt:     "2026-12-19T00:00:00Z",
		Cases: []benchmanifest.Case{
			mk("v-tp", &vuln), mk("v-fn", &vuln), mk("v-unc", &vuln), mk("v-miss", &vuln),
			mk("s-tn", &safe), mk("s-fp", &safe), mk("s-unc", &safe),
		},
	}
	verdicts := map[string]string{
		"v-tp": "Bypassed!", "v-fn": "Is enforced!", "v-unc": "Is enforced??",
		"s-tn": "Is enforced!", "s-fp": "Bypassed!", "s-unc": "Is enforced??",
	}
	bench, err := m.ScoreExternal(verdicts)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Parse(strings.NewReader(
		"case_id,verdict\nv-tp,Bypassed!\nv-fn,Is enforced!\nv-unc,Is enforced??\n" +
			"s-tn,Is enforced!\ns-fp,Bypassed!\ns-unc,Is enforced??\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ScoreVerdicts(res, []GroundTruth{
		{CaseID: "v-tp", Vulnerable: true}, {CaseID: "v-fn", Vulnerable: true},
		{CaseID: "v-unc", Vulnerable: true}, {CaseID: "v-miss", Vulnerable: true},
		{CaseID: "s-tn", Vulnerable: false}, {CaseID: "s-fp", Vulnerable: false},
		{CaseID: "s-unc", Vulnerable: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if bench.TP != s.TP || bench.FP != s.FP || bench.TN != s.TN {
		t.Errorf("bench TP/FP/TN = %d/%d/%d, ours %d/%d/%d",
			bench.TP, bench.FP, bench.TN, s.TP, s.FP, s.TN)
	}
	if bench.FN != s.FN+s.UncertainVulnerable+s.MissingVulnerable {
		t.Errorf("bench FN %d != FN %d + uncertain-vuln %d + missing-vuln %d",
			bench.FN, s.FN, s.UncertainVulnerable, s.MissingVulnerable)
	}
	if bench.Indeterminate != s.Uncertain || bench.Missing != s.Missing {
		t.Errorf("bench indeterminate/missing = %d/%d, ours %d/%d",
			bench.Indeterminate, bench.Missing, s.Uncertain, s.Missing)
	}
	approx(t, "precision vs bench", s.Precision, *bench.Precision)
	approx(t, "recall vs bench", s.Recall, *bench.Recall)
	approx(t, "F1 vs bench", s.F1, *bench.F1)
}
