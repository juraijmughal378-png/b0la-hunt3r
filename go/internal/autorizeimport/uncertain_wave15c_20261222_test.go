package autorizeimport

// Uncertain-bucket hardening (2026-12-22, wave 15C):
// the error-returning paths (Parse, ScoreVerdicts,
// CSV/JSON rendering) already refuse duplicates,
// unknown labels and source/label disagreement, but
// the no-error accessors (Map, CanonicalMap, Counts,
// Summary) silently folded them: a hand-built
// duplicate uncertain+positive pair came out of Map
// as plain positive (last row wins), and an unknown
// label vanished from the Summary arithmetic. An
// uncertain verdict must never flip to a decided one
// by row order, and an invalid row must read as
// invalid ("", which downstream scoring refuses),
// never as a usable verdict. Also pinned: full-width
// letter forms fold like the full-width punctuation
// already did, without merging enforced!/enforced??.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

// A duplicate case ID poisons the entry in both maps,
// in either row order and even when the duplicates
// agree: Map is documented ready for ScoreExternal,
// so last-wins would silently turn an uncertain
// verdict into a positive claim. Case-fold clashes
// poison both spellings. Valid rows are preserved.
func TestMapDuplicateUncertainNeverFlipsWave15C(t *testing.T) {
	orders := map[string][]Verdict{
		"uncertain then positive": {
			{CaseID: "case-1", Label: Indeterminate},
			{CaseID: "case-1", Label: Positive},
		},
		"positive then uncertain": {
			{CaseID: "case-1", Label: Positive},
			{CaseID: "case-1", Label: Indeterminate},
		},
		"agreeing uncertain duplicates": {
			{CaseID: "case-1", Label: Indeterminate},
			{CaseID: "case-1", Label: Indeterminate},
		},
	}
	for name, verdicts := range orders {
		res := Result{Verdicts: append(verdicts,
			Verdict{CaseID: "case-2", Label: Indeterminate})}
		if got := res.Map()["case-1"]; got != "" {
			t.Errorf("%s: Map[case-1] = %q, want \"\" (poisoned duplicate)", name, got)
		}
		if got := res.CanonicalMap()["case-1"]; got != "" {
			t.Errorf("%s: CanonicalMap[case-1] = %q, want \"\"", name, got)
		}
		if got := res.Map()["case-2"]; got != Indeterminate {
			t.Errorf("%s: Map[case-2] = %q, want indeterminate preserved", name, got)
		}
		if got := res.CanonicalMap()["case-2"]; got != "Is enforced??" {
			t.Errorf("%s: CanonicalMap[case-2] = %q, want Is enforced??", name, got)
		}
		// The poison value must be refused downstream,
		// not scored as any bucket.
		if _, ok := benchmanifest.NormaliseLabel(res.Map()["case-1"]); ok {
			t.Errorf("%s: poisoned Map value accepted by benchmanifest", name)
		}
	}

	fold := Result{Verdicts: []Verdict{
		{CaseID: "Case-1", Label: Indeterminate},
		{CaseID: "case-1", Label: Positive},
	}}
	for _, id := range []string{"Case-1", "case-1"} {
		if got := fold.Map()[id]; got != "" {
			t.Errorf("fold clash Map[%q] = %q, want \"\"", id, got)
		}
		if got := fold.CanonicalMap()[id]; got != "" {
			t.Errorf("fold clash CanonicalMap[%q] = %q, want \"\"", id, got)
		}
	}
}

// Individually invalid hand-built rows — unknown
// label, source disagreeing with the label in either
// direction across the uncertain boundary, invalid
// case ID — poison only their own entry.
func TestMapInvalidRowsPoisonedWave15C(t *testing.T) {
	res := Result{Verdicts: []Verdict{
		{CaseID: "unknown-1", Label: "garbage"},
		{CaseID: "flip-1", Label: Indeterminate, Source: "Bypassed!"},
		{CaseID: "flip-2", Label: Positive, Source: "Is enforced??"},
		{CaseID: "bad id", Label: Indeterminate},
		{CaseID: "ok-1", Label: Indeterminate, Source: "Is enforced??"},
	}}
	m, cm := res.Map(), res.CanonicalMap()
	for _, id := range []string{"unknown-1", "flip-1", "flip-2", "bad id"} {
		if m[id] != "" || cm[id] != "" {
			t.Errorf("Map/CanonicalMap[%q] = %q/%q, want \"\"/\"\"", id, m[id], cm[id])
		}
	}
	if m["ok-1"] != Indeterminate || cm["ok-1"] != "Is enforced??" {
		t.Errorf("valid uncertain row = %q/%q, want indeterminate/Is enforced??",
			m["ok-1"], cm["ok-1"])
	}
}

// Unknown labels are their own tally, never folded
// into indeterminate and never dropped from the
// Summary arithmetic; a valid result's Summary is
// byte-identical to before.
func TestCountsSummaryUnknownNotUncertainWave15C(t *testing.T) {
	res := Result{Verdicts: []Verdict{
		{CaseID: "a", Label: "garbage"},
		{CaseID: "b", Label: Indeterminate},
		{CaseID: "c", Label: Positive},
	}}
	c := res.Counts()
	if c.Positive != 1 || c.Negative != 0 || c.Indeterminate != 1 || c.Unknown != 1 {
		t.Errorf("counts = %+v, want 1 positive, 1 indeterminate, 1 unknown", c)
	}
	if c.Positive+c.Negative+c.Indeterminate+c.Unknown != len(res.Verdicts) {
		t.Errorf("counts %+v do not sum to %d verdicts", c, len(res.Verdicts))
	}
	want := "3 verdict(s): 1 positive, 0 negative, 1 indeterminate, 1 unknown"
	if got := res.Summary(); got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}

	valid := Result{Verdicts: []Verdict{
		{CaseID: "a", Label: Indeterminate},
		{CaseID: "b", Label: Indeterminate},
	}}
	if got := valid.Summary(); got != "2 verdict(s): 0 positive, 0 negative, 2 indeterminate" {
		t.Errorf("valid summary changed: %q", got)
	}
	if valid.Counts().Unknown != 0 {
		t.Errorf("valid counts unknown = %d, want 0", valid.Counts().Unknown)
	}
}

// Full-width letter/separator/quote forms fold like
// full-width ! and ? already did (a CJK-locale
// spreadsheet artefact), while the enforced! vs
// enforced?? distinction and the questioned-positive
// refusal survive the fold.
func TestNormaliseVerdictFullWidthUncertainWave15C(t *testing.T) {
	for raw, want := range map[string]string{
		"Ｉｓ ｅｎｆｏｒｃｅｄ？？":   Indeterminate,
		"ＩＳ＿ＥＮＦＯＲＣＥＤ？？":   Indeterminate,
		"ｉｓ－ｅｎｆｏｒｃｅｄ？":    Indeterminate,
		"＂Ｉｓ ｅｎｆｏｒｃｅｄ？？＂": Indeterminate,
		"ｕｎｃｅｒｔａｉｎ":       Indeterminate,
		"Ｉｓ ｅｎｆｏｒｃｅｄ！":    Negative,
		"Ｂｙｐａｓｓｅｄ！":       Positive,
	} {
		label, canon, err := NormaliseVerdict(raw)
		if err != nil || label != want {
			t.Errorf("NormaliseVerdict(%q) = %q, %v; want %q", raw, label, err, want)
			continue
		}
		if got, ok := benchmanifest.NormaliseLabel(canon); !ok || got != label {
			t.Errorf("canonical %q for %q does not round-trip: %q, %v", canon, raw, got, ok)
		}
	}
	for _, raw := range []string{"Ｂｙｐａｓｓｅｄ？", "Ｉｓ ｅｎｆｏｒｃｅｄ？！"} {
		if _, _, err := NormaliseVerdict(raw); err == nil {
			t.Errorf("NormaliseVerdict(%q) accepted, want ambiguous refusal", raw)
		}
	}
}

// Degenerate combination: every matched verdict
// uncertain, one vulnerable case missing, one extra
// uncertain verdict. Nothing decided, nothing found,
// uncertain rate over matched only, coverage over
// truth, decided metrics undefined in JSON too.
func TestScoreUncertainPlusMissingExtraWave15C(t *testing.T) {
	s, err := ScoreVerdicts(
		verdicts("v1", Indeterminate, "s1", Indeterminate, "x1", Indeterminate),
		[]GroundTruth{
			{CaseID: "v1", Vulnerable: true, Class: "read"},
			{CaseID: "v2", Vulnerable: true, Class: "read"},
			{CaseID: "s1", Class: "soft-200"},
		})
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.Uncertain != 2 || s.UncertainVulnerable != 1 || s.UncertainSafe != 1 ||
		s.MissingVulnerable != 1 || s.Extra != 1 || s.Matched != 2 || s.Total != 3 {
		t.Errorf("confusion = %+v extra=%d", s.Confusion, s.Extra)
	}
	if s.Precision != nil || s.DecidedRecall != nil || s.Specificity != nil ||
		s.AccuracyDecided != nil || s.F1 != nil {
		t.Errorf("decided metrics must be undefined: %+v", s.Metrics)
	}
	approx(t, "recall", s.Recall, 0)
	approx(t, "uncertain rate", s.UncertainRate, 1)
	approx(t, "coverage", s.Coverage, 2.0/3)

	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"precision", "decided_recall", "f1", "specificity", "accuracy_decided"} {
		v, present := decoded[key]
		if !present || v != nil {
			t.Errorf("JSON %s = %v (present %v), want present null", key, v, present)
		}
	}
	if decoded["uncertain_rate"] != 1.0 || decoded["recall"] != 0.0 {
		t.Errorf("JSON uncertain_rate/recall = %v/%v, want 1/0",
			decoded["uncertain_rate"], decoded["recall"])
	}
	md := s.Markdown()
	for _, want := range []string{
		"uncertain/matched = 2/2",
		"matched/ground truth = 2/3",
		"Missing case IDs: v2",
		"Extra case IDs (excluded): x1",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}
