package soft200corpus

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soft200"
)

// Lane K 2026-12-31, calibration honesty. differcorpus
// has a Summary scorecard that clamps impossible
// hand-built figures and names untested directions;
// soft200corpus had none, so callers printed the raw
// Accuracy field — a hand-built or one-verdict report
// could read as full calibration. Summary mirrors the
// differ scorecard: counts clamped to the headline,
// accuracy derived from counts, mismatch lines bounded
// by the failures, caller strings flattened to one
// line, and an all-correct single-verdict corpus names
// the verdicts it never tested. Validate's pinned
// contract is untouched: a wrong but well-formed label
// still validates and fails in ScoreCases.
func TestLaneK20261231SummaryHonesty(t *testing.T) {
	summary := Score().Summary()
	if !strings.Contains(summary, "86/86 correct") ||
		strings.Contains(summary, "untested") {
		t.Errorf("built-in corpus summary wrong:\n%s", summary)
	}
	// One-verdict all-correct corpus names the gap.
	one := ScoreCases([]Case{Corpus()[0]}).Summary()
	if !strings.Contains(one, "1/1 correct") ||
		!strings.Contains(one, "untested") {
		t.Errorf("one-verdict summary hides untested verdicts:\n%s", one)
	}
	// Impossible hand-built figures clamp; no mismatch
	// lines beside an all-correct headline.
	hand := Report{
		Total: 1, Correct: 5, VerdictCorrect: 9, Accuracy: 2.5,
		Mismatches: []Mismatch{{
			ID: "forged\nline", Family: FamilySoft200Error,
			ExpectedVerdict: soft200.Enforced,
			GotVerdict:      soft200.Bypassed,
			ExpectedRule:    soft200.RuleSoft200Error,
			GotRule:         soft200.RuleCanaryMarker,
		}},
	}.Summary()
	if !strings.Contains(hand, "1/1 correct (accuracy 1.000") ||
		strings.Contains(hand, "MISMATCH") ||
		strings.Contains(hand, "forged") {
		t.Errorf("hand-built summary not clamped:\n%s", hand)
	}
	// A real mismatch renders one flattened line.
	bad := Corpus()[0]
	bad.ID = "bad\nforged"
	bad.ExpectedVerdict = soft200.Bypassed
	summary = ScoreCases([]Case{bad}).Summary()
	if !strings.Contains(summary, "0/1 correct") ||
		!strings.Contains(summary, "MISMATCH bad forged") {
		t.Errorf("mismatch summary wrong:\n%s", summary)
	}
	if got := ScoreCases(nil).Summary(); !strings.Contains(got, "0/0 correct") {
		t.Errorf("empty summary = %q", got)
	}
	// Pinned Validate contract: mislabelled but
	// well-formed still validates.
	bad.ID = "bad"
	if err := Validate([]Case{bad}); err != nil {
		t.Errorf("Validate(mislabelled) = %v, want nil (pinned)", err)
	}
}

// Wave 2: per-family lines clamp to the headline
// budget, as in differcorpus.
func TestLaneK20261231SummaryFamilyBudgetClamp(t *testing.T) {
	summary := Report{
		Total: 1, Correct: 1, VerdictCorrect: 1,
		ByFamily: []FamilyScore{
			{Family: FamilySoft200Error, Total: 12, Correct: 12},
			{Family: FamilyCanaryProof, Total: 12, Correct: 12},
		},
	}.Summary()
	if strings.Contains(summary, "12/12") {
		t.Errorf("family lines exceed headline budget:\n%s", summary)
	}
}

// Wave 4: rendered-spelling ID duplicates, mirroring
// differcorpus.
func TestLaneK20261231RenderedSpellingIDDuplicates(t *testing.T) {
	a, b := Corpus()[0], Corpus()[1]
	a.ID = "case-01"
	for _, dupID := range []string{"ｃase-01", "𝐜ase-01"} {
		b.ID = dupID
		if err := Validate([]Case{a, b}); err == nil {
			t.Errorf("rendered-spelling duplicate ID %q accepted", dupID)
		}
	}
	b.ID = "case-02"
	if err := Validate([]Case{a, b}); err != nil {
		t.Errorf("distinct IDs rejected: %v", err)
	}
}
