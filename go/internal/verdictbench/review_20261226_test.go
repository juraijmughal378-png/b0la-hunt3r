package verdictbench

// Adversarial review 2026-12-26 (wave 4): benchmark
// scoring honesty. Offline synthetic corpus only;
// no Autorize was run and none is claimed.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

// Flags/TP is the triage queue per true positive:
// positives plus indeterminates, as benchmanifest
// and autorizeimport count it. The oracle's
// separate-bucket treatment used to drop its
// indeterminates from the queue, printing
// flags/TP 1.000 on the corpus beside 10
// indeterminate verdicts a human must triage.
func TestReview20261226FlagsPerTPCountsIndeterminateTriage(t *testing.T) {
	outcomes := []outcome{
		{vulnerable: true, class: classPositive},
		{vulnerable: false, class: classIndeterminate},
		{vulnerable: false, class: classIndeterminate},
		{vulnerable: true, class: classNegative},
	}
	oracle := score(outcomes, treatIndeterminateSeparate)
	if oracle.FlagsPerTP == nil || *oracle.FlagsPerTP != 3 {
		t.Errorf("oracle flags/TP = %v, want 3 (1 positive + 2 indeterminate)",
			oracle.FlagsPerTP)
	}
	// Similarity primary already folds indeterminate
	// into TP/FP: unchanged, no double count.
	sim := score(outcomes, treatIndeterminateAsFlag)
	if sim.FlagsPerTP == nil || *sim.FlagsPerTP != 3 {
		t.Errorf("similarity flags/TP = %v, want 3", sim.FlagsPerTP)
	}
	// Excluded / as-negative treatments carry no
	// indeterminate queue: unchanged.
	for _, treat := range []treatment{
		treatIndeterminateExcluded, treatIndeterminateAsNegative} {
		m := score(outcomes, treat)
		if m.FlagsPerTP == nil || *m.FlagsPerTP != 1 {
			t.Errorf("treatment %d flags/TP = %v, want 1", treat, m.FlagsPerTP)
		}
	}
	// Corpus: oracle queue is TP+FP+indeterminate.
	r, err := Run(Corpus(), similarity.DefaultConfig(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Oracle.FlagsPerTP == nil || *r.Oracle.FlagsPerTP != 19.0/9.0 {
		t.Errorf("corpus oracle flags/TP = %v, want 19/9", r.Oracle.FlagsPerTP)
	}
	if r.Similarity.FlagsPerTP == nil || *r.Similarity.FlagsPerTP != 17.0/6.0 {
		t.Errorf("corpus similarity flags/TP = %v, want 17/6",
			r.Similarity.FlagsPerTP)
	}
}

// A homoglyph case ID is visually the same row as
// its plain spelling in the report; two such cases
// double-count one displayed unit. Case-differing
// IDs stay distinct (wave 28, pinned).
func TestReview20261226HomoglyphDuplicateCaseIDs(t *testing.T) {
	cases := []Case{wave28Case("case-1", false), wave28Case("cаse-1", false)}
	if _, err := Run(cases, similarity.DefaultConfig(), 1, nil); err == nil {
		t.Error("homoglyph duplicate case IDs accepted")
	}
	distinct := []Case{wave28Case("Case-1", false), wave28Case("case-1", false)}
	if _, err := Run(distinct, similarity.DefaultConfig(), 1, nil); err != nil {
		t.Errorf("case-differing IDs refused: %v", err)
	}
}

// Positive control: corpus confusion and ratios
// are exactly as pinned before this review.
func TestReview20261226CorpusScoreUnchanged(t *testing.T) {
	r, err := Run(Corpus(), similarity.DefaultConfig(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.CorpusSize != 30 || r.VulnerableCount != 10 {
		t.Fatalf("corpus = %d/%d, want 30/10", r.CorpusSize, r.VulnerableCount)
	}
	sim, orc := r.Similarity, r.Oracle
	if sim.TruePositives != 6 || sim.FalsePositives != 11 ||
		sim.FalseNegatives != 4 || sim.TrueNegatives != 9 || sim.Indeterminate != 2 {
		t.Fatalf("similarity changed: %+v", sim)
	}
	if orc.TruePositives != 9 || orc.FalsePositives != 0 ||
		orc.FalseNegatives != 1 || orc.TrueNegatives != 10 || orc.Indeterminate != 10 {
		t.Fatalf("oracle changed: %+v", orc)
	}
	if *sim.Precision != 6.0/17.0 || *sim.Recall != 6.0/10.0 ||
		*orc.Precision != 1 || *orc.Recall != 9.0/10.0 {
		t.Fatalf("ratios changed: sim %+v oracle %+v", sim, orc)
	}
}
