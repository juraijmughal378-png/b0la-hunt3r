package clientreport

// 2026-12-20 second independent review: ML claim guard
// synonym bypass, synthetic-label negation, impossible
// sub-1 tests-to-first metrics.

import "testing"

func TestMLClaimSynonymsRejected(t *testing.T) {
	for _, notes := range []string{
		"The model identified 12 exploitable BOLA flaws",
		"ML detected 12 vulnerabilities in production",
		"the ranker proved 12 findings",
		"AI confirmed 12 findings",
		"confirmed by our ML",
		"the model found the vulnerabilities",
		"ML flagged 12 exploitable endpoints",
	} {
		s := validMLSummary()
		s.Notes = notes
		if err := s.Validate(); err == nil {
			t.Errorf("claim notes accepted: %q", notes)
		}
	}
}

func TestMLSyntheticLabelNegationRejected(t *testing.T) {
	for _, label := range []string{
		"nonsynthetic real production data",
		"not synthetic",
		"non-synthetic holdout",
		"no synthetic data used",
	} {
		s := validMLSummary()
		s.DataLabel = label
		if err := s.Validate(); err == nil {
			t.Errorf("negated synthetic label accepted: %q", label)
		}
	}
}

func TestMLImpossibleMetricsRejected(t *testing.T) {
	s := validMLSummary()
	s.RankedTestsToFirst = 0.5
	if err := s.Validate(); err == nil {
		t.Error("ranked tests-to-first below 1 accepted")
	}
	s = validMLSummary()
	s.UnrankedBaseline = 0.5
	if err := s.Validate(); err == nil {
		t.Error("unranked baseline below 1 accepted")
	}
}
