package clientreport

import (
	"math"
	"strings"
	"testing"
)

func validMLSummary() MLRankingSummary {
	// Field-session simulation shape from docs/ml-ranking.md:
	// 500 candidates, ranked 3.16 vs unranked 147.5,
	// synthetic holdout AUC 0.976, precision@100 1.00.
	return MLRankingSummary{
		Model:              "LightGBM (300 trees)",
		Candidates:         500,
		RankedTestsToFirst: 3.16,
		UnrankedBaseline:   147.5,
		AUC:                0.976,
		PrecisionAtK:       1.00,
		PrecisionK:         100,
		DataLabel:          "synthetic holdout (dataset v2) + field-session simulation",
	}
}

func TestMLRankingSectionRendersHonestSection(t *testing.T) {
	s := validMLSummary()
	md, err := RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## Candidate ranking (ML, test-order only)",
		"ranks test order only",
		"does not confirm, clear or filter findings",
		"**The model did not confirm any finding in this report**",
		"deterministic oracle",
		"synthetic holdout (dataset v2)",
		"upper bound, not a field result or live proof",
		"| Candidates ranked | 500 |",
		"| Mean tests to first oracle-confirmed candidate (ranked order) | 3.16 |",
		"| Mean tests to first oracle-confirmed candidate (unranked baseline) | 147.50 |",
		"| AUC (synthetic evaluation) | 0.976 |",
		"| Precision@100 (synthetic evaluation) | 1.000 |",
		"97.9% fewer tests",
		"not evidence about this target",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("section missing %q\n%s", want, md)
		}
	}
	// Never a confirmation claim by the model.
	for _, banned := range []string{"ML confirmed", "model confirmed", "confirmed by the model"} {
		if strings.Contains(md, banned) {
			t.Errorf("section contains banned claim %q", banned)
		}
	}
}

func TestMLRankingSectionOptionalAndDeterministic(t *testing.T) {
	md, err := RenderMLRankingSection(nil)
	if err != nil || md != "" {
		t.Fatalf("nil summary: md=%q err=%v", md, err)
	}
	s := validMLSummary()
	a, err := RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("section not deterministic")
	}
}

func TestMLRankingValidationRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*MLRankingSummary)
		want   string
	}{
		{"no candidates", func(s *MLRankingSummary) { s.Candidates = 0 }, "candidates must be positive"},
		{"ranked zero", func(s *MLRankingSummary) { s.RankedTestsToFirst = 0 }, "ranked tests-to-first"},
		{"ranked beyond candidates", func(s *MLRankingSummary) { s.RankedTestsToFirst = 501 }, "ranked tests-to-first"},
		{"baseline beyond candidates", func(s *MLRankingSummary) { s.UnrankedBaseline = 500.1 }, "unranked baseline"},
		{"auc above 1", func(s *MLRankingSummary) { s.AUC = 1.01 }, "AUC"},
		{"auc NaN", func(s *MLRankingSummary) { s.AUC = math.NaN() }, "must be finite"},
		{"precision negative", func(s *MLRankingSummary) { s.PrecisionAtK = -0.1 }, "precision@k"},
		{"precision Inf", func(s *MLRankingSummary) { s.PrecisionAtK = math.Inf(1) }, "must be finite"},
		{"k zero", func(s *MLRankingSummary) { s.PrecisionK = 0 }, "precision k"},
		{"k beyond candidates", func(s *MLRankingSummary) { s.PrecisionK = 1000 }, "precision k"},
		{"label missing", func(s *MLRankingSummary) { s.DataLabel = "  " }, "synthetic-data label is mandatory"},
		{"label not synthetic", func(s *MLRankingSummary) { s.DataLabel = "live field data" }, "must identify the data as synthetic"},
		{"notes claim ML confirmed", func(s *MLRankingSummary) {
			s.Notes = "The ML model confirmed the vehicle-location finding."
		}, "claims ML confirmed"},
		{"notes claim confirmed by model", func(s *MLRankingSummary) {
			s.Notes = "Finding confirmed by the model."
		}, "claims ML confirmed"},
		{"model claim ml-confirmed", func(s *MLRankingSummary) { s.Model = "ml-confirmed ranker" }, "claims ML confirmed"},
		{"notes too long", func(s *MLRankingSummary) { s.Notes = strings.Repeat("x", 501) }, "exceeds 500"},
	}
	for _, c := range cases {
		s := validMLSummary()
		c.mutate(&s)
		md, err := RenderMLRankingSection(&s)
		if err == nil {
			t.Errorf("%s: accepted, rendered:\n%s", c.name, md)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want substring %q", c.name, err, c.want)
		}
		if md != "" {
			t.Errorf("%s: invalid summary still rendered a section", c.name)
		}
	}
}

func TestMLRankingNoSavingClaimWhenNotFaster(t *testing.T) {
	s := validMLSummary()
	s.RankedTestsToFirst = 200
	md, err := RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, "did not beat the unranked baseline; no time saving is claimed") {
		t.Fatalf("missing honest no-saving line:\n%s", md)
	}
	if strings.Contains(md, "fewer tests") {
		t.Fatalf("claimed a saving that does not exist:\n%s", md)
	}
}

func TestMLRankingScrubsAndEscapesOperatorText(t *testing.T) {
	const marker = "b0la-canary-0123456789abcdef0123456789abcdef"
	s := validMLSummary()
	s.Model = "ranker | <script>alert(1)</script> token=supersecretvalue123"
	s.Notes = "saw " + marker + " and alice.private@example.com [link](https://evil.example)"
	md, err := RenderMLRankingSection(&s)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{marker, "supersecretvalue123", "alice.private@example.com",
		"<script>", "[link]("} {
		if strings.Contains(md, secret) {
			t.Errorf("section leaked/unescaped %q:\n%s", secret, md)
		}
	}
	if !strings.Contains(md, "[redacted") {
		t.Errorf("no redaction placeholder:\n%s", md)
	}
}
