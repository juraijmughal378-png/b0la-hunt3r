package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
)

// Wave 12 third pass (matrix/taxonomy/ML): the ML honesty
// guards normalised zero-width/entity/fullwidth disguises
// but not the homoglyph/circled/math spellings the rest of
// this package folds (foldIdentRune). A reader sees plain
// "model confirmed" / "not synthetic"; the regexes saw
// Cyrillic and let both through.
func TestWave12MLHomoglyphClaimsRejected(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*MLRankingSummary)
	}{
		{"cyrillic model confirmed", func(s *MLRankingSummary) {
			s.Notes = "The m\u043edel flagged it for the report."
		}},
		{"math-bold model confirmed", func(s *MLRankingSummary) {
			s.Notes = "\U0001d426\U0001d428\U0001d41d\U0001d41e\U0001d425 verdict: confirmed."
		}},
		{"cyrillic not synthetic label", func(s *MLRankingSummary) {
			s.DataLabel = "n\u043et synthetic holdout"
		}},
		{"cyrillic production-proven", func(s *MLRankingSummary) {
			s.Notes = "Pr\u043eduction-proven ranking."
		}},
	}
	for _, c := range cases {
		s := validMLSummary()
		c.mutate(&s)
		if md, err := RenderMLRankingSection(&s); err == nil {
			t.Errorf("%s: accepted, rendered:\n%s", c.name, md)
		}
	}
	// Positive control: honest text with a homoglyph-free
	// synthetic label and oracle credit still renders.
	s := validMLSummary()
	s.Notes = "Ranking only; the deterministic oracle confirmed each finding."
	md, err := RenderMLRankingSection(&s)
	if err != nil || !strings.Contains(md, "did not confirm any finding") {
		t.Errorf("positive control failed: err=%v md:\n%s", err, md)
	}
}

// CompleteTaxonomyDescriptor documents completion "from the
// derived class", but read only the supplied Class verbatim
// (classOf): an empty or disguised-spelling class completed
// as generic access_control — a BFLA pack got horizontal
// direction and a delete pack got no action kind — while
// buildTaxonomyModel masked it by canonicalising first.
func TestWave12CompleteTaxonomyDescriptorDerivedClass(t *testing.T) {
	bfla := taxonomyFinding("BFLA: bob reached the admin export",
		"", "GET", "https://lab.example/api/admin/export")
	if got := CompleteTaxonomyDescriptor(bfla, bolataxonomy.Descriptor{}); got.PrivilegeDirection != bolataxonomy.DirectionVertical {
		t.Errorf("empty-class BFLA direction = %q, want vertical", got.PrivilegeDirection)
	}
	del := taxonomyFinding("BOLA: bob deleted alice's document",
		"Object-Delete", "DELETE", "https://lab.example/api/documents/42")
	if got := CompleteTaxonomyDescriptor(del, bolataxonomy.Descriptor{}); got.ActionKind != bolataxonomy.ActionDelete {
		t.Errorf("disguised-class delete action = %q, want delete", got.ActionKind)
	}
	// Positive control: a supplied known class still governs
	// over the title, exactly as canonicalFindingClass does.
	read := taxonomyFinding("BOLA: bob deleted alice's document",
		"object_read", "GET", "https://lab.example/api/documents/42")
	if got := CompleteTaxonomyDescriptor(read, bolataxonomy.Descriptor{}); got.ActionKind != bolataxonomy.ActionRead {
		t.Errorf("supplied-class control action = %q, want read", got.ActionKind)
	}
}
