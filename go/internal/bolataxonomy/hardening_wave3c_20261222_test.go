package bolataxonomy

import (
	"strings"
	"testing"
)

// Wave 3C hardening: classification/downgrade edge cases.

func TestWave3CInvalidSharedStatesNotDowngraded(t *testing.T) {
	// Invalid beats shared (precedence rule 1 over rule 2), but
	// the shared-by-design flag must not vanish silently: a
	// reader must be able to tell this was marked shared yet
	// deliberately NOT downgraded, rather than an ordinary
	// unclassified finding.
	d := Descriptor{
		Method: "GET", Path: "/api/documents/{id}",
		IdentifierLocation: "cookie-jar", ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal, SharedByDesign: true,
	}
	got := Classify(d)
	if got.Family != FamilyUnclassified || got.Downgraded {
		t.Fatalf("family=%q downgraded=%v, want unclassified, not downgraded",
			got.Family, got.Downgraded)
	}
	if got.SeverityHint != SeverityUnknown {
		t.Errorf("severity = %q, want unknown (no info downgrade on bad data)",
			got.SeverityHint)
	}
	joined := strings.Join(got.Reasons, " | ")
	if !strings.Contains(joined, "shared by design") ||
		!strings.Contains(joined, "not downgraded") {
		t.Errorf("reasons %q do not state the shared flag was not downgraded", joined)
	}
	found := false
	for _, code := range got.ReasonCodes {
		if code == "shared-by-design-not-downgraded" {
			found = true
		}
		if code == ReasonSharedByDesign {
			t.Errorf("reason codes %v claim %q though not downgraded",
				got.ReasonCodes, ReasonSharedByDesign)
		}
	}
	if !found {
		t.Errorf("reason codes %v missing shared-by-design-not-downgraded",
			got.ReasonCodes)
	}
}

func TestWave3CSummarizeDowngradedNeverInflatesFamily(t *testing.T) {
	// A hand-built (or newer-version) classification carrying
	// Downgraded with a real family is inconsistent: Classify
	// only downgrades into unclassified. Summarising it must
	// not count it in that family (that is exactly the count
	// inflation the downgrade exists to prevent); it lands in
	// unclassified, still counted as shared by design.
	s := SummarizeClassifications([]Classification{
		{Family: FamilyDirectObject, Downgraded: true},
		{Family: "Vertical_Function", Downgraded: true},
		{Family: FamilyDirectObject},
	})
	if s.Total != 3 || s.Classified != 1 || s.Unclassified != 2 ||
		s.SharedByDesign != 2 {
		t.Fatalf("summary = %+v, want total 3 classified 1 unclassified 2 shared 2", s)
	}
	for _, fc := range s.Families {
		switch fc.Family {
		case FamilyDirectObject:
			if fc.Count != 1 {
				t.Errorf("direct-object count = %d, want 1 (downgraded excluded)", fc.Count)
			}
		case FamilyVerticalFunction:
			if fc.Count != 0 {
				t.Errorf("vertical-function count = %d, want 0 (downgraded excluded)", fc.Count)
			}
		case FamilyUnclassified:
			if fc.Count != 2 {
				t.Errorf("unclassified count = %d, want 2", fc.Count)
			}
		}
	}
	if s.SharedByDesign > s.Unclassified {
		t.Errorf("shared %d exceeds unclassified %d", s.SharedByDesign, s.Unclassified)
	}
}
