package bolataxonomy

import "testing"

// Lane AY (2026-12-24): a descriptor carrying a
// non-confirmed verdict or a known non-confirming rule
// is unclassified/downgraded, never a family.
func TestClassifyNonConfirmingRuleDowngraded(t *testing.T) {
	base := Descriptor{
		Method: "GET", Path: "/api/notes/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal,
	}
	for _, d := range []Descriptor{
		func() Descriptor { d := base; d.Rule = "graphql_binding_mismatch"; return d }(),
		func() Descriptor { d := base; d.Rule = "shared-baseline"; return d }(),
		func() Descriptor { d := base; d.Verdict = "INCONCLUSIVE"; return d }(),
		func() Descriptor { d := base; d.Verdict = "confirmed"; d.Rule = "access_refused"; return d }(),
	} {
		c := Classify(d)
		if c.Family != FamilyUnclassified || !c.Downgraded {
			t.Errorf("verdict=%q rule=%q: family=%q downgraded=%v, want unclassified/true",
				d.Verdict, d.Rule, c.Family, c.Downgraded)
		}
	}
	// Confirming verdict/rule and absent fields classify.
	for _, d := range []Descriptor{
		base,
		func() Descriptor {
			d := base
			d.Verdict = "CONFIRMED"
			d.Rule = "canary_marker_match"
			return d
		}(),
		func() Descriptor { d := base; d.Rule = "operator prose"; return d }(),
	} {
		if c := Classify(d); c.Family != FamilyDirectObject {
			t.Errorf("verdict=%q rule=%q: family=%q, want direct-object",
				d.Verdict, d.Rule, c.Family)
		}
	}
}
