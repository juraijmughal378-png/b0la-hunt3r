package bolataxonomy

// Lane H 2026-12-31: refused-row honesty in summaries —
// a refused (non-confirming) descriptor is unclassified,
// never counted as shared-by-design, and never inflates
// a family count or percentage. Spelling variants of the
// refused verdict and of GraphQL locations classify the
// same way. Positive controls pin confirmed rows still
// classifying and counting.

import "testing"

func TestLaneH20261231RefusedRowSummaryHonesty(t *testing.T) {
	confirmed := Descriptor{
		Method: "GET", Path: "/api/docs/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal, Verdict: "confirmed",
	}
	for _, verdict := range []string{
		"refused", "REFUSED", " refused ", "not-confirmed",
		"NOT_CONFIRMED",
	} {
		refused := confirmed
		refused.Path = "/api/other/{id}"
		refused.Verdict = verdict
		c := Classify(refused)
		if c.Family != FamilyUnclassified {
			t.Errorf("verdict %q classified into %q", verdict, c.Family)
		}
		sum := Summarize([]Descriptor{confirmed, refused})
		if sum.Total != 2 || sum.Classified != 1 ||
			sum.Unclassified != 1 || sum.SharedByDesign != 0 {
			t.Errorf("verdict %q summary dishonest: %+v", verdict, sum)
		}
		for _, fc := range sum.Families {
			if fc.Family == FamilyDirectObject && fc.Count != 1 {
				t.Errorf("verdict %q inflated direct-object: %+v", verdict, fc)
			}
		}
	}
	// Positive control: shared-by-design still counts as
	// shared, distinct from refused.
	shared := confirmed
	shared.SharedByDesign = true
	shared.Verdict = ""
	sum := Summarize([]Descriptor{confirmed, shared})
	if sum.SharedByDesign != 1 || sum.Classified != 1 {
		t.Errorf("shared control miscounted: %+v", sum)
	}
}

// Location and operation spellings classify identically:
// separator/case variants of graphql-global-id, and a
// lowercase mutation operation type still derives a write.
func TestLaneH20261231SpellingVariants(t *testing.T) {
	for _, loc := range []string{
		"graphql-global-id", "GraphQL_Global_ID",
		"graphql global id", "GRAPHQL-GLOBAL-ID",
	} {
		c := Classify(Descriptor{
			Method: "POST", Path: "node",
			IdentifierLocation: loc, ActionKind: ActionRead,
			PrivilegeDirection: DirectionHorizontal,
		})
		if c.Family != FamilyGraphQLGlobalID {
			t.Errorf("location %q -> %q, want graphql-global-id", loc, c.Family)
		}
	}
	for _, path := range []string{
		"Mutation.deleteDocument", "mutation.deleteDocument",
		"Mutation:deleteDocument", "mutation/deleteDocument",
	} {
		c := Classify(Descriptor{
			Method: "POST", Path: path,
			IdentifierLocation: LocationGraphQLArg,
			PrivilegeDirection: DirectionHorizontal,
		})
		if c.Family != FamilyActionLevel || c.ActionKind != ActionWrite {
			t.Errorf("path %q -> family=%q action=%q, want action-level/write",
				path, c.Family, c.ActionKind)
		}
	}
}

// Precedence pins: vertical outranks graphql-global-id,
// and an invalid shared descriptor is not downgraded to
// info on bad data.
func TestLaneH20261231PrecedencePins(t *testing.T) {
	c := Classify(Descriptor{
		Method: "DELETE", Path: "node",
		IdentifierLocation: LocationGraphQLGlobalID,
		ActionKind:         ActionDelete,
		PrivilegeDirection: DirectionVertical,
	})
	if c.Family != FamilyVerticalFunction {
		t.Errorf("vertical+global-id -> %q, want vertical-function", c.Family)
	}
	c = Classify(Descriptor{
		Method: "GET", Path: "", IdentifierLocation: "bogus",
		ActionKind: ActionRead, PrivilegeDirection: DirectionHorizontal,
		SharedByDesign: true,
	})
	if c.Family != FamilyUnclassified || c.Downgraded ||
		c.SeverityHint != SeverityUnknown {
		t.Errorf("invalid+shared downgraded on bad data: %+v", c)
	}
}

// Summary is order-independent, refused rows included.
func TestLaneH20261231SummaryDeterministic(t *testing.T) {
	ds := []Descriptor{
		{Method: "GET", Path: "/a/{id}", IdentifierLocation: LocationPath,
			ActionKind: ActionRead, PrivilegeDirection: DirectionHorizontal},
		{Method: "DELETE", Path: "/b/{id}", IdentifierLocation: LocationPath,
			ActionKind: ActionDelete, PrivilegeDirection: DirectionHorizontal},
		{Method: "GET", Path: "/c/{id}", IdentifierLocation: LocationPath,
			ActionKind: ActionRead, PrivilegeDirection: DirectionHorizontal,
			Verdict: "refused"},
	}
	a := Summarize(ds)
	b := Summarize([]Descriptor{ds[2], ds[0], ds[1]})
	if a.Total != b.Total || a.Classified != b.Classified ||
		a.Unclassified != b.Unclassified ||
		a.SharedByDesign != b.SharedByDesign {
		t.Errorf("summary order-dependent: %+v vs %+v", a, b)
	}
	for i := range a.Families {
		if a.Families[i] != b.Families[i] {
			t.Errorf("family row order-dependent: %+v vs %+v",
				a.Families[i], b.Families[i])
		}
	}
}

// Percentages always sum to 100.0 (within a tenth) for
// any mix, refused rows included in the denominator.
func TestLaneH20261231PercentSums(t *testing.T) {
	base := Descriptor{Method: "GET", Path: "/a/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal}
	for total := 1; total <= 12; total++ {
		for refused := 0; refused <= total; refused++ {
			var ds []Descriptor
			for i := 0; i < total-refused; i++ {
				ds = append(ds, base)
			}
			for i := 0; i < refused; i++ {
				d := base
				d.Verdict = "refused"
				ds = append(ds, d)
			}
			sum := Summarize(ds)
			got := 0.0
			for _, fc := range sum.Families {
				got += fc.Percent
			}
			if got < 99.9 || got > 100.1 {
				t.Errorf("total=%d refused=%d percent sum=%v",
					total, refused, got)
			}
			if sum.Classified != total-refused {
				t.Errorf("total=%d refused=%d classified=%d",
					total, refused, sum.Classified)
			}
		}
	}
}

// Every family carries a non-empty fix recommendation.
func TestLaneH20261231EveryFamilyHasFix(t *testing.T) {
	for _, family := range Families() {
		fix, ok := FixFor(family)
		if !ok || fix == "" {
			t.Errorf("family %q fix=%q ok=%v", family, fix, ok)
		}
	}
	if _, ok := FixFor("no-such-family"); ok {
		t.Error("unknown family returned a fix")
	}
}
