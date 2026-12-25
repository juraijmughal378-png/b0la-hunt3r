package bolataxonomy

import "testing"

// Wave4 lane U 2026-12-25: classification honesty.
//
// 1. A non-confirming oracle rule in separator/punctuation
//    disguise ("shared/baseline", "shared—baseline",
//    "(shared_baseline)") classified into a real family at
//    medium severity: Classify normalised the rule with
//    proofcontract.NormalizeRuleName only, which folds
//    - . space tab but no other separator, unlike negtest's
//    foldRuleDisguise. A downgraded finding must not mint a
//    family however the rule is punctuated.
// 2. SummarizeClassifications guarded shared/invalid signals
//    beside a real family but not the non-confirming signal
//    lane AY added: a hand-built row carrying
//    ReasonNonConfirmingRule, a non-confirmed descriptor
//    verdict, or a non-confirming descriptor rule counted in
//    its family, and disguised shared codes
//    ("shared/by/design", zero-width, em dash) slipped the
//    existing guard the same way.
// 3. A GraphQL query transported over POST with no explicit
//    action kind derived "write" from the verb, landing in
//    action-level at high severity: a read BOLA inflated
//    into a state-changing one. The operation type in the
//    documented Path convention ("Query.document",
//    "Mutation.deleteDocument") is the honest signal; the
//    transport verb is not.

func TestWave4LaneUDisguisedNonConfirmingRuleDowngraded(t *testing.T) {
	base := Descriptor{
		Method: "GET", Path: "/api/notes/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal,
		Verdict:            "confirmed",
	}
	for _, rule := range []string{
		"shared/baseline", "shared:baseline", "shared+baseline",
		"shared—baseline", "shared–baseline", "shared−baseline",
		"shared\u00a0baseline", "shared~baseline", "shared·baseline",
		"shared•baseline", "(shared_baseline)", "shared_baseline!",
		"shared\\baseline", "shared|baseline", "shared;baseline",
		"access/refused", "function—refused",
	} {
		d := base
		d.Rule = rule
		c := Classify(d)
		if c.Family != FamilyUnclassified || !c.Downgraded ||
			c.SeverityHint != SeverityInfo {
			t.Errorf("rule %q: family=%q downgraded=%v severity=%q, "+
				"want unclassified/true/info",
				rule, c.Family, c.Downgraded, c.SeverityHint)
		}
	}
	// Confirming and free-text rules still classify: folding
	// punctuation must not turn prose into a known rule.
	for _, rule := range []string{
		"canary_marker_match", "canary-marker-match",
		"operator prose", "shared baseline was checked",
		"not_shared_baseline", "",
	} {
		d := base
		d.Rule = rule
		if c := Classify(d); c.Family != FamilyDirectObject {
			t.Errorf("rule %q: family=%q, want direct-object", rule, c.Family)
		}
	}
}

func TestWave4LaneUSummaryNonConfirmingSignalNeverInflates(t *testing.T) {
	s := SummarizeClassifications([]Classification{
		{Family: FamilyDirectObject, ReasonCodes: []string{ReasonNonConfirmingRule}},
		{Family: FamilyDirectObject, ReasonCodes: []string{"non/confirming/rule"}},
		{Family: FamilyActionLevel, ReasonCodes: []string{"shared/by/design"}},
		{Family: FamilyActionLevel, ReasonCodes: []string{"shared\u200b-by-design"}},
		{Family: FamilyVerticalFunction, ReasonCodes: []string{"shared—by—design"}},
		{Family: FamilyDirectObject, Descriptor: Descriptor{Verdict: "refused"}},
		{Family: FamilyDirectObject, Descriptor: Descriptor{Rule: "shared_baseline"}},
		{Family: FamilyDirectObject, Descriptor: Descriptor{Rule: "shared/baseline"}},
		// The one honest row: confirmed verdict, confirming rule.
		{Family: FamilyDirectObject, Descriptor: Descriptor{
			Verdict: "confirmed", Rule: "canary_marker_match"}},
	})
	if s.Total != 9 || s.Classified != 1 || s.Unclassified != 8 {
		t.Fatalf("summary = %+v, want total 9 classified 1 unclassified 8", s)
	}
	for _, fc := range s.Families {
		want := 0
		switch fc.Family {
		case FamilyDirectObject:
			want = 1
		case FamilyUnclassified:
			want = 8
		}
		if fc.Count != want {
			t.Errorf("%s count = %d, want %d", fc.Family, fc.Count, want)
		}
	}
}

func TestWave4LaneUGraphQLQueryOverPostIsRead(t *testing.T) {
	// Query operation, POST transport, no explicit action:
	// direct-object read at medium, not action-level high.
	c := Classify(Descriptor{
		Method: "POST", Path: "Query.document",
		IdentifierLocation: LocationGraphQLArg,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyDirectObject || c.ActionKind != ActionRead ||
		c.SeverityHint != SeverityMedium {
		t.Errorf("Query over POST: family=%q action=%q severity=%q, "+
			"want direct-object/read/medium", c.Family, c.ActionKind, c.SeverityHint)
	}
	// Global-ID node query over POST: family unchanged,
	// severity no longer inflated to high by the verb.
	c = Classify(Descriptor{
		Method: "POST", Path: "Query.node",
		IdentifierLocation: LocationGraphQLGlobalID,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyGraphQLGlobalID || c.ActionKind != ActionRead ||
		c.SeverityHint != SeverityMedium {
		t.Errorf("Query.node over POST: family=%q action=%q severity=%q, "+
			"want graphql-global-id/read/medium", c.Family, c.ActionKind, c.SeverityHint)
	}
	// Mutation stays state-changing, and derives even with
	// no transport verb recorded.
	c = Classify(Descriptor{
		Path:               "Mutation.deleteDocument",
		IdentifierLocation: LocationGraphQLGlobalID,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyGraphQLGlobalID || c.ActionKind != ActionWrite ||
		c.SeverityHint != SeverityHigh {
		t.Errorf("Mutation no method: family=%q action=%q severity=%q, "+
			"want graphql-global-id/write/high", c.Family, c.ActionKind, c.SeverityHint)
	}
	// Explicit action still wins over the operation type,
	// with the clash on the record.
	c = Classify(Descriptor{
		Method: "POST", Path: "Query.document",
		IdentifierLocation: LocationGraphQLArg, ActionKind: ActionWrite,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyActionLevel || c.ActionKind != ActionWrite {
		t.Errorf("explicit write on Query: family=%q action=%q, want action-level/write",
			c.Family, c.ActionKind)
	}
	found := false
	for _, code := range c.ReasonCodes {
		if code == ReasonMethodActionClash {
			found = true
		}
	}
	if !found {
		t.Errorf("explicit write on Query: reason codes %v missing clash marker", c.ReasonCodes)
	}
	// REST derivation is untouched: POST on a path is write.
	c = Classify(Descriptor{
		Method: "POST", Path: "/api/documents/{id}",
		IdentifierLocation: LocationPath,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyActionLevel || c.ActionKind != ActionWrite {
		t.Errorf("REST POST: family=%q action=%q, want action-level/write",
			c.Family, c.ActionKind)
	}
}

// Unknown class names are never rendered as known ones:
// BOPLA/BFLA spellings this taxonomy has no family or field
// for stay unclassified at unknown severity rather than
// being folded into a BOLA family, and FixFor refuses them.
func TestWave4LaneUUnknownClassNotRenderedKnown(t *testing.T) {
	base := Descriptor{
		Method: "GET", Path: "/api/notes/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal,
	}
	for _, loc := range []string{"bopla", "property", "bfla", "bola", "graphql", "path/extra"} {
		d := base
		d.IdentifierLocation = loc
		if c := Classify(d); c.Family != FamilyUnclassified ||
			c.SeverityHint != SeverityUnknown {
			t.Errorf("location %q: family=%q severity=%q, want unclassified/unknown",
				loc, c.Family, c.SeverityHint)
		}
	}
	for _, dir := range []string{"bfla", "bopla", "vertical/horizontal", "admin"} {
		d := base
		d.PrivilegeDirection = dir
		if c := Classify(d); c.Family != FamilyUnclassified ||
			c.SeverityHint != SeverityUnknown {
			t.Errorf("direction %q: family=%q severity=%q, want unclassified/unknown",
				dir, c.Family, c.SeverityHint)
		}
	}
	for _, fam := range []string{"bopla", "bfla", "bola", "direct/object"} {
		if _, ok := FixFor(fam); ok {
			t.Errorf("FixFor(%q) accepted an unknown family", fam)
		}
		s := SummarizeClassifications([]Classification{{Family: fam}})
		if s.Classified != 0 || s.Unclassified != 1 {
			t.Errorf("summary family %q: classified=%d unclassified=%d, want 0/1",
				fam, s.Classified, s.Unclassified)
		}
	}
}
