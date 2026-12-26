package bolataxonomy

import "testing"

// Review 2026-12-26: classification honesty, next ring.
//
// 1. foldRuleDisguise turned every non-letter/digit into a
//    separator before proofcontract.NormalizeRuleName could
//    fold it, destroying the spellings proofcontract folds:
//    a combining mark split the word it rode on
//    ("access_refuse\u0301d" -> "access refuse d") and an
//    enclosed letter vanished ("ⓐccess_refused" ->
//    " ccess refused"). A non-confirming rule in either
//    spelling minted a family at medium severity.
// 2. SummarizeClassifications counted every Downgraded row
//    as SharedByDesign, but Classify also downgrades
//    non-confirming verdicts/rules (lane AY): a refused
//    finding inflated the shared-by-design count, a number
//    a client report reads as intended sharing.
// 3. The GraphQL operation-type derivation matched only the
//    exact ASCII op spelling and only for GraphQL
//    locations: "Query\u200b.document" over POST, or
//    "Query.document" named under a nested/batch location,
//    derived "write" from the transport verb and inflated a
//    read into a state-changing severity.

func TestReview20261226CombiningEnclosedRuleDowngraded(t *testing.T) {
	base := Descriptor{
		Method: "GET", Path: "/api/notes/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal,
		Verdict:            "confirmed",
	}
	for _, rule := range []string{
		"access_refuse\u0301d", "shared/base\u0301line",
		"ⓐccess_refused", "ⓐccess/refused",
		"shared_baseline\ufe0f", "function_refuse\u0301d",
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
		// The same disguise beside a real family in a
		// hand-built summary row must not inflate it.
		s := SummarizeClassifications([]Classification{
			{Family: FamilyDirectObject, Descriptor: d},
		})
		if s.Classified != 0 || s.Unclassified != 1 {
			t.Errorf("rule %q summary: classified=%d unclassified=%d, want 0/1",
				rule, s.Classified, s.Unclassified)
		}
	}
	// Positive controls: confirming and free-text rules,
	// combining marks included, still classify.
	for _, rule := range []string{
		"canary_marker_match", "canary_marker_matc\u0301h",
		"operator prose", "not_shared_baseline", "",
	} {
		d := base
		d.Rule = rule
		if c := Classify(d); c.Family != FamilyDirectObject {
			t.Errorf("rule %q: family=%q, want direct-object", rule, c.Family)
		}
	}
}

func TestReview20261226SharedCountExcludesNonConfirming(t *testing.T) {
	genuine := Descriptor{
		Method: "GET", Path: "/api/notes/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal,
		Verdict:            "confirmed", Rule: "canary_marker_match",
	}
	shared := genuine
	shared.SharedByDesign = true
	shared.Rule = ""
	byRule := genuine
	byRule.Rule = "shared_baseline"
	byVerdict := genuine
	byVerdict.Verdict = "refused"
	byVerdict.Rule = "access_refused"
	s := Summarize([]Descriptor{genuine, shared, byRule, byVerdict})
	if s.Total != 4 || s.Classified != 1 || s.Unclassified != 3 ||
		s.SharedByDesign != 1 {
		t.Fatalf("summary = %+v, want total 4 classified 1 unclassified 3 shared 1",
			s)
	}
	// Hand-built rows: a downgrade carrying the
	// non-confirming signal is not shared; a bare legacy
	// downgrade still counts as shared (wave13B pin).
	s = SummarizeClassifications([]Classification{
		{Family: FamilyUnclassified, Downgraded: true,
			ReasonCodes: []string{ReasonNonConfirmingRule}},
		{Family: FamilyUnclassified, Downgraded: true,
			Descriptor: Descriptor{Verdict: "refused"}},
		{Family: FamilyUnclassified, Downgraded: true},
		{Family: FamilyDirectObject},
	})
	if s.SharedByDesign != 1 || s.Classified != 1 || s.Unclassified != 3 {
		t.Fatalf("hand-built summary = %+v, want shared 1 classified 1 unclassified 3", s)
	}
}

func TestReview20261226GraphQLOpDisguiseNotInflated(t *testing.T) {
	for _, tc := range []struct {
		path, location, family, action, severity string
	}{
		{"Query\u200b.document", LocationGraphQLArg,
			FamilyDirectObject, ActionRead, SeverityMedium},
		{"Ｑuery.document", LocationGraphQLArg,
			FamilyDirectObject, ActionRead, SeverityMedium},
		{"Query.document", LocationNested,
			FamilyNestedObject, ActionRead, SeverityMedium},
		{"Query.documents", LocationBatch,
			FamilyBatchElement, ActionRead, SeverityMedium},
		{"Mutation.deleteDocument", LocationBatch,
			FamilyBatchElement, ActionWrite, SeverityHigh},
	} {
		method := "POST"
		if tc.action == ActionWrite {
			method = "GET" // transport verb must not soften a mutation
		}
		c := Classify(Descriptor{
			Method: method, Path: tc.path,
			IdentifierLocation: tc.location,
			PrivilegeDirection: DirectionHorizontal,
		})
		if c.Family != tc.family || c.ActionKind != tc.action ||
			c.SeverityHint != tc.severity {
			t.Errorf("path %q location %q: family=%q action=%q severity=%q, "+
				"want %q/%q/%q", tc.path, tc.location, c.Family,
				c.ActionKind, c.SeverityHint, tc.family, tc.action, tc.severity)
		}
	}
	// Positive control: a REST POST still derives write.
	c := Classify(Descriptor{
		Method: "POST", Path: "/api/documents/{id}",
		IdentifierLocation: LocationPath,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyActionLevel || c.ActionKind != ActionWrite {
		t.Errorf("REST POST: family=%q action=%q, want action-level/write",
			c.Family, c.ActionKind)
	}
}
