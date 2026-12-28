package bolataxonomy

import "testing"

// Review 2026-12-28: invisible characters inside a word.
//
// foldRuleDisguise turned every non-letter/digit into a
// separator, so an invisible character between words bound
// ("shared\u200bbaseline" -> shared_baseline) but the same
// character inside a word split it ("acce\u200bss_refused"
// -> "acce ss refused"), which normalises to no known rule.
// A human reviewer reads access_refused; the guard read an
// unknown free-text rule, and a downgraded finding minted a
// family at medium severity. Invisible runes are either a
// separator or nothing at all, so a name that reads as a
// known rule under either reading must bind.

func TestReview20261228MidWordInvisibleRuleDowngraded(t *testing.T) {
	base := Descriptor{
		Method: "GET", Path: "/api/notes/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal,
		Verdict:            "confirmed",
	}
	for _, rule := range []string{
		"acce\u200bss_refused",     // zero-width space mid-word
		"acce\u200dss_refused",     // zero-width joiner
		"acce\u00adss_refused",     // soft hyphen
		"acce\ufeffss_refused",     // BOM / zero-width no-break
		"acce\u2060ss_refused",     // word joiner
		"acce\U000e0073ss_refused", // invisible tag character
		"shared_base\u200bline",    // shared downgrade, mid-word
		"functio\u200bn_refused",
	} {
		d := base
		d.Rule = rule
		c := Classify(d)
		if c.Family != FamilyUnclassified || !c.Downgraded ||
			c.SeverityHint != SeverityInfo {
			t.Errorf("rule %q: family=%q downgraded=%v severity=%q, want unclassified downgraded info",
				rule, c.Family, c.Downgraded, c.SeverityHint)
		}
	}
	// Positive controls: confirming, free-text and absent
	// rules still classify, and the between-words invisible
	// separator spelling still downgrades (no regression).
	for _, rule := range []string{"canary_marker_match", "operator prose", ""} {
		d := base
		d.Rule = rule
		if c := Classify(d); c.Family != FamilyDirectObject || c.Downgraded {
			t.Errorf("rule %q: family=%q downgraded=%v, want direct-object not downgraded",
				rule, c.Family, c.Downgraded)
		}
	}
	d := base
	d.Rule = "shared\u200bbaseline"
	if c := Classify(d); c.Family != FamilyUnclassified || !c.Downgraded {
		t.Errorf("between-words rule: family=%q downgraded=%v, want unclassified downgraded",
			c.Family, c.Downgraded)
	}
}

// The same disguise on a summary guard reason code: a row
// naming a real family beside a mid-word-invisible shared
// code must not inflate that family.
func TestReview20261228MidWordInvisibleReasonCodeGuarded(t *testing.T) {
	rows := []Classification{
		{Family: FamilyDirectObject,
			ReasonCodes: []string{"shared_by_des\u200bign"}},
		{Family: FamilyActionLevel,
			ReasonCodes: []string{"non_confirming_ru\u200ble"}},
		{Family: FamilyDirectObject,
			ReasonCodes: []string{ReasonPrecedence}},
	}
	s := SummarizeClassifications(rows)
	if s.Unclassified != 2 || s.Classified != 1 {
		t.Fatalf("summary = %+v, want 2 unclassified / 1 classified", s)
	}
}
