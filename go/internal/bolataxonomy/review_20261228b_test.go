package bolataxonomy

import "testing"

// Review 2026-12-28 second pass: blank filler runes that
// are not format characters. Hangul fillers (U+115F,
// U+1160, U+3164, U+FFA0) are letters by category and the
// braille blank (U+2800) is a symbol, so isInvisibleRune
// (Cf + specials) missed them: neither reading bound
// "acce<filler>ss_refused", though it renders with no
// visible glyph inside the word and a reviewer reads
// access_refused. A downgraded finding minted a family.
func TestReview20261228bBlankFillerRuleDowngraded(t *testing.T) {
	base := Descriptor{
		Method: "GET", Path: "/api/notes/{id}",
		IdentifierLocation: LocationPath, ActionKind: ActionRead,
		PrivilegeDirection: DirectionHorizontal,
		Verdict:            "confirmed",
	}
	for _, rule := range []string{
		"acce\u115fss_refused", // Hangul choseong filler
		"acce\u1160ss_refused", // Hangul jungseong filler
		"acce\u3164ss_refused", // Hangul filler
		"acce\uffa0ss_refused", // halfwidth Hangul filler
		"acce\u2800ss_refused", // braille pattern blank
		"shared_base\u3164line",
		"shared\u3164baseline", // between words: separator reading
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
	// Positive controls: confirming/free-text rules with a
	// filler still classify, and a visible letter inside
	// the word is not a disguise at all.
	for _, rule := range []string{
		"canary_marker_match", "canary_marker_mat\u3164ch",
		"operator prose", "accessx_refused", "",
	} {
		d := base
		d.Rule = rule
		if c := Classify(d); c.Family != FamilyDirectObject || c.Downgraded {
			t.Errorf("rule %q: family=%q downgraded=%v, want direct-object not downgraded",
				rule, c.Family, c.Downgraded)
		}
	}
}
