package soft200

import "testing"

// Review 2026-12-28c (wave AO third pass): the batch
// judge's contradictory-probe checks compared aggregate
// counts, so opposite fates of DIFFERENT foreign elements
// were called contradictory — although the same-ID
// discipline elsewhere in JudgeBatch exists precisely
// because one foreign object may be legitimately shared
// while another is private. A shared element returning
// in first position therefore vetoed a decisive
// first-element-only proof about a private element, and
// a shared element returning first vetoed per-element
// proof about a private element blocked behind an own
// element. Contradiction is a claim about one object in
// one position: only the same foreign ID with opposite
// fates is contradictory.
func TestReview20261228cBatchContradictionIsSameID(t *testing.T) {
	cases := []struct {
		name       string
		probes     []BatchProbe
		want       Pattern
		wantRule   string
		wantLeaked bool
	}{
		{
			// f1 proves first-element-only; f2 is a
			// different, legitimately shared object that
			// also returns in first position. That does
			// not contradict f1's proof.
			name: "shared element does not veto first-element-only",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret)),
				probe(403, foreign("f1", err), own("o1", om)),
				probe(200, foreign("f2", ret), own("o1", ret)),
			},
			want: PatternFirstElementOnly, wantRule: RuleBatchFirstOnly, wantLeaked: true,
		},
		{
			// f1 shared returns first; f2 private is
			// blocked behind an own element that
			// returned. That is per-element enforcement
			// over differently-shared objects, not the
			// reverse pattern.
			name: "shared first return does not veto per-element",
			probes: []BatchProbe{
				probe(200, foreign("f1", ret), own("o1", ret)),
				probe(200, own("o1", ret), foreign("f2", om)),
			},
			want: PatternPerElement, wantRule: RuleBatchPerElement, wantLeaked: true,
		},
		{
			// f1 returns later (maybe shared), f2 is
			// blocked later and first. No same element
			// was probed returning later and blocked
			// first, so the pattern is unproven — but
			// it is insufficient evidence, not a
			// contradiction.
			name: "different later fates are insufficient not contradictory",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret), foreign("f2", om)),
				probe(403, foreign("f2", err), own("o1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchInsufficient, wantLeaked: true,
		},
		// Positive controls: the SAME foreign element with
		// opposite fates is still contradictory in each
		// position pairing.
		{
			name: "same element contradictory first position",
			probes: []BatchProbe{
				probe(200, foreign("f1", ret), own("o1", ret)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchContradictory, wantLeaked: true,
		},
		{
			name: "same element contradictory later position",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret)),
				probe(200, own("o1", ret), foreign("f1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchContradictory, wantLeaked: true,
		},
		{
			name: "same element reverse pattern",
			probes: []BatchProbe{
				probe(200, foreign("f1", ret), own("o1", ret)),
				probe(200, own("o1", ret), foreign("f1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchContradictory, wantLeaked: true,
		},
		{
			// Plain decisive patterns without any extra
			// element still classify as before.
			name: "classic first-element-only unchanged",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternFirstElementOnly, wantRule: RuleBatchFirstOnly, wantLeaked: true,
		},
	}
	for _, tc := range cases {
		got := JudgeBatch(tc.probes)
		if got.Pattern != tc.want || got.Rule != tc.wantRule ||
			got.ForeignLeaked != tc.wantLeaked {
			t.Errorf("%s: got %s/%s leaked=%v (%q), want %s/%s leaked=%v",
				tc.name, got.Pattern, got.Rule, got.ForeignLeaked,
				got.Reason, tc.want, tc.wantRule, tc.wantLeaked)
		}
	}
}
