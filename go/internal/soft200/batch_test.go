package soft200

import "testing"

func own(id string, o Outcome) BatchElement { return BatchElement{ID: id, Outcome: o} }
func foreign(id string, o Outcome) BatchElement {
	return BatchElement{ID: id, Foreign: true, Outcome: o}
}
func probe(status int, els ...BatchElement) BatchProbe {
	return BatchProbe{Status: status, Elements: els}
}

const (
	ret = OutcomeReturned
	om  = OutcomeOmitted
	err = OutcomeError
	unk = OutcomeUnknown
)

func TestJudgeBatch(t *testing.T) {
	cases := []struct {
		name       string
		probes     []BatchProbe
		want       Pattern
		wantRule   string
		wantLeaked bool
	}{
		{
			name: "first element only classic",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternFirstElementOnly, wantRule: RuleBatchFirstOnly, wantLeaked: true,
		},
		{
			name: "first element only filtered variant",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret), foreign("f2", ret)),
				probe(200, foreign("f1", om), own("o1", ret)),
			},
			want: PatternFirstElementOnly, wantLeaked: true,
		},
		{
			name: "per element both orders",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", om)),
				probe(200, foreign("f1", om), own("o1", ret)),
			},
			want: PatternPerElement, wantRule: RuleBatchPerElement, wantLeaked: false,
		},
		{
			name: "per element own-first probe alone suffices",
			probes: []BatchProbe{
				probe(207, own("o1", ret), foreign("f1", err)),
			},
			want: PatternPerElement, wantLeaked: false,
		},
		{
			name: "no enforcement both positions",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret)),
				probe(200, foreign("f1", ret), own("o1", ret)),
			},
			want: PatternNoEnforcement, wantRule: RuleBatchNoEnforcement, wantLeaked: true,
		},
		{
			// Adversarial review 2026-12-23: f1 first and
			// f2 later are different objects; both could
			// be legitimately shared, so this no longer
			// proves no-enforcement. The leak still shows.
			name: "all-foreign batch different ids leaked but pattern unproven",
			probes: []BatchProbe{
				probe(200, own("o1", ret)),
				probe(200, foreign("f1", ret), foreign("f2", ret)),
			},
			want: PatternInconclusive, wantRule: RuleBatchInsufficient, wantLeaked: true,
		},
		{
			name: "insufficient foreign first blocked only",
			probes: []BatchProbe{
				probe(200, own("o1", ret)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchInsufficient, wantLeaked: false,
		},
		{
			name: "insufficient foreign later leaked only",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret)),
			},
			want: PatternInconclusive, wantRule: RuleBatchInsufficient, wantLeaked: true,
		},
		{
			name: "insufficient foreign first leaked only",
			probes: []BatchProbe{
				probe(200, foreign("f1", ret), own("o1", ret)),
			},
			want: PatternInconclusive, wantRule: RuleBatchInsufficient, wantLeaked: true,
		},
		{
			name: "insufficient single element probes",
			probes: []BatchProbe{
				probe(200, own("o1", ret)),
				probe(403, foreign("f1", err)),
			},
			want: PatternInconclusive, wantLeaked: false,
		},
		{
			name:   "no foreign elements",
			probes: []BatchProbe{probe(200, own("o1", ret), own("o2", ret))},
			want:   PatternInconclusive, wantLeaked: false,
		},
		{
			name:   "no probes",
			probes: nil,
			want:   PatternInconclusive, wantRule: RuleBatchInsufficient,
		},
		{
			name: "all probes 5xx ignored",
			probes: []BatchProbe{
				probe(500, own("o1", ret), foreign("f1", ret)),
				probe(503, foreign("f1", ret), own("o1", ret)),
			},
			want: PatternInconclusive, wantLeaked: false,
		},
		{
			name: "no own baseline foreign leaked",
			probes: []BatchProbe{
				probe(200, own("o1", om), foreign("f1", ret)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchNoBaseline, wantLeaked: true,
		},
		{
			name: "whole batch refused both orders no baseline",
			probes: []BatchProbe{
				probe(403, own("o1", om), foreign("f1", om)),
				probe(403, foreign("f1", om), own("o1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchNoBaseline, wantLeaked: false,
		},
		{
			name: "foreign later blocked only inside refused batch not per-element",
			probes: []BatchProbe{
				probe(200, own("o1", ret)),
				probe(403, own("o1", om), foreign("f1", om)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchInsufficient, wantLeaked: false,
		},
		{
			name: "contradictory first position",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret)),
				probe(200, foreign("f1", ret), own("o1", ret)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchContradictory, wantLeaked: true,
		},
		{
			name: "contradictory later position",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret)),
				probe(200, own("o1", ret), foreign("f1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchContradictory, wantLeaked: true,
		},
		{
			name: "reverse pattern checked later only",
			probes: []BatchProbe{
				probe(200, foreign("f1", ret), own("o1", ret)),
				probe(200, own("o1", ret), foreign("f1", om)),
			},
			want: PatternInconclusive, wantRule: RuleBatchContradictory, wantLeaked: true,
		},
		{
			name: "unknown decisive outcome",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", unk)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternInconclusive, wantLeaked: false,
		},
		{
			name: "unknown ignored when other evidence decisive",
			probes: []BatchProbe{
				probe(200, own("o1", ret), foreign("f1", ret), foreign("f2", unk)),
				probe(403, foreign("f1", err), own("o1", om)),
			},
			want: PatternFirstElementOnly, wantLeaked: true,
		},
		{
			name: "mislabelled id",
			probes: []BatchProbe{
				probe(200, own("x1", ret), foreign("f1", ret)),
				probe(200, foreign("x1", ret), own("o1", ret)),
			},
			want: PatternInconclusive, wantRule: RuleBatchMislabelled, wantLeaked: true,
		},
		{
			name: "status unrecorded outcomes trusted",
			probes: []BatchProbe{
				probe(0, own("o1", ret), foreign("f1", om)),
			},
			want: PatternPerElement, wantLeaked: false,
		},
		{
			name: "empty probe ignored",
			probes: []BatchProbe{
				probe(200),
				probe(200, own("o1", ret), foreign("f1", om)),
			},
			want: PatternPerElement, wantLeaked: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := JudgeBatch(tc.probes)
			if got.Pattern != tc.want {
				t.Fatalf("pattern = %s (%s: %s), want %s", got.Pattern, got.Rule, got.Reason, tc.want)
			}
			if tc.wantRule != "" && got.Rule != tc.wantRule {
				t.Fatalf("rule = %s, want %s", got.Rule, tc.wantRule)
			}
			if got.ForeignLeaked != tc.wantLeaked {
				t.Fatalf("foreignLeaked = %v, want %v", got.ForeignLeaked, tc.wantLeaked)
			}
			if got.Reason == "" {
				t.Fatal("reason must never be empty")
			}
		})
	}
}

func TestJudgeBatchEvidenceCounts(t *testing.T) {
	got := JudgeBatch([]BatchProbe{
		probe(200, own("o1", ret), foreign("f1", ret), foreign("f2", ret)),
		probe(403, foreign("f1", err), own("o1", om)),
		probe(500, own("o1", ret), foreign("f1", ret)),
	})
	if got.Pattern != PatternFirstElementOnly {
		t.Fatalf("pattern = %s", got.Pattern)
	}
	if got.ProbesUsed != 2 || got.ProbesIgnored != 1 ||
		got.ForeignLaterReturned != 2 || got.ForeignFirstBlocked != 1 ||
		got.ForeignFirstReturned != 0 || got.OwnReturned != 1 {
		t.Fatalf("evidence counts wrong: %+v", got)
	}
}
