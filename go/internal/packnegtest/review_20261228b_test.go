package packnegtest

import (
	"strings"
	"testing"
)

// Review 2026-12-28 second pass: blank filler runes that
// are not format characters (Hangul fillers U+115F,
// U+1160, U+3164, U+FFA0; braille blank U+2800) slipped
// isInvisibleRune, so a downgraded pack whose rule was
// "acce<filler>ss_refused" converted though it renders
// as access_refused. Same hole as bolataxonomy/negtest.
func TestReview20261228bBlankFillerRuleSkipped(t *testing.T) {
	for _, rule := range []string{
		"acce\u115fss_refused",
		"acce\u1160ss_refused",
		"acce\u3164ss_refused",
		"acce\uffa0ss_refused",
		"acce\u2800ss_refused",
		"shared_base\u3164line",
		"shared\u3164baseline",
	} {
		in := confirmed()
		in.Rule = rule
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Errorf("rule %q: findings=%d skipped=%+v, want 0/1",
				rule, len(res.Findings), res.Skipped)
		}
	}
	// Same disguise arriving through a pack: the shared
	// downgrade must still be recognised as shared.
	p := confirmedPack()
	p.Contract.Oracle.Rule = "shared_base\u3164line"
	res := Convert([]PackFinding{FromPack(p)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "shared-downgraded") {
		t.Fatalf("pack blank-filler shared baseline: findings=%d skipped=%+v",
			len(res.Findings), res.Skipped)
	}
	// Positive controls.
	for _, rule := range []string{
		"canary_marker_match", "canary_marker_mat\u3164ch",
		"operator prose", "accessx_refused", "",
	} {
		in := confirmed()
		in.Rule = rule
		if res := Convert([]PackFinding{in}); len(res.Findings) != 1 {
			t.Errorf("rule %q: findings=%d skipped=%+v, want 1/0",
				rule, len(res.Findings), res.Skipped)
		}
	}
}
