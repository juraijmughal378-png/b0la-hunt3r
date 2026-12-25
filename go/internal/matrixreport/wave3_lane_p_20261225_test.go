package matrixreport

import (
	"strings"
	"testing"
)

// Wave3 lane P 2026-12-25: disguised downgrade class /
// non-confirming rule spellings counted as findings, and
// disguised canary markers leaked into the report.

func TestWave3LanePDisguisedClassAndRuleDemote(t *testing.T) {
	for _, class := range []string{
		"cache.leak", "cache__leak", "cache/leak", "cache:leak",
		"cache\u00a0leak", "cache\u200bleak", "ｃａｃｈｅ_leak",
		"field.stripped.read", "field--stripped--read",
	} {
		row := Row{Name: "x", Method: "GET", Verdict: "CONFIRMED",
			Class: class, Reportable: true, Candidate: true,
			CleanupVerified: true}
		if EffectiveReportable(row) || EffectiveCandidate(row) {
			t.Errorf("class %q promoted: reportable=%v candidate=%v",
				class, EffectiveReportable(row), EffectiveCandidate(row))
		}
		if out := Markdown([]Row{row}, "a", "b"); !strings.Contains(out, "Reportable findings: 0") {
			t.Errorf("class %q counted as finding:\n%s", class, out)
		}
	}
	for _, rule := range []string{
		"shared/baseline", "shared:baseline", "shared\u200bbaseline",
		"shared\u00a0baseline", "ｓｈａｒｅｄ_baseline",
		"access\\refused", "graphql|binding|mismatch",
	} {
		row := Row{Name: "x", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Rule: rule, Reportable: true,
			CleanupVerified: true}
		if EffectiveReportable(row) {
			t.Errorf("rule %q promoted to finding", rule)
		}
	}
	// Plain confirming row still reports.
	row := Row{Name: "x", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Rule: "canary_marker_match",
		Reportable: true, CleanupVerified: true}
	if !EffectiveReportable(row) {
		t.Error("confirming row demoted")
	}
}

func TestWave3LanePDisguisedMarkerAndSecretsNeverLeak(t *testing.T) {
	hex := "0123456789abcdef0123456789abcdef"
	details := []string{
		"b0la_canary_" + hex,
		"b0la canary " + hex,
		"b0la.canary." + hex,
		"%62%30%6ca-canary-" + hex,
		`b0la\u002dcanary\u002d` + hex,
		"ｂ０ｌａ-canary-" + hex,
		"session=abcdefgh12345678",
		"password is hunter2secret",
	}
	for _, detail := range details {
		rows := []Row{{Name: "x", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true,
			CleanupVerified: true, Detail: detail}}
		for name, out := range map[string]string{
			"md": Markdown(rows, "a", "b"), "html": HTML(rows, "a", "b"),
		} {
			for _, frag := range []string{hex, "abcdefgh12345678", "hunter2secret"} {
				if strings.Contains(out, frag) {
					t.Errorf("%s detail %q leaked %q", name, detail, frag)
				}
			}
		}
	}
}
