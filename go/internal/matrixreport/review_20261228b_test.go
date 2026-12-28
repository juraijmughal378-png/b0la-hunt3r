package matrixreport

import (
	"strings"
	"testing"
)

// Review 2026-12-28 second pass.
//
//  1. nonConfirmingRule never got the mid-word invisible
//     fix its sibling surfaces did: foldDisguise turned an
//     invisible rune into a separator, so
//     "acce\u200bss_refused" normalised to the unknown
//     "acce_ss_refused" and a relabelled downgraded row
//     counted as a reportable finding, though a reviewer
//     reads access_refused. Blank fillers (U+3164) split
//     it the same way.
//  2. scrubText stripped only some format characters
//     before labelledRe ran, so a secret label carrying a
//     soft hyphen / word joiner / tag character
//     ("pass\u00adword=...") matched no label and the
//     value reached the client report; an entity
//     separator without its semicolon ("password&#61...")
//     renders as '=' in HTML/Markdown but matched neither.
func TestReview20261228bMidWordInvisibleRuleDemoted(t *testing.T) {
	for _, rule := range []string{
		"acce\u200bss_refused",
		"acce\u200dss_refused",
		"acce\u00adss_refused",
		"acce\ufeffss_refused",
		"acce\u2060ss_refused",
		"acce\U000e0073ss_refused",
		"acce\u3164ss_refused",
		"shared_base\u200bline",
		"shared\u200bbaseline",
	} {
		row := Row{Name: "read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Rule: rule,
			Reportable: true, Candidate: true, CleanupVerified: true}
		if EffectiveReportable(row) || EffectiveCandidate(row) {
			t.Errorf("rule %q: reportable=%v candidate=%v, want demoted",
				rule, EffectiveReportable(row), EffectiveCandidate(row))
		}
		if out := Markdown([]Row{row}, "alice", "bob"); !strings.Contains(out, "Reportable findings: 0") {
			t.Errorf("rule %q counted as finding\n%s", rule, out)
		}
	}
	// Positive controls: confirming/free-text/absent rules
	// still report.
	for _, rule := range []string{"canary_marker_match", "operator prose", ""} {
		row := Row{Name: "read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Rule: rule,
			Reportable: true, CleanupVerified: true}
		if !EffectiveReportable(row) {
			t.Errorf("rule %q: genuine finding demoted", rule)
		}
	}
}

func TestReview20261228bInvisibleLabelSecretsRedacted(t *testing.T) {
	rows := []Row{{
		Name: "read", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: true,
		Detail: "pass\u00adword=hunter2secret " +
			"api\u2060_key=keyvalue99 " +
			"tok\U000e0065en=tokvalue88 " +
			"password&#61shhhvalue77 " +
			"client_secret&#x3dquietvalue66",
	}}
	for name, out := range map[string]string{
		"markdown": Markdown(rows, "alice", "bob"),
		"html":     HTML(rows, "alice", "bob"),
	} {
		for _, leaked := range []string{
			"hunter2secret", "keyvalue99", "tokvalue88",
			"shhhvalue77", "quietvalue66",
		} {
			if strings.Contains(out, leaked) {
				t.Errorf("%s leaks invisible-label secret %q\n%s", name, leaked, out)
			}
		}
		if !strings.Contains(out, "redacted") {
			t.Errorf("%s: invisible-label secrets should be visibly redacted\n%s", name, out)
		}
	}
	// Positive control: ordinary prose still renders.
	prose := Markdown([]Row{{
		Name: "login check", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true,
		Detail:          "password reset required; token refresh scheduled",
	}}, "alice", "bob")
	if !strings.Contains(prose, "password reset required") ||
		!strings.Contains(prose, "token refresh scheduled") {
		t.Errorf("ordinary prose over-redacted\n%s", prose)
	}
}
