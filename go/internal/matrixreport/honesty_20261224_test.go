package matrixreport

import (
	"strings"
	"testing"
)

// Lane AR 2026-12-24: matrix-report honesty. A known
// non-confirming rule (binding downgrade, shared
// baseline, refusal) beside a hand-edited CONFIRMED +
// reportable row must not render as a finding — the same
// relabel hole proofcontract/packnegtest closed today.
// Triage rows must show their rule (shared/binding
// reasons were invisible in the checks table), findings
// must flag unverified cleanup on the finding itself, and
// both formats must state the report is rendered from
// supplied matrix JSON, not a signed evidence pack.

func TestHonestyNonConfirmingRuleDemotesReportable(t *testing.T) {
	for _, rule := range []string{
		"graphql_binding_mismatch", "function_binding_unbound",
		"request_binding_mismatch", "object_binding_mismatch",
		"proof_value_unbound", "shared_baseline",
		"access_refused", "systematic_refusal",
		"GraphQL-Binding-Mismatch", // spelling variant binds too
	} {
		rows := []Row{{
			Name: "doc read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Rule: rule, Reportable: true,
			CleanupVerified: true, Detail: "hand-edited",
		}}
		for name, out := range map[string]string{
			"md":   Markdown(rows, "alice", "bob"),
			"html": HTML(rows, "alice", "bob"),
		} {
			if !strings.Contains(out, "Reportable findings: 0") &&
				!strings.Contains(out, "Reportable findings: 0<") {
				t.Errorf("%s rule %s: still counts a finding:\n%s", name, rule, out)
			}
			if strings.Contains(out, "### doc read") ||
				strings.Contains(out, "<h3>doc read") {
				t.Errorf("%s rule %s: rendered as finding section", name, rule)
			}
		}
	}
	// A confirming rule still reports.
	rows := []Row{{
		Name: "doc read", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Rule: "canary_marker_match",
		Reportable: true, CleanupVerified: true,
	}}
	if out := Markdown(rows, "alice", "bob"); !strings.Contains(out, "Reportable findings: 1") {
		t.Errorf("confirming rule demoted:\n%s", out)
	}
	// Unknown free-text rule binds nothing (legacy).
	rows[0].Rule = "operator prose rule"
	if out := Markdown(rows, "alice", "bob"); !strings.Contains(out, "Reportable findings: 1") {
		t.Errorf("unknown rule demoted:\n%s", out)
	}
}

func TestHonestyRuleVisibleAndAuthenticityLabel(t *testing.T) {
	rows := []Row{
		{Name: "shared doc", Method: "GET", Verdict: "INCONCLUSIVE",
			Rule: "shared_baseline", CleanupVerified: true,
			Detail: "declared shared with bob in the plan (shared_with); no traffic was sent"},
		{Name: "bound doc", Method: "POST", Verdict: "INCONCLUSIVE",
			Rule: "graphql_binding_mismatch", CleanupVerified: true,
			Detail: "second run bound a different object"},
		{Name: "real finding", Method: "PUT", Verdict: "CONFIRMED",
			Class: "object_write", Rule: "state_altered_by_other",
			Reportable: true, CleanupVerified: false,
			Detail: "altered twice; restore failed on run 2"},
	}
	for name, out := range map[string]string{
		"md":   Markdown(rows, "alice", "bob"),
		"html": HTML(rows, "alice", "bob"),
	} {
		for _, want := range []string{
			"shared_baseline", "graphql_binding_mismatch",
			"state_altered_by_other",
			"not a signed evidence pack",
			"authenticity is not verified by this report",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		if strings.Contains(out, "signature verified") ||
			strings.Contains(out, "authenticity is verified") {
			t.Errorf("%s overclaims authenticity", name)
		}
		// Cleanup failure flagged on the finding itself,
		// not only in the cleanup section.
		idx := strings.Index(out, "real finding")
		rest := out[idx:]
		if !strings.Contains(rest, "Cleanup unverified for this finding") {
			t.Errorf("%s finding does not flag unverified cleanup", name)
		}
	}
}
