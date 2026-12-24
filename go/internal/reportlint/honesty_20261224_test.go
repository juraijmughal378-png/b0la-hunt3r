package reportlint

import (
	"strings"
	"testing"
)

// Lane BD 2026-12-24: a report finding that carries the
// oracle rule must not relabel a downgrade/refusal as
// CONFIRMED (or bury a confirming rule under a refusal).
// The shared rule sets live in proofcontract; unknown
// free-text rules bind nothing, as on every other surface.

func honestyFinding(verdict, rule string) Finding {
	return Finding{
		ID: "F-1", Title: "Cross-account order read",
		Class: "object_read", Verdict: verdict, Rule: rule,
		Severity: "high", Endpoint: "/api/orders/{id}",
		OwnerIdentity: "owner-a", AttackerIdentity: "attacker-b",
		CanaryProof: true, SecondCleanRun: true,
		UnauthenticatedCtrl: true,
		EvidenceRefs:        []string{"evidence/f-1.json"},
		FixRecommendation:   "Check object ownership server-side on every order read.",
		TaxonomyFamily:      "direct-object",
	}
}

func TestHonestyRuleVerdictMismatch(t *testing.T) {
	cases := []struct {
		name    string
		verdict string
		rule    string
		code    string // "" = no rule issue, report passes
	}{
		{"binding downgrade confirmed", "CONFIRMED", "graphql_binding_mismatch", CodeNonConfirmingRuleConfirmed},
		{"shared baseline confirmed", "CONFIRMED", "shared_baseline", CodeNonConfirmingRuleConfirmed},
		{"refusal confirmed variant spelling", "confirmed", "Access-Refused", CodeNonConfirmingRuleConfirmed},
		{"confirming rule buried", "NOT_CONFIRMED", "canary_marker_match", CodeConfirmingRuleNotConfirmed},
		{"confirming rule inconclusive", "INCONCLUSIVE", "function_privileged_proof", CodeConfirmingRuleNotConfirmed},
		{"confirming rule confirmed", "CONFIRMED", "canary_marker_match", ""},
		{"non-confirming inconclusive", "INCONCLUSIVE", "graphql_binding_mismatch", ""},
		{"non-confirming not confirmed", "NOT_CONFIRMED", "access_refused", ""},
		{"unknown rule confirmed free text", "CONFIRMED", "operator prose rule", ""},
		{"no rule confirmed", "CONFIRMED", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := Document{Title: "Report", Findings: []Finding{honestyFinding(tc.verdict, tc.rule)}}
			res := Lint(doc)
			if tc.code == "" {
				if !res.Pass() {
					t.Fatalf("want pass, issues=%+v", res.Issues)
				}
				return
			}
			if res.Pass() || !res.HasCode(tc.code) {
				t.Fatalf("want error %s, pass=%v issues=%+v", tc.code, res.Pass(), res.Issues)
			}
		})
	}
}

func TestHonestySARIFNotAFinding(t *testing.T) {
	doc := Document{Title: "Report", Findings: []Finding{honestyFinding("CONFIRMED", "shared_baseline")}}
	data, err := Lint(doc).MarshalSARIFJSON()
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{`"isFinding": false`, `"authenticatedFinding": false`} {
		if !strings.Contains(out, want) {
			t.Fatalf("sarif missing %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, `"isFinding": true`) || strings.Contains(out, `"authenticatedFinding": true`) {
		t.Fatalf("sarif overclaims:\n%s", out)
	}
}
