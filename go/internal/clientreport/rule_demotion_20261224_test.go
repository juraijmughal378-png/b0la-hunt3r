package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Lane AY (2026-12-24): a hand-edited matrix row claiming
// CONFIRMED + reportable beside a known non-confirming
// rule (binding downgrade / shared baseline) must not
// count or render as reportable in the client report —
// matrixreport already demotes it; this surface counted
// the raw flag.
func TestClientReportMatrixNonConfirmingRuleDemoted(t *testing.T) {
	rows := []matrixreport.Row{
		{Name: "gql", Kind: "read", Method: "POST", Verdict: "CONFIRMED",
			Class: "object_read", Rule: "graphql_binding_mismatch",
			Reportable: true, CleanupVerified: true, Detail: "downgraded"},
		{Name: "shared", Kind: "read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Rule: "shared-baseline",
			Candidate: true, CleanupVerified: true, Detail: "shared"},
		{Name: "real", Kind: "read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Rule: "canary_marker_match",
			Reportable: true, CleanupVerified: true, Detail: "proven"},
	}
	r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack()}, Matrix: rows})
	if err != nil {
		t.Fatal(err)
	}
	rep, cand, _, _, _ := r.matrixCounts()
	if rep != 1 || cand != 0 {
		t.Fatalf("matrixCounts reportable=%d candidates=%d, want 1/0", rep, cand)
	}
	md := Markdown(r)
	if !strings.Contains(md, "1 reportable, 0 candidate") {
		t.Errorf("markdown counts relabelled row as reportable:\n%s", md)
	}
	// The demoted rows render Reportable/Candidate = no.
	for _, name := range []string{"gql", "shared"} {
		for _, line := range strings.Split(md, "\n") {
			if strings.Contains(line, "| "+name+" |") &&
				!strings.Contains(line, "| no | no |") {
				t.Errorf("row %s renders reportable/candidate yes: %s", name, line)
			}
		}
	}
	html := HTML(r)
	if strings.Contains(html, "2 reportable") || strings.Contains(html, "3 reportable") {
		t.Errorf("html counts relabelled row as reportable")
	}
}

// A hand-built taxonomy input whose pack claims confirmed
// beside a non-confirming rule is excluded, never
// classified or counted in a family.
func TestTaxonomyNonConfirmingRuleExcluded(t *testing.T) {
	p := bolaPack()
	p.Oracle.Rule = "graphql_binding_mismatch"
	inputs := []TaxonomyFindingInput{{
		Finding: Finding{Pack: p, Class: "object_read"},
		Descriptor: bolataxonomy.Descriptor{
			Method: "GET", Path: "/api/notes/{id}",
			IdentifierLocation: bolataxonomy.LocationPath,
			ActionKind:         bolataxonomy.ActionRead,
			PrivilegeDirection: bolataxonomy.DirectionHorizontal,
		},
	}}
	m := buildTaxonomyModel(inputs)
	if len(m.rows) != 0 || len(m.excluded) != 1 || m.summary.Total != 0 {
		t.Fatalf("rows=%d excluded=%d total=%d, want 0/1/0",
			len(m.rows), len(m.excluded), m.summary.Total)
	}
}
