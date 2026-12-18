package gqlpaths

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func FuzzPlanAliasedQuery(f *testing.F) {
	f.Add("query", "invoice", "id")
	f.Add("mutation", "deleteInvoice", "id")
	f.Add("query", "node", "id")
	f.Add("query", "x){secret", "id")
	f.Fuzz(func(t *testing.T, op, field, idVar string) {
		probes := Plan([]graphql.Entry{
			{Operation: op, RootField: field, Endpoint: "/graphql",
				Verdict: graphql.VerdictServed, IDVariables: []string{idVar}},
			{Operation: "query", RootField: "node", Endpoint: "/graphql",
				Verdict: graphql.VerdictNodeGlobalIDServed, NodeField: true,
				IDVariables: []string{"id"}},
		})
		for _, p := range probes {
			if p.Proof == "" {
				t.Fatalf("probe without proof: %+v", p)
			}
			if p.Operation == "mutation" && !p.StateChanging {
				t.Fatalf("mutation not state-changing: %+v", p)
			}
		}
		q, _, err := AliasedReadQuery(probes)
		if err == nil && strings.Contains(q, "mutation") {
			t.Fatalf("mutation in read query:\n%s", q)
		}
		_ = Summary(probes)
		_ = CoverageOf(probes, map[string]bool{})
	})
}
