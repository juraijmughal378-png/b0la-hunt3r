package gqlpaths

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func entries() []graphql.Entry {
	return []graphql.Entry{
		{Operation: "query", RootField: "invoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "node", Endpoint: "/graphql",
			Verdict: graphql.VerdictNodeGlobalIDServed, NodeField: true,
			IDVariables: []string{"id"}, GlobalIDTypes: []string{"Invoice"}},
		{Operation: "mutation", RootField: "deleteInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictMutationMulti, IDVariables: []string{"id"}},
		{Operation: "mutation", RootField: "updateInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictMutationMulti, IDVariables: []string{"input"}},
		{Operation: "query", RootField: "__schema", Endpoint: "/graphql",
			Verdict: graphql.VerdictIntrospectionServed, Introspection: true},
		{Operation: "query", RootField: "invoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}}, // dup
	}
}

func TestPlanOrdersDeleteAndNodeFirst(t *testing.T) {
	probes := Plan(entries())
	if len(probes) != 5 {
		t.Fatalf("probes=%d want 5 (dedup): %+v", len(probes), probes)
	}
	if probes[0].Kind != KindDeleteLike || !probes[0].StateChanging {
		t.Fatalf("first probe: %+v", probes[0])
	}
	if probes[1].Kind != KindNode {
		t.Fatalf("second probe: %+v", probes[1])
	}
	for _, p := range probes {
		if p.Proof == "" {
			t.Errorf("probe %s has no proof requirement", p.RootField)
		}
	}
	if !strings.Contains(Summary(probes), "state-changing") {
		t.Fatalf("summary: %s", Summary(probes))
	}
}

func TestAliasedReadQueryExcludesMutations(t *testing.T) {
	q, skipped, err := AliasedReadQuery(Plan(entries()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q, "p_node: node(id: $id)") ||
		!strings.Contains(q, "p_invoice: invoice(id: $id)") {
		t.Fatalf("query:\n%s", q)
	}
	if strings.Contains(q, "deleteInvoice") || strings.Contains(q, "mutation") {
		t.Fatalf("mutation rendered into read query:\n%s", q)
	}
	if len(skipped) != 3 {
		t.Fatalf("skipped=%v want 3", skipped)
	}
}

func TestAliasedReadQueryRejectsInjectedFieldNames(t *testing.T) {
	probes := []Probe{{Kind: KindDirect, Operation: "query",
		RootField: "invoice){secret", IDVariables: []string{"id"}}}
	if _, _, err := AliasedReadQuery(probes); err == nil {
		t.Fatal("injected field name rendered")
	}
}

func TestCoverageNamesPartialFixGap(t *testing.T) {
	probes := Plan(entries())
	c := CoverageOf(probes, map[string]bool{"query invoice /graphql": true})
	if !c.PartialFixRisk || c.Tested != 1 || len(c.Untested) != 4 {
		t.Fatalf("coverage: %+v", c)
	}
	foundNode := false
	for _, p := range c.Untested {
		if p.Kind == KindNode {
			foundNode = true
		}
	}
	if !foundNode {
		t.Fatal("untested node path not named")
	}
}

func TestCrossServedJumpsQueueRefusedSinks(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "aaa", Verdict: graphql.VerdictRefusedOnly,
			IDVariables: []string{"id"}},
		{Operation: "query", RootField: "zzz", Verdict: graphql.VerdictCrossIDServed,
			IDVariables: []string{"id"}},
	})
	if probes[0].RootField != "zzz" {
		t.Fatalf("cross-served should lead: %+v", probes)
	}
}

func TestFilterType(t *testing.T) {
	probes := FilterType(Plan(entries()), "Invoice")
	kinds := map[string]bool{}
	for _, p := range probes {
		kinds[p.Kind] = true
		if p.Kind == KindIntrospect {
			t.Fatal("introspection kept in type filter")
		}
	}
	if !kinds[KindNode] || !kinds[KindDeleteLike] || !kinds[KindDirect] {
		t.Fatalf("filtered kinds: %v (%+v)", kinds, probes)
	}
	if got := FilterType(Plan(entries()), ""); len(got) != 5 {
		t.Fatalf("empty type changed plan: %d", len(got))
	}
}

func TestMutationNodeAndDeleteQueryAreStateChanging(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "mutation", RootField: "node", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, NodeField: true, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "deleteInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "abuserReport", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
	})
	for _, p := range probes {
		if p.RootField == "node" && !p.StateChanging {
			t.Fatalf("mutation node not state-changing: %+v", p)
		}
		if p.RootField == "deleteInvoice" && !p.StateChanging {
			t.Fatalf("delete-named query not state-changing: %+v", p)
		}
	}
	if got := FilterType(probes, "User"); len(got) != 0 {
		t.Fatalf("FilterType User kept abuserReport: %+v", got)
	}
	q, _, err := AliasedReadQueryFields(probes, []string{"id", "body"})
	if err == nil && strings.Contains(q, "deleteInvoice") {
		t.Fatalf("delete query rendered:\n%s", q)
	}
	if _, _, err := AliasedReadQueryFields(probes, []string{"id){secret"}); err == nil {
		t.Fatal("injected selection field accepted")
	}
}
