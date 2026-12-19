package gqlpaths

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

// Hardening pins, 2026-12-19: delete naming embedded in a
// camelCase/snake field must never be planned (or rendered)
// as a read, while past-tense listing fields stay reads.
func TestDeleteNamingEmbeddedAndFalseFriends20261219(t *testing.T) {
	deletes := []string{
		"softDeleteInvoice", "hardDeleteUser", "bulkDeleteInvoices",
		"invoiceDeleteById", "batchRemoveInvoices", "forceDestroyInvoice",
		"eraseInvoice", "invoice_erase", "invoice_delete", "my_delete_check",
		"delete", "removeFromCart", "wipeCache", "dropInvoice",
		"DELETE_INVOICE", "DeleteInvoice", "purgeCache",
	}
	for _, field := range deletes {
		probes := Plan([]graphql.Entry{
			{Operation: "query", RootField: field, Endpoint: "/graphql",
				Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
			{Operation: "query", RootField: "invoice", Endpoint: "/graphql",
				Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		})
		var p *Probe
		for i := range probes {
			if probes[i].RootField == field {
				p = &probes[i]
			}
		}
		if p == nil || p.Kind != KindDeleteLike || !p.StateChanging {
			t.Errorf("query %s planned as %+v, want state-changing delete", field, p)
			continue
		}
		q, _, err := AliasedReadQuery(probes)
		if err != nil {
			t.Fatalf("query %s: aliased query err %v", field, err)
		}
		if strings.Contains(q, field+"(") {
			t.Errorf("delete-named query %s rendered into read query:\n%s", field, q)
		}
	}
	reads := []string{
		"deletedInvoices", "archivedPosts", "undeletedItems",
		"dropdownOptions", "invoiceRemover", "destroyerInfo",
	}
	for _, field := range reads {
		probes := Plan([]graphql.Entry{
			{Operation: "query", RootField: field, Endpoint: "/graphql",
				Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		})
		if len(probes) != 1 || probes[0].StateChanging || probes[0].Kind != KindDirect {
			t.Errorf("listing query %s planned as %+v, want direct read", field, probes)
		}
	}
	// A delete-ish mutation is state-changing whatever the kind label.
	probes := Plan([]graphql.Entry{
		{Operation: "mutation", RootField: "softDeleteInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictMutationMulti, IDVariables: []string{"id"}},
	})
	if len(probes) != 1 || probes[0].Kind != KindDeleteLike || !probes[0].StateChanging {
		t.Fatalf("softDelete mutation: %+v", probes)
	}
}

// The renderer must not trust Kind/StateChanging alone: a
// mislabelled mutation, subscription or delete-named probe
// handed straight to AliasedReadQuery is refused.
func TestAliasedReadQueryRefusesMislabelledProbes20261219(t *testing.T) {
	probes := []Probe{
		{Kind: KindDirect, Operation: "mutation", RootField: "updateInvoice",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: KindDirect, Operation: "Mutation", RootField: "renameInvoice",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: KindDirect, Operation: "query", RootField: "softDeleteInvoice",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: KindNode, Operation: "subscription", RootField: "node",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: KindNode, Operation: "query", RootField: "deleteNode",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: KindDirect, Operation: "query", RootField: "invoice",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
	}
	q, skipped, err := AliasedReadQuery(probes)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"updateInvoice", "renameInvoice",
		"softDeleteInvoice", "deleteNode", "node("} {
		if strings.Contains(q, banned) {
			t.Errorf("mislabelled probe %s rendered:\n%s", banned, q)
		}
	}
	if !strings.Contains(q, "p_invoice: invoice(id: $id)") {
		t.Fatalf("legit read missing:\n%s", q)
	}
	if len(skipped) != 5 {
		t.Fatalf("skipped=%v want 5", skipped)
	}
}

// One aliased query can only be sent to one endpoint: paths
// recorded on another endpoint are skipped and named, never
// silently mixed in (attribution would be wrong and a
// refusal on the wrong endpoint reads as a fix).
func TestAliasedReadQuerySingleEndpoint20261219(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "mutation", RootField: "deleteInvoice", Endpoint: "/other",
			Verdict: graphql.VerdictMutationMulti, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "invoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "node", Endpoint: "/api/graphql",
			Verdict: graphql.VerdictNodeGlobalIDServed, NodeField: true,
			IDVariables: []string{"id"}},
		{Operation: "query", RootField: "user", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
	})
	q, skipped, err := AliasedReadQuery(probes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q, "invoice(id: $id)") || !strings.Contains(q, "user(id: $id)") {
		t.Fatalf("same-endpoint reads missing:\n%s", q)
	}
	if strings.Contains(q, "node(") {
		t.Fatalf("other-endpoint node mixed into query:\n%s", q)
	}
	joined := strings.Join(skipped, ";")
	if !strings.Contains(joined, "node") || !strings.Contains(joined, "/api/graphql") {
		t.Fatalf("skipped does not name node endpoint: %v", skipped)
	}
}

// Relay arg names are canonical (node id:, nodes ids:); the
// recorded variable name is only a fallback, and an invalid
// variable name never blocks a valid one behind it.
func TestNodeNodesArgNames20261219(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "node", Endpoint: "/graphql",
			Verdict: graphql.VerdictNodeGlobalIDServed, NodeField: true,
			IDVariables: []string{"globalId", "id"}},
		{Operation: "query", RootField: "nodes", Endpoint: "/graphql",
			Verdict: graphql.VerdictNodeGlobalIDServed, NodeField: true,
			IDVariables: []string{"globalIds", "ids"}},
		{Operation: "query", RootField: "invoice", Endpoint: "/graphql",
			Verdict:     graphql.VerdictServed,
			IDVariables: []string{"invoiceId", "id"}},
		{Operation: "query", RootField: "record", Endpoint: "/graphql",
			Verdict:     graphql.VerdictServed,
			IDVariables: []string{"id){secret", "recordId"}},
	})
	q, _, err := AliasedReadQuery(probes)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"p_node: node(id: $id)", "p_nodes: nodes(ids: [$id])",
		"p_invoice: invoice(id: $id)", "p_record: record(recordId: $id)",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("query missing %q:\n%s", want, q)
		}
	}
	if strings.Contains(q, "secret") {
		t.Fatalf("invalid variable name leaked into query:\n%s", q)
	}
}

// Plan output is printed in reports: endpoint query strings,
// userinfo and control characters must not ride along, while
// distinct hosts stay distinct endpoints.
func TestPlanEndpointSecretScrub20261219(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "invoice",
			Endpoint:      "https://user:pass@a.example/graphql?token=SECRET#frag",
			Verdict:       graphql.VerdictServed,
			IDVariables:   []string{"id", "SECRET-VALUE-123"},
			GlobalIDTypes: []string{"Invoice", "bad type SECRET"}},
		{Operation: "query", RootField: "invoice",
			Endpoint:    "https://a.example/graphql?token=OTHER",
			Verdict:     graphql.VerdictServed,
			IDVariables: []string{"id"}},
		{Operation: "query", RootField: "invoice",
			Endpoint:    "https://b.example/graphql",
			Verdict:     graphql.VerdictServed,
			IDVariables: []string{"id"}},
		{Operation: "query", RootField: "user",
			Endpoint:    "/graphql?api_key=SECRET\nInjected: x",
			Verdict:     graphql.VerdictServed,
			IDVariables: []string{"id"}},
	})
	if len(probes) != 3 {
		t.Fatalf("probes=%d want 3 (token-only difference deduped, hosts distinct): %+v",
			len(probes), probes)
	}
	blob := Summary(probes)
	for _, p := range probes {
		blob += p.Endpoint + p.RootField + p.Signal + p.Proof +
			strings.Join(p.IDVariables, ",") + strings.Join(p.GlobalIDTypes, ",")
		if strings.ContainsAny(p.Endpoint, "?#\n\r") {
			t.Errorf("endpoint not scrubbed: %q", p.Endpoint)
		}
	}
	for _, secret := range []string{"SECRET", "pass", "Injected"} {
		if strings.Contains(blob, secret) {
			t.Errorf("plan output leaks %q:\n%s", secret, blob)
		}
	}
}

// Introspection labelling must never mask a mutation or a
// delete; subscriptions are planned but never rendered as
// reads; operation casing/whitespace is normalised.
func TestIntrospectionDoesNotMaskMutation20261219(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "mutation", RootField: "__schema", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, Introspection: true,
			IDVariables: []string{"id"}},
		{Operation: "mutation", RootField: "deleteInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictMutationMulti, Introspection: true,
			IDVariables: []string{"id"}},
		{Operation: "query", RootField: "deleteInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, Introspection: true,
			IDVariables: []string{"id"}},
		{Operation: "subscription", RootField: "invoiceUpdated", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: " Mutation ", RootField: " updateInvoice ", Endpoint: "/graphql",
			Verdict: graphql.VerdictMutationMulti, IDVariables: []string{"id"}},
		{Operation: "QUERY", RootField: "invoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
	})
	byKey := map[string]Probe{}
	for _, p := range probes {
		byKey[p.Operation+" "+p.RootField] = p
	}
	if p := byKey["mutation __schema"]; !p.StateChanging {
		t.Errorf("mutation __schema labelled read-only: %+v", p)
	}
	if p := byKey["mutation deleteInvoice"]; p.Kind != KindDeleteLike || !p.StateChanging {
		t.Errorf("introspection masked delete mutation: %+v", p)
	}
	if p := byKey["query deleteInvoice"]; p.Kind != KindDeleteLike || !p.StateChanging {
		t.Errorf("introspection masked delete query: %+v", p)
	}
	if p := byKey["subscription invoiceUpdated"]; p.Kind != KindSubscription || p.StateChanging {
		t.Errorf("subscription planned as %+v", p)
	}
	if p := byKey["mutation updateInvoice"]; !p.StateChanging {
		t.Errorf("cased/padded mutation not normalised: %+v (keys %v)", p, byKey)
	}
	if _, ok := byKey["query invoice"]; !ok {
		t.Errorf("cased QUERY not normalised: %v", byKey)
	}
	q, _, err := AliasedReadQuery(probes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(q, "invoiceUpdated") || strings.Contains(q, "updateInvoice") {
		t.Fatalf("subscription/mutation rendered:\n%s", q)
	}
}

// Coverage is per endpoint: testing one endpoint's path says
// nothing about the same field on another endpoint, and a
// bare key never covers an endpoint-qualified path.
func TestCoverageEndpointSeparation20261219(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "invoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "invoice", Endpoint: "/api/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "mutation", RootField: "deleteInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictMutationMulti, IDVariables: []string{"id"}},
	})
	c := CoverageOf(probes, map[string]bool{"query invoice /graphql": true})
	if c.Tested != 1 || len(c.Untested) != 2 || !c.PartialFixRisk {
		t.Fatalf("coverage: %+v", c)
	}
	c = CoverageOf(probes, map[string]bool{"query invoice": true})
	if c.Tested != 0 || c.PartialFixRisk {
		t.Fatalf("bare key covered endpoint paths: %+v", c)
	}
	c = CoverageOf(probes, map[string]bool{
		"query invoice /graphql": true, "query invoice /api/graphql": true,
		"mutation deleteInvoice /graphql": true, "query ghost /graphql": true,
	})
	if c.Tested != 3 || len(c.Untested) != 0 || c.PartialFixRisk {
		t.Fatalf("full coverage: %+v", c)
	}
	// Bare key still covers an endpoint-less probe.
	bare := Plan([]graphql.Entry{
		{Operation: "query", RootField: "invoice",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
	})
	if c := CoverageOf(bare, map[string]bool{"query invoice": true}); c.Tested != 1 {
		t.Fatalf("bare coverage: %+v", c)
	}
}

// FilterType follows decoded global-ID types even when the
// field name does not name the type, and never keeps
// introspection.
func TestFilterTypeGlobalIDAndSegments20261219(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "record", Endpoint: "/graphql",
			Verdict: graphql.VerdictGlobalIDServed, IDVariables: []string{"id"},
			GlobalIDTypes: []string{" invoice "}},
		{Operation: "query", RootField: "invoices", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "invoice2", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "__schema", Endpoint: "/graphql",
			Verdict: graphql.VerdictIntrospectionServed, Introspection: true,
			GlobalIDTypes: []string{"Invoice"}},
		{Operation: "query", RootField: "node", Endpoint: "/graphql",
			Verdict: graphql.VerdictNodeGlobalIDServed, NodeField: true,
			IDVariables: []string{"id"}, GlobalIDTypes: []string{"User"}},
	})
	got := FilterType(probes, "Invoices")
	fields := map[string]bool{}
	for _, p := range got {
		fields[p.RootField] = true
		if p.Kind == KindIntrospect {
			t.Fatalf("introspection kept: %+v", got)
		}
	}
	for _, want := range []string{"record", "invoices", "invoice2", "node"} {
		if !fields[want] {
			t.Errorf("FilterType(Invoices) dropped %s: %+v", want, got)
		}
	}
}

// Alias collisions resolve uniquely, fragment/directive
// selection fields are refused, duplicate selections fold.
func TestAliasedQueryAliasCollisionsAndFields20261219(t *testing.T) {
	probes := []Probe{
		{Kind: KindDirect, Operation: "query", RootField: "invoice",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: KindDirect, Operation: "query", RootField: "invoice_2",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: KindDirect, Operation: "query", RootField: "invoice",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
	}
	q, _, err := AliasedReadQueryFields(probes, []string{"id", "body", "id", "__typename"})
	if err != nil {
		t.Fatal(err)
	}
	aliases := map[string]bool{}
	for _, line := range strings.Split(q, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, ":"); i > 0 && strings.HasPrefix(line, "p_") {
			alias := line[:i]
			if aliases[alias] {
				t.Fatalf("duplicate alias %s:\n%s", alias, q)
			}
			aliases[alias] = true
		}
	}
	if len(aliases) != 3 {
		t.Fatalf("aliases=%v:\n%s", aliases, q)
	}
	if !strings.Contains(q, "{ id body __typename }") {
		t.Fatalf("selection not folded/kept:\n%s", q)
	}
	for _, bad := range []string{"... on Invoice", "@include(if: true)",
		"id } mutation { deleteInvoice", "9lives", ""} {
		if _, _, err := AliasedReadQueryFields(probes, []string{bad}); err == nil {
			t.Errorf("selection field %q accepted", bad)
		}
	}
	q, _, err = AliasedReadQueryFields(probes, nil)
	if err != nil || !strings.Contains(q, "{ id }") {
		t.Fatalf("nil fields default: %v\n%s", err, q)
	}
	// Skipped labels carry no control characters (log safety).
	_, skipped, _ := AliasedReadQuery([]Probe{
		{Kind: KindDirect, Operation: "query", RootField: "x\nInjected",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: KindDirect, Operation: "query", RootField: "invoice",
			Endpoint: "/graphql", IDVariables: []string{"id"}},
	})
	if strings.Contains(strings.Join(skipped, ";"), "\n") {
		t.Fatalf("skipped label carries newline: %q", skipped)
	}
}

// Plan order is input-order independent, entry slices are
// copied, and empty input stays empty and honest.
func TestPlanDeterministicAndCopyIsolation20261219(t *testing.T) {
	base := []graphql.Entry{
		{Operation: "query", RootField: "deleteInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "subscription", RootField: "deleteInvoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "invoice", Endpoint: "/b",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"},
			GlobalIDTypes: []string{"Invoice"}},
		{Operation: "query", RootField: "invoice", Endpoint: "/a",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"}},
	}
	rev := make([]graphql.Entry, len(base))
	for i, e := range base {
		rev[len(base)-1-i] = e
	}
	if a, b := Plan(base), Plan(rev); !reflect.DeepEqual(a, b) {
		t.Fatalf("plan depends on input order:\n%+v\n%+v", a, b)
	}
	entry := graphql.Entry{Operation: "query", RootField: "invoice",
		Endpoint: "/graphql", Verdict: graphql.VerdictServed,
		IDVariables: []string{"id"}, GlobalIDTypes: []string{"Invoice"}}
	probes := Plan([]graphql.Entry{entry})
	entry.IDVariables[0] = "mutated"
	entry.GlobalIDTypes[0] = "Mutated"
	if probes[0].IDVariables[0] != "id" || probes[0].GlobalIDTypes[0] != "Invoice" {
		t.Fatalf("probe shares entry slices: %+v", probes[0])
	}
	if got := Plan(nil); len(got) != 0 || !strings.Contains(Summary(got), "0 path(s)") {
		t.Fatalf("empty plan: %+v %q", got, Summary(got))
	}
	if _, _, err := AliasedReadQuery(nil); err == nil {
		t.Fatal("empty plan rendered a query")
	}
}
