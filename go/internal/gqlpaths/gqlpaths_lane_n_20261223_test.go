package gqlpaths

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

// Lane N (2026-12-23): operation authority. Unknown /
// persisted / empty operations were planned as direct
// reads (empty even rendered), and write-named queries
// (updateInvoice, cancelInvoice, createInvoice) rendered
// into the aliased read query although delete-named
// queries were already state-changing.
func TestLaneNOperationAuthority(t *testing.T) {
	for _, e := range []graphql.Entry{
		{Operation: "persisted", RootField: "(persisted-query)", Endpoint: "/graphql"},
		{Operation: "persisted", RootField: "node", Endpoint: "/graphql", NodeField: true, IDVariables: []string{"id"}},
		{Operation: "", RootField: "invoice", Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Operation: "bogus", RootField: "invoice", Endpoint: "/graphql", IDVariables: []string{"id"}},
	} {
		p := Plan([]graphql.Entry{e})
		if len(p) != 1 || p[0].Kind != KindUnknown || !p[0].StateChanging {
			t.Errorf("entry %+v planned %+v, want unknown state-changing", e, p)
		}
		if q, _, err := AliasedReadQuery(p); err == nil {
			t.Errorf("entry %+v rendered into read query:\n%s", e, q)
		}
	}
	// Mutation node stays state-changing (pin).
	p := Plan([]graphql.Entry{{Operation: "mutation", RootField: "node", Endpoint: "/graphql", NodeField: true, IDVariables: []string{"id"}}})
	if len(p) != 1 || p[0].Kind != KindMutation || !p[0].StateChanging {
		t.Fatalf("mutation node = %+v", p)
	}
	// Delete-named query stays state-changing and unrendered (pin).
	p = Plan([]graphql.Entry{{Operation: "query", RootField: "deleteInvoice", Endpoint: "/graphql", IDVariables: []string{"id"}}})
	if len(p) != 1 || p[0].Kind != KindDeleteLike || !p[0].StateChanging {
		t.Fatalf("delete query = %+v", p)
	}
	if q, _, err := AliasedReadQuery(p); err == nil {
		t.Fatalf("delete query rendered:\n%s", q)
	}
}

func TestLaneNWriteNamedQueryNotRead(t *testing.T) {
	writes := []string{
		"updateInvoice", "cancelInvoice", "createInvoice", "editInvoice",
		"invoiceUpdate", "invoice_cancel", "revokeToken", "transferFunds",
		"softUpdateInvoice", "UPDATE_INVOICE", "invoicePurge", "invoiceArchive",
	}
	for _, field := range writes {
		p := Plan([]graphql.Entry{{Operation: "query", RootField: field, Endpoint: "/graphql", IDVariables: []string{"id"}}})
		if len(p) != 1 || !p[0].StateChanging {
			t.Errorf("query %s planned %+v, want state-changing", field, p)
			continue
		}
		if q, _, err := AliasedReadQuery(p); err == nil {
			t.Errorf("query %s rendered into read query:\n%s", field, q)
		}
		// Mislabelled probe must also be refused at render.
		mis := []Probe{{Kind: KindDirect, Operation: "query", RootField: field, Endpoint: "/graphql", IDVariables: []string{"id"}}}
		if q, _, err := AliasedReadQuery(mis); err == nil && strings.Contains(q, field) {
			t.Errorf("mislabelled %s rendered:\n%s", field, q)
		}
	}
	reads := []string{
		"invoice", "createdAt", "updatedAt", "cancelledInvoices",
		"paymentMethods", "settings", "address", "changeLog",
		"archivedPosts", "deletedInvoices", "editorial", "senderInfo",
	}
	for _, field := range reads {
		p := Plan([]graphql.Entry{{Operation: "query", RootField: field, Endpoint: "/graphql", IDVariables: []string{"id"}}})
		if len(p) != 1 || p[0].StateChanging || p[0].Kind != KindDirect {
			t.Errorf("query %s planned %+v, want direct read", field, p)
		}
	}
	// Empty-operation probe hand-built as direct must not render.
	mis := []Probe{{Kind: KindDirect, Operation: "", RootField: "invoice", Endpoint: "/graphql", IDVariables: []string{"id"}}}
	if q, _, err := AliasedReadQuery(mis); err == nil {
		t.Errorf("empty-operation probe rendered:\n%s", q)
	}
}
