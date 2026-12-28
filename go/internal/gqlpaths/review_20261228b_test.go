package gqlpaths

// Adversarial review 2026-12-28 (second pass): an
// all-caps verb segment embedded in a camelCase field
// name (softDELETEInvoice, invoiceUPDATE,
// softUPDATEInvoice) matched neither the exact-case
// embedded alternative nor (for write verbs) any
// suffix alternative, so a state-changing query root
// was planned as a read and rendered into the aliased
// read query. Failing-first; positive controls pin
// past-tense all-caps listings staying reads.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func TestReview20261228bAllCapsEmbeddedVerbNotRead(t *testing.T) {
	writes := []string{
		"softDELETEInvoice", "invoiceDELETEById",
		"hardPURGEAccount", "invoiceUPDATE",
		"softUPDATEInvoice", "accountCREATE",
		"userCREATEAccount", "invoiceCANCELById",
		"postUNPUBLISH", "softUNDELETEInvoice",
	}
	for _, field := range writes {
		probes := Plan([]graphql.Entry{{
			Operation: "query", RootField: field, Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"},
		}})
		if len(probes) != 1 || !probes[0].StateChanging {
			t.Errorf("%s planned as read: %+v", field, probes)
			continue
		}
		if q, _, err := AliasedReadQuery(probes); err == nil {
			t.Errorf("%s rendered into read query %q", field, q)
		}
		// Mislabelled probe defence, as in the first pass.
		bad := []Probe{{Kind: KindDirect, Operation: "query",
			RootField: field, Endpoint: "/graphql",
			IDVariables: []string{"id"}}}
		if q, _, err := AliasedReadQuery(bad); err == nil {
			t.Errorf("mislabelled %s rendered into read query %q", field, q)
		}
	}
	// Positive controls: past-tense / noun all-caps
	// listings stay reads, and a plain read still renders.
	reads := []string{
		"invoiceUPDATED", "softUPDATEDInvoice",
		"invoiceDELETED", "invoiceCREATEDAt",
		"deletedInvoices", "invoice", "invoices",
	}
	for _, field := range reads {
		probes := Plan([]graphql.Entry{{
			Operation: "query", RootField: field, Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"},
		}})
		if len(probes) != 1 || probes[0].StateChanging {
			t.Errorf("read %s planned state-changing: %+v", field, probes)
		}
	}
	probes := Plan([]graphql.Entry{{
		Operation: "query", RootField: "invoice", Endpoint: "/graphql",
		Verdict: graphql.VerdictServed, IDVariables: []string{"id"},
	}})
	q, _, err := AliasedReadQuery(probes)
	if err != nil || !strings.Contains(q, "invoice(id: $id)") {
		t.Errorf("read render lost: %q err=%v", q, err)
	}
}
