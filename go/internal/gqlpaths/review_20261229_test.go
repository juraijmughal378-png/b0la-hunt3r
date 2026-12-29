package gqlpaths

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

// Re-/de- prefixed and other common write verbs, and
// digit-boundary spellings (delete2FA), are
// state-changing names: planned as reads they were
// rendered into the aliased read query.
func TestReview20261229PrefixedAndDigitBoundaryWrites(t *testing.T) {
	fields := []string{
		"deregisterUser", "deauthorizeApp", "deprovisionTenant",
		"reopenTicket", "resendInvite", "reissueToken",
		"reactivateAccount", "reassignOwner", "uploadFile",
		"denyRequest", "enrollDevice", "unenrollDevice",
		"chargebackPayment", "promoteUser", "demoteUser",
		"reinstateUser", "optOutUser", "checkInGuest",
		"delete2FA", "update2FA", "disable2FA", "verify2FA",
		"invoiceUpload", "invoice_upload", "userDeregister",
	}
	var entries []graphql.Entry
	for _, f := range fields {
		entries = append(entries, graphql.Entry{
			Operation: "query", RootField: f,
			Endpoint: "/graphql", Verdict: graphql.VerdictServed,
			IDVariables: []string{"id"},
		})
	}
	probes := Plan(entries)
	if len(probes) != len(fields) {
		t.Fatalf("probes = %d, want %d", len(probes), len(fields))
	}
	for _, p := range probes {
		if !p.StateChanging {
			t.Errorf("field %s planned as read kind=%s", p.RootField, p.Kind)
		}
	}
	// A mislabelled hand-built read probe for one of
	// these names is refused by the renderer too.
	q, skipped, err := AliasedReadQuery([]Probe{{
		Kind: KindDirect, Operation: "query",
		RootField: "delete2FA", Endpoint: "/graphql",
		IDVariables: []string{"id"},
	}, {
		Kind: KindDirect, Operation: "query",
		RootField: "invoice", Endpoint: "/graphql",
		IDVariables: []string{"id"},
	}})
	if err != nil {
		t.Fatalf("aliased query: %v (skipped %v)", err, skipped)
	}
	if strings.Contains(q, "delete2FA") || !strings.Contains(q, "invoice") {
		t.Fatalf("aliased query = %q, want invoice only", q)
	}
	// Positive controls: read names stay reads.
	for _, f := range []string{
		"invoice", "designInvoice", "recordInvoice",
		"deletedInvoices", "updatedAt", "settings",
	} {
		probes := Plan([]graphql.Entry{{
			Operation: "query", RootField: f,
			Endpoint: "/graphql", Verdict: graphql.VerdictServed,
			IDVariables: []string{"id"},
		}})
		if len(probes) != 1 || probes[0].StateChanging {
			t.Errorf("control %s planned state-changing: %+v", f, probes)
		}
	}
}
