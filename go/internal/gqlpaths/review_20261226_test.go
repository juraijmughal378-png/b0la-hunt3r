package gqlpaths

// Adversarial review 2026-12-26: plan binding holes —
// same-path entries dropped instead of merged (losing
// ID variables, global-ID types and the cross signal),
// scheme-relative userinfo surviving the endpoint scrub,
// irregular plurals in FilterType, and write-named
// query fields rendered into the aliased read query.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func TestReview20261226PlanMergesSamePath(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "invoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"invoiceId"}},
		{Operation: "query", RootField: "invoice", Endpoint: "/graphql",
			Verdict: graphql.VerdictCrossIDServed, IDVariables: []string{"id"},
			GlobalIDTypes: []string{"Invoice"}},
	})
	if len(probes) != 1 {
		t.Fatalf("probes = %+v, want one merged probe", probes)
	}
	p := probes[0]
	if p.Signal != graphql.VerdictCrossIDServed || p.Priority != 25 {
		t.Errorf("merged probe lost cross signal/priority: %+v", p)
	}
	if len(p.GlobalIDTypes) != 1 || p.GlobalIDTypes[0] != "Invoice" {
		t.Errorf("merged probe lost global-ID types: %+v", p)
	}
	q, _, err := AliasedReadQuery(probes)
	if err != nil || !strings.Contains(q, "invoice(id: $id)") {
		t.Errorf("merged probe renders %q err=%v, want canonical id arg", q, err)
	}
	if got := FilterType(probes, "Invoice"); len(got) != 1 {
		t.Errorf("FilterType lost merged path: %+v", got)
	}
}

func TestReview20261226ScrubAndSignalNormalise(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "invoice",
			Endpoint:    "//user:pass@host.test/graphql?token=sekret",
			Verdict:     " Cross_ID_Served ",
			IDVariables: []string{"id"}},
	})
	if len(probes) != 1 {
		t.Fatalf("probes = %+v", probes)
	}
	if strings.Contains(probes[0].Endpoint, "pass") ||
		strings.Contains(probes[0].Endpoint, "sekret") ||
		strings.Contains(probes[0].Endpoint, "user") {
		t.Errorf("endpoint not scrubbed: %q", probes[0].Endpoint)
	}
	if probes[0].Priority != 25 {
		t.Errorf("cased/padded cross signal did not jump queue: %+v", probes[0])
	}
}

func TestReview20261226FilterTypeIrregularPlural(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "categories", Endpoint: "/graphql",
			IDVariables: []string{"id"}},
		{Operation: "query", RootField: "statuses", Endpoint: "/graphql",
			IDVariables: []string{"id"}},
		{Operation: "query", RootField: "classes", Endpoint: "/graphql",
			IDVariables: []string{"id"}},
	})
	for typ, field := range map[string]string{
		"Category": "categories", "Status": "statuses", "Class": "classes",
	} {
		got := FilterType(probes, typ)
		found := false
		for _, p := range got {
			if p.RootField == field {
				found = true
			}
		}
		if !found {
			t.Errorf("FilterType(%q) lost %s: %+v", typ, field, got)
		}
	}
}

func TestReview20261226WriteNamedQueryNotRead(t *testing.T) {
	fields := []string{
		"shareDocument", "grantAccess", "inviteUser",
		"mergeDocuments", "renameDocument", "lockDocument",
		"unlockDocument", "clearCache", "confirmOrder",
		"expungeDocument",
	}
	var entries []graphql.Entry
	for _, f := range fields {
		entries = append(entries, graphql.Entry{
			Operation: "query", RootField: f, Endpoint: "/graphql",
			IDVariables: []string{"id"}})
	}
	entries = append(entries, graphql.Entry{
		Operation: "query", RootField: "invoice", Endpoint: "/graphql",
		IDVariables: []string{"id"}})
	probes := Plan(entries)
	for _, p := range probes {
		if p.RootField == "invoice" {
			continue
		}
		if !p.StateChanging {
			t.Errorf("%s planned as read: %+v", p.RootField, p)
		}
	}
	q, _, err := AliasedReadQuery(probes)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fields {
		if strings.Contains(q, f+"(") {
			t.Errorf("write-named %s rendered into read query:\n%s", f, q)
		}
	}
	if !strings.Contains(q, "invoice(id: $id)") {
		t.Errorf("direct read lost:\n%s", q)
	}
	// Positive controls: past-tense listings stay reads.
	for _, f := range []string{
		"sharedDocuments", "invitedUsers", "lockedDocuments",
		"mergedPullRequests", "confirmationPage",
	} {
		got := Plan([]graphql.Entry{{Operation: "query", RootField: f,
			Endpoint: "/graphql", IDVariables: []string{"id"}}})
		if len(got) != 1 || got[0].StateChanging {
			t.Errorf("%s misplanned as state-changing: %+v", f, got)
		}
	}
}
