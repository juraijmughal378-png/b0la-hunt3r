package gqlpaths

// Adversarial lane F 2026-12-30: write-named query roots
// outside the verb list (logout, truncate, impersonate…)
// were planned as reads and rendered into the aliased
// read query; node/nodes rendered a non-canonical
// argument name when the recording used the other
// spelling; matrix-parameter and bare-userinfo endpoints
// leaked into plan output; FilterType missed namespaced
// global-ID types under their bare name and irregular
// plurals; CoverageOf missed operator keys whose
// endpoint still carried a query string. Failing-first,
// with positive controls.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func laneFProbe(field string) Probe {
	probes := Plan([]graphql.Entry{{Operation: "query",
		RootField: field, Endpoint: "/graphql",
		Verdict: graphql.VerdictServed, IDVariables: []string{"id"}}})
	if len(probes) != 1 {
		return Probe{}
	}
	return probes[0]
}

func TestLaneF20261230WriteVerbsNotReads(t *testing.T) {
	for _, field := range []string{
		"logout", "login", "loginAs", "userLogout",
		"truncateTable", "flushCache", "migrateDatabase",
		"impersonateUser", "switchUser", "assumeRole",
		"mintToken", "notifyUser", "syncData", "seedDatabase",
		"shutdownServer", "payoutUser", "cashOut", "topUp",
		"capturePayment", "settleInvoice", "provisionUser",
		"offboardUser", "backupDatabase",
	} {
		p := laneFProbe(field)
		if !p.StateChanging {
			t.Errorf("%s planned as read: %+v", field, p)
		}
		if q, _, err := AliasedReadQuery([]Probe{p}); err == nil {
			t.Errorf("%s rendered into read query:\n%s", field, q)
		}
	}
	// Read controls stay reads and render.
	// Verb+noun listings (loginHistory, syncStatus) fall
	// on the write side: the safety bias is deliberate,
	// a missed read probe costs less than rendering a
	// write into the read query.
	for _, field := range []string{
		"invoice", "userProfile", "searchInvoices", "me",
	} {
		p := laneFProbe(field)
		if p.StateChanging || p.Kind != KindDirect {
			t.Errorf("read control %s misplanned: %+v", field, p)
		}
	}
}

func TestLaneF20261230NodeCanonicalArgument(t *testing.T) {
	// Relay node/nodes argument names are fixed by the
	// spec; the recorded variable spelling must not
	// produce node(ids:) / nodes(id:), which a server
	// rejects wholesale, sinking every path in the query.
	for _, tc := range []struct {
		field string
		vars  []string
		want  string
	}{
		{"nodes", []string{"id"}, "nodes(ids: [$id])"},
		{"node", []string{"ids"}, "node(id: $id)"},
		{"node", nil, "node(id: $id)"},
		{"nodes", nil, "nodes(ids: [$id])"},
	} {
		probes := Plan([]graphql.Entry{{Operation: "query",
			RootField: tc.field, Endpoint: "/graphql",
			Verdict:   graphql.VerdictNodeGlobalIDServed,
			NodeField: true, IDVariables: tc.vars}})
		q, _, err := AliasedReadQuery(probes)
		if err != nil || !strings.Contains(q, tc.want) {
			t.Errorf("%s vars=%v: q=%q err=%v, want %s",
				tc.field, tc.vars, q, err, tc.want)
		}
	}
}

func TestLaneF20261230EndpointScrubMatrixAndBareUserinfo(t *testing.T) {
	for _, ep := range []string{
		"https://lab/graphql;jsessionid=SECRET123",
		"https://lab/graphql;token=SECRET123",
		"user:SECRET123@lab/graphql",
	} {
		probes := Plan([]graphql.Entry{{Operation: "query",
			RootField: "invoice", Endpoint: ep,
			Verdict:     graphql.VerdictServed,
			IDVariables: []string{"id"}}})
		if len(probes) != 1 ||
			strings.Contains(probes[0].Endpoint, "SECRET123") {
			t.Errorf("endpoint %q leaked: %+v", ep, probes)
		}
	}
	// Control: distinct hosts stay distinct endpoints.
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "invoice",
			Endpoint: "https://a.lab/graphql",
			Verdict:  graphql.VerdictServed, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "invoice",
			Endpoint: "https://b.lab/graphql",
			Verdict:  graphql.VerdictServed, IDVariables: []string{"id"}},
	})
	if len(probes) != 2 {
		t.Errorf("distinct hosts merged: %+v", probes)
	}
}

func TestLaneF20261230FilterTypeNamespacedAndIrregular(t *testing.T) {
	// A namespaced global-ID type reaches the bare type:
	// filtering for User must keep the Admin::User path.
	probes := Plan([]graphql.Entry{{Operation: "query",
		RootField: "document", Endpoint: "/graphql",
		Verdict:       graphql.VerdictGlobalIDServed,
		IDVariables:   []string{"id"},
		GlobalIDTypes: []string{"Admin::User"}}})
	if got := FilterType(probes, "User"); len(got) != 1 {
		t.Errorf("FilterType(User) dropped Admin::User path: %+v", got)
	}
	// The namespaced type names the field by segment
	// sequence even with no recorded global ID.
	probes = Plan([]graphql.Entry{{Operation: "query",
		RootField: "adminUser", Endpoint: "/graphql",
		Verdict: graphql.VerdictServed, IDVariables: []string{"id"}}})
	if got := FilterType(probes, "Admin::User"); len(got) != 1 {
		t.Errorf("FilterType(Admin::User) dropped adminUser: %+v", got)
	}
	// Irregular plurals name the type.
	for field, typ := range map[string]string{
		"people": "Person", "children": "Child",
	} {
		p := laneFProbe(field)
		if got := FilterType([]Probe{p}, typ); len(got) != 1 {
			t.Errorf("FilterType(%s) dropped %s", typ, field)
		}
	}
	// Control: segment rule still excludes abuserReport.
	if got := FilterType([]Probe{laneFProbe("abuserReport")}, "User"); len(got) != 0 {
		t.Errorf("FilterType(User) kept abuserReport: %+v", got)
	}
}

func TestLaneF20261230CoverageKeyNormalised(t *testing.T) {
	probes := Plan([]graphql.Entry{{Operation: "query",
		RootField: "invoice", Endpoint: "/graphql",
		Verdict: graphql.VerdictServed, IDVariables: []string{"id"}}})
	for _, key := range []string{
		"query invoice /graphql",
		"Query invoice /graphql?token=SECRET123",
		"query invoice /graphql;jsessionid=SECRET123",
	} {
		c := CoverageOf(probes, map[string]bool{key: true})
		if c.Tested != 1 || len(c.Untested) != 0 {
			t.Errorf("coverage key %q: %+v", key, c)
		}
	}
}
