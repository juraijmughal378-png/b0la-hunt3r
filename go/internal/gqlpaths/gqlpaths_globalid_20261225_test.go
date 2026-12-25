package gqlpaths

// Lane F 2026-12-25: global-ID type names that are not
// plain GraphQL names (gid namespaced models such as
// Admin::User, dotted base64 prefixes such as app.User)
// were dropped from the plan by the variable-name filter,
// so FilterType could not match the paths carrying them.
// They are kept now, still print-safe; junk stays dropped.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func TestPlanKeepsNamespacedGlobalIDTypes20261225(t *testing.T) {
	probes := Plan([]graphql.Entry{
		{Operation: "query", RootField: "adminUser", Endpoint: "/graphql",
			IDVariables: []string{"id"},
			GlobalIDTypes: []string{"Admin::User", "app.User", "Document",
				"bad type", "x\ny", "a::", "::b", "a..b"}},
		{Operation: "query", RootField: "node", Endpoint: "/graphql",
			NodeField: true, IDVariables: []string{"id"},
			GlobalIDTypes: []string{"Admin::User"}},
	})
	var direct *Probe
	for i := range probes {
		if probes[i].RootField == "adminUser" {
			direct = &probes[i]
		}
	}
	if direct == nil {
		t.Fatalf("no adminUser probe in %+v", probes)
	}
	got := strings.Join(direct.GlobalIDTypes, ",")
	if got != "Admin::User,app.User,Document" {
		t.Errorf("GlobalIDTypes = %q, want namespaced/dotted kept, junk dropped", got)
	}
	// FilterType can now match the namespaced type.
	filtered := FilterType(probes, "Admin::User")
	found := false
	for _, p := range filtered {
		if p.RootField == "adminUser" {
			found = true
		}
	}
	if !found {
		t.Errorf("FilterType(Admin::User) dropped adminUser: %+v", filtered)
	}
}
