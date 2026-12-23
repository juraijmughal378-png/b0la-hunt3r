package planlint

import (
	"strings"
	"testing"
)

// Wave 7A (2026-12-22): query-action edges. A read leg
// must never mutate, however the destructive action is
// spelled, and the snapshot read_url of a write check
// is a read leg too.

func TestLintWave7ADestructiveSpellings(t *testing.T) {
	for _, u := range []string{
		"https://lab.example/api/notes/1/delete.json",
		"https://lab.example/api/notes/1/delete;jsessionid=abc",
		"https://lab.example/api/notes/1/deleteNote",
		"https://lab.example/api/notes/1/delete/.",
		"https://lab.example/api/notes/1/delete/confirm",
		"https://lab.example/admin/delete/confirm",
		"https://lab.example/api/notes/1?action=delete",
		"https://lab.example/api/notes/1?action=notes:delete",
		"https://lab.example/api/notes/1?_method=DELETE",
		"https://lab.example/api/notes/1;action=delete",
		"https://lab.example/api/notes/1/%2564elete",
		"https://lab.example/api/notes/1/approve",
		"https://lab.example/api/notes/1/restore",
		"https://lab.example/api/notes/1/undelete",
	} {
		c := validRead()
		c.ReadURL = u
		lintHas(t, c, SeverityError, "destructive action")
	}
	// Lookalikes and read carriers stay clean.
	for _, u := range []string{
		"https://lab.example/api/notes/1/deleted-items",
		"https://lab.example/api/notes/1/shareholder-report",
		"https://lab.example/api/notes/1/export",
		"https://lab.example/api/notes/1/export.json",
		"https://lab.example/api/notes/1?action=export",
		"https://lab.example/api/notes/1?_method=GET",
		"https://lab.example/api/share/1",
	} {
		c := validRead()
		c.ReadURL = u
		lintClean(t, c)
	}
}

func TestLintWave7ASnapshotAndVerifyLegs(t *testing.T) {
	// Write check snapshot read_url is a read leg.
	w := validWrite()
	w.ReadURL = "https://lab.example/api/notes/1/delete"
	lintHas(t, w, SeverityError, "destructive action")

	// Function verify_url is a read leg.
	f := validFunction()
	f.VerifyURL = "https://lab.example/admin/widgets/1/delete"
	lintHas(t, f, SeverityError, "verify_url targets a destructive action")

	// PUT/PATCH to a custom action without restore
	// warn like POST already did.
	for _, method := range []string{"PUT", "PATCH", "POST"} {
		w = validWrite()
		w.WriteMethod = method
		w.WriteURL = "https://lab.example/api/notes/1/share"
		w.RestoreURL = ""
		w.RestoreBody = ""
		lintHas(t, w, SeverityWarning, "destructive action")
	}
	// With restore, no destructive warning.
	w = validWrite()
	w.WriteMethod = "PUT"
	w.WriteURL = "https://lab.example/api/notes/1/share"
	for _, p := range Lint(Plan{Checks: []Check{w}}) {
		if strings.Contains(p.Message, "destructive action") {
			t.Errorf("restore supplied but still warned: %v", p)
		}
	}
}

func TestLintWave7AQueryBodyEdges(t *testing.T) {
	for _, body := range []string{
		`{"action":["delete"]}`,
		`{"action":{"name":"delete"}}`,
		`{"action":"/delete"}`,
		`{"action":"notes:delete"}`,
		`{"op":"delete/1"}`,
		`{"filter":{"action":["share"]}}`,
	} {
		c := validRead()
		c.ReadMethod = "QUERY"
		c.ReadBody = body
		lintHas(t, c, SeverityError, "safe read body")
	}
	// Escaped marker placeholder decodes to {{marker}}.
	c := validRead()
	c.ReadMethod = "QUERY"
	c.ReadBody = `{"filter":1,"note":"{{mar\u006ber}}"}`
	lintHas(t, c, SeverityError, "marker")

	// Safe QUERY filters stay clean, including a
	// GraphQL envelope whose variables name an action
	// argument.
	for _, body := range []string{
		`{"filter":{"id":1},"action":"export"}`,
		`{"type":"note","filter":{"id":1}}`,
		`{"query":"query { node { id } }","variables":{"action":"delete"}}`,
	} {
		c = validRead()
		c.ReadMethod = "QUERY"
		c.ReadBody = body
		lintClean(t, c)
	}
}
