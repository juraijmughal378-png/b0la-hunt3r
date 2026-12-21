package planlint

import (
	"strings"
	"testing"
)

func lintHas(t *testing.T, check Check, severity, substr string) {
	t.Helper()
	for _, p := range Lint(Plan{Checks: []Check{check}}) {
		if p.Severity == severity && strings.Contains(p.Message, substr) {
			return
		}
	}
	t.Errorf("no %s problem containing %q; got %v", severity, substr,
		Lint(Plan{Checks: []Check{check}}))
}

func lintClean(t *testing.T, check Check) {
	t.Helper()
	for _, p := range Lint(Plan{Checks: []Check{check}}) {
		if p.Severity == SeverityError {
			t.Errorf("unexpected error: %v", p)
		}
	}
}

func TestLintQueryRead(t *testing.T) {
	c := validRead()
	c.ReadMethod = "QUERY"
	c.ReadBody = `{"filter":{"id":1}}`
	lintClean(t, c)

	c.ReadBody = `{"query":"mutation { deleteDocument(id: 1) }"}`
	lintHas(t, c, SeverityError, "safe read body")

	c.ReadBody = `{"_method":"DELETE"}`
	lintHas(t, c, SeverityError, "safe read body")

	c.ReadBody = `{"action":"delete","id":1}`
	lintHas(t, c, SeverityError, "safe read body")

	c.ReadBody = `{"filter":{"id":1},"note":"{{marker}}"}`
	lintHas(t, c, SeverityError, "marker")

	// QUERY is never a write/restore method.
	w := validWrite()
	w.WriteMethod = "QUERY"
	lintHas(t, w, SeverityError, "write_method")
	w = validWrite()
	w.RestoreMethod = "QUERY"
	lintHas(t, w, SeverityError, "restore_method")
}

func TestLintDestructiveAction(t *testing.T) {
	c := validRead()
	c.ReadURL = "https://lab.example/api/notes/1/delete"
	lintHas(t, c, SeverityError, "destructive action")

	c.ReadURL = "https://lab.example/api/notes/1/delete-export"
	lintHas(t, c, SeverityError, "destructive action")

	// Lookalikes pass: exact/word match only.
	c.ReadURL = "https://lab.example/api/notes/1/deleted-items"
	lintClean(t, c)
	c.ReadURL = "https://lab.example/api/notes/1/shareholder-report"
	lintClean(t, c)
	c.ReadURL = "https://lab.example/api/notes/1/export"
	lintClean(t, c)

	// POST destructive action without restore warns;
	// with restore+marker it is clean of that warning.
	w := validWrite()
	w.WriteMethod = "POST"
	w.WriteURL = "https://lab.example/api/notes/1/delete"
	w.RestoreURL = ""
	w.RestoreBody = ""
	lintHas(t, w, SeverityWarning, "destructive action")

	w.RestoreURL = "https://lab.example/api/notes/1"
	w.RestoreBody = `{"title":"{{marker}}"}`
	for _, p := range Lint(Plan{Checks: []Check{w}}) {
		if strings.Contains(p.Message, "destructive action") {
			t.Errorf("restore supplied but still warned: %v", p)
		}
	}
}
