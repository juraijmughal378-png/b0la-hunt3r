package replayplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 7A (2026-12-22): query-action edges. Recorded
// action spellings a router normalises still classify,
// the drafted URL is the recorded one, and unsafe or
// credential-carrying QUERY bodies draft no QUERY check.

func wave7aFind(checks []DraftCheck, substr string) *DraftCheck {
	for i := range checks {
		if strings.Contains(checks[i].Name, substr) {
			return &checks[i]
		}
	}
	return nil
}

func TestDraftWave7AActionSpellings(t *testing.T) {
	// Format extension: classified, segment preserved.
	checks := Draft([]models.Exchange{
		ex("alice", "GET", "http://h/api/notes/42/export.json", ""),
	}, "alice")
	if c := wave7aFind(checks, "export"); c == nil ||
		c.ReadURL != "http://h/api/notes/42/export.json" {
		t.Fatalf("export.json not drafted as recorded: %v", actionNames(checks))
	}
	checks = Draft([]models.Exchange{
		ex("alice", "POST", "http://h/api/notes/42/share.json", `{}`),
	}, "alice")
	if c := wave7aFind(checks, "share"); c == nil ||
		c.WriteURL != "http://h/api/notes/42/share.json" ||
		c.WriteMethod != "POST" {
		t.Fatalf("share.json not drafted as recorded: %v", actionNames(checks))
	}
	// Matrix parameter: classified, segment preserved.
	checks = Draft([]models.Exchange{
		ex("alice", "GET", "http://h/api/notes/42/export;format=pdf", ""),
	}, "alice")
	if c := wave7aFind(checks, "export"); c == nil ||
		c.ReadURL != "http://h/api/notes/42/export;format=pdf" {
		t.Fatalf("export;format=pdf not drafted: %v", actionNames(checks))
	}
	// Sanitised query kept on the action URL; the
	// credential parameter is stripped, the format is
	// part of the recorded request.
	checks = Draft([]models.Exchange{
		ex("alice", "GET", "http://h/api/notes/42/export?format=pdf&token=sekret", ""),
	}, "alice")
	c := wave7aFind(checks, "export")
	if c == nil || c.ReadURL != "http://h/api/notes/42/export?format=pdf" {
		t.Fatalf("export query not preserved sanitised: %+v", c)
	}
	// approve/reject are state-like custom actions.
	for _, action := range []string{"approve", "reject"} {
		checks = Draft([]models.Exchange{
			ex("alice", "POST", "http://h/api/notes/42/"+action, `{}`),
		}, "alice")
		if c := wave7aFind(checks, action); c == nil ||
			c.WriteMethod != "POST" ||
			c.RestoreURL != "http://h/api/notes/42" {
			t.Fatalf("%s not drafted: %v", action, actionNames(checks))
		}
	}
}

func TestDraftWave7AQueryBodyEdges(t *testing.T) {
	// Unsafe shapes draft no QUERY check; the object
	// set still drafts.
	for _, body := range []string{
		`{"action":["delete"]}`,
		`{"action":{"name":"delete"}}`,
		`{"action":"/delete"}`,
		`{"filter":1,"filter":2}`,
		`{"filter":1} {"action":"delete"}`,
		"{\"note\":\"Bearer\\tsekret\"}",
		`{"note":"Basic dXNlcjpwYXNz"}`,
		`{"note":"{{ marker }}"}`,
		`{"{{marker}}":1}`,
	} {
		checks := Draft([]models.Exchange{
			ex("alice", "QUERY", "http://h/api/notes/42", body),
		}, "alice")
		for _, c := range checks {
			if c.ReadMethod == "QUERY" {
				t.Errorf("unsafe QUERY body %s drafted: %+v", body, c)
			}
		}
		if len(checks) != 4 {
			t.Errorf("body %s: want object set of 4, got %v", body, actionNames(checks))
		}
	}
	// Sensitive keys spelled with padding or a slash
	// strip instead of leaking into the draft.
	checks := Draft([]models.Exchange{
		ex("alice", "QUERY", "http://h/api/notes/42",
			`{" token ":"sekret","api/key":"sekret2","filter":{"id":42}}`),
	}, "alice")
	var q *DraftCheck
	for i := range checks {
		if checks[i].ReadMethod == "QUERY" {
			q = &checks[i]
		}
	}
	if q == nil {
		t.Fatalf("sanitisable QUERY body not drafted: %v", actionNames(checks))
	}
	if strings.Contains(q.ReadBody, "sekret") {
		t.Errorf("QUERY body leaked sensitive keys: %s", q.ReadBody)
	}
	// A bare scheme name is a filter value, not a
	// credential.
	checks = Draft([]models.Exchange{
		ex("alice", "QUERY", "http://h/api/notes/42",
			`{"auth":"basic-auth","filter":{"id":42}}`),
	}, "alice")
	if wave7aFind(checks, "query-") == nil {
		t.Errorf("basic-auth filter QUERY not drafted: %v", actionNames(checks))
	}
}
