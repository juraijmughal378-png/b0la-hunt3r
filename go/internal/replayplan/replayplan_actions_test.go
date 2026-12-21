package replayplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(label, method, url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: url, RequestBody: body}
}

func actionNames(checks []DraftCheck) []string {
	out := []string{}
	for _, c := range checks {
		out = append(out, c.Name)
	}
	return out
}

func TestDraftCustomActions(t *testing.T) {
	// share: POST write to action, read/restore on object.
	checks := Draft([]models.Exchange{
		ex("alice", "POST", "http://h/api/notes/42/share", `{"with":9}`),
	}, "alice")
	var share *DraftCheck
	for i := range checks {
		if strings.Contains(checks[i].Name, "share") {
			share = &checks[i]
		}
		if strings.HasSuffix(checks[i].WriteURL, "/share") && checks[i].WriteMethod != "POST" {
			t.Errorf("write against /share with %s", checks[i].WriteMethod)
		}
	}
	if share == nil || share.WriteMethod != "POST" ||
		share.ReadURL != "http://h/api/notes/42" ||
		share.RestoreURL != "http://h/api/notes/42" ||
		strings.Contains(share.WriteBody, "marker") {
		t.Fatalf("share check wrong: %+v (all %v)", share, actionNames(checks))
	}
	// export: read check on action + object set.
	checks = Draft([]models.Exchange{
		ex("alice", "GET", "http://h/api/notes/42/export", ""),
	}, "alice")
	found := false
	for _, c := range checks {
		if c.Kind == "read" && strings.HasSuffix(c.ReadURL, "/export") {
			found = true
		}
		if c.WriteURL == "http://h/api/notes/42/export" {
			t.Errorf("write drafted against export URL: %+v", c)
		}
	}
	if !found {
		t.Fatalf("no export read check in %v", actionNames(checks))
	}
	// delete/remove/comments: no check targets trailing URL.
	for _, tail := range []string{"delete", "remove", "comments", "destroy"} {
		checks = Draft([]models.Exchange{
			ex("alice", "GET", "http://h/api/notes/42/"+tail, ""),
		}, "alice")
		for _, c := range checks {
			if strings.HasSuffix(c.ReadURL, "/"+tail) ||
				strings.HasSuffix(c.WriteURL, "/"+tail) ||
				strings.HasSuffix(c.RestoreURL, "/"+tail) {
				t.Errorf("tail %s: check targets trailing URL: %+v", tail, c)
			}
		}
		if len(checks) != 4 {
			t.Errorf("tail %s: want object set of 4, got %v", tail, actionNames(checks))
		}
	}
	// Auth segments win over action allowlist.
	for _, u := range []string{
		"http://h/auth/42/share",
		"http://h/api/notes/42/reset-password",
		"http://h/session/42/export",
	} {
		if got := Draft([]models.Exchange{ex("alice", "GET", u, "")}, "alice"); len(got) != 0 {
			t.Errorf("%s drafted %v, want none", u, actionNames(got))
		}
	}
}

func TestDraftQueryRead(t *testing.T) {
	checks := Draft([]models.Exchange{
		ex("alice", "QUERY", "http://h/api/notes/42",
			`{"filter":{"id":42},"token":"secretvalue","nested":{"api_key":"x"}}`),
		ex("alice", "QUERY", "http://h/api/notes/42", `{"filter":{"id":42}}`),
	}, "alice")
	var q *DraftCheck
	count := 0
	for i := range checks {
		if checks[i].ReadMethod == "QUERY" {
			q = &checks[i]
			count++
		}
	}
	if count != 1 || q == nil {
		t.Fatalf("want exactly 1 QUERY check, got %v", actionNames(checks))
	}
	if strings.Contains(q.ReadBody, "secretvalue") || strings.Contains(q.ReadBody, "token") {
		t.Errorf("QUERY body leaked sensitive keys: %s", q.ReadBody)
	}
	if len(checks) != 5 { // QUERY + read/PUT/PATCH/DELETE
		t.Errorf("want 5 checks, got %v", actionNames(checks))
	}
	// Unsafe QUERY body drafts no QUERY check.
	checks = Draft([]models.Exchange{
		ex("alice", "QUERY", "http://h/api/notes/42", `{"action":"delete","id":42}`),
	}, "alice")
	for _, c := range checks {
		if c.ReadMethod == "QUERY" {
			t.Errorf("unsafe QUERY body drafted: %+v", c)
		}
	}
	// QUERY on non-object URL drafts nothing.
	if got := Draft([]models.Exchange{
		ex("alice", "QUERY", "http://h/api/search", `{"q":"x"}`),
	}, "alice"); len(got) != 0 {
		t.Errorf("search QUERY drafted %v", actionNames(got))
	}
}

func TestDraftWithPeerNestedSwaps(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://h/users/7/notes/42", ""),
		ex("bob", "GET", "http://h/users/9/notes/43", ""),
	}
	checks := DraftWithPeer(exchanges, "alice", "bob")
	var parent, child *DraftCheck
	for i := range checks {
		if strings.Contains(checks[i].Name, "parent-swap") {
			parent = &checks[i]
		}
		if strings.Contains(checks[i].Name, "child-swap") {
			child = &checks[i]
		}
	}
	if parent == nil || parent.ReadURL != "http://h/users/9/notes/42" || parent.Kind != "read" {
		t.Fatalf("parent swap wrong: %+v", parent)
	}
	if child == nil || child.ReadURL != "http://h/users/7/notes/43" || child.Kind != "read" {
		t.Fatalf("child swap wrong: %+v", child)
	}
	// No peer data: no swap checks.
	checks = DraftWithPeer(exchanges[:1], "alice", "bob")
	for _, c := range checks {
		if strings.Contains(c.Name, "swap") {
			t.Errorf("swap without peer: %+v", c)
		}
	}
	// Peer on different template: none.
	checks = DraftWithPeer([]models.Exchange{
		ex("alice", "GET", "http://h/users/7/notes/42", ""),
		ex("bob", "GET", "http://h/groups/9/items/43", ""),
	}, "alice", "bob")
	for _, c := range checks {
		if strings.Contains(c.Name, "swap") {
			t.Errorf("swap across templates: %+v", c)
		}
	}
	// Plain object draft unchanged.
	plain := Draft([]models.Exchange{ex("alice", "GET", "http://h/api/notes/42", "")}, "alice")
	if len(plain) != 4 || plain[0].Name != "read-notes-{id}" {
		t.Errorf("plain draft changed: %v", actionNames(plain))
	}
}

func TestDraftReviewerCarriersAndDirection(t *testing.T) {
	// _method tunnel + marker param stripped from drafts.
	checks := Draft([]models.Exchange{
		ex("alice", "GET", "http://h/api/notes/42/export?_method=DELETE&note=b0la-canary-0123456789abcdef0123456789abcdef", ""),
	}, "alice")
	for _, c := range checks {
		for _, u := range []string{c.ReadURL, c.WriteURL, c.RestoreURL} {
			if strings.Contains(u, "_method") || strings.Contains(u, "b0la-canary-") {
				t.Errorf("carrier/marker leaked into draft URL %s", u)
			}
		}
	}
	// GET share recording drafts no POST write.
	checks = Draft([]models.Exchange{
		ex("alice", "GET", "http://h/api/notes/42/share", ""),
	}, "alice")
	for _, c := range checks {
		if strings.Contains(c.Name, "share") {
			t.Errorf("GET share drafted action check: %+v", c)
		}
	}
	// POST export recording drafts no GET read.
	checks = Draft([]models.Exchange{
		ex("alice", "POST", "http://h/api/files/42/export", `{}`),
	}, "alice")
	for _, c := range checks {
		if strings.Contains(c.Name, "export") {
			t.Errorf("POST export drafted action check: %+v", c)
		}
	}
	// Escaped marker in QUERY body drafts no QUERY check;
	// big-int filter ID preserved exactly.
	checks = Draft([]models.Exchange{
		ex("alice", "QUERY", "http://h/api/notes/42", `{"note":"b0la\u002dcanary-0123456789abcdef0123456789abcdef"}`),
	}, "alice")
	for _, c := range checks {
		if c.ReadMethod == "QUERY" {
			t.Errorf("escaped marker QUERY drafted: %+v", c)
		}
	}
	checks = Draft([]models.Exchange{
		ex("alice", "QUERY", "http://h/api/notes/42", `{"filter":{"id":9007199254740993}}`),
	}, "alice")
	found := false
	for _, c := range checks {
		if c.ReadMethod == "QUERY" && strings.Contains(c.ReadBody, "9007199254740993") {
			found = true
		}
	}
	if !found {
		t.Errorf("big-int QUERY filter not preserved: %+v", checks)
	}
	// Identical parent/child ids draft no swaps.
	checks = DraftWithPeer([]models.Exchange{
		ex("alice", "GET", "http://h/users/7/notes/42", ""),
		ex("bob", "GET", "http://h/users/7/notes/42", ""),
	}, "alice", "bob")
	for _, c := range checks {
		if strings.Contains(c.Name, "swap") {
			t.Errorf("identical-id swap drafted: %+v", c)
		}
	}
}
