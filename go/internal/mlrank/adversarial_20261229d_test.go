package mlrank

import "testing"

// Fourth pass 2026-12-29d: duplicate recorded views of
// one role/template silently kept the first, so a
// conflicting second owner/other view (the duplicate
// line a recorder re-emits after a retry) ranked on
// whichever copy happened to arrive first.
func TestExtractConflictingDuplicateViewsRefused20261229d(t *testing.T) {
	owner := Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://lab.test/api/users/42", Status: 200,
		ResponseBody: `{"id":42,"email":"a@lab.test"}`}
	other := Exchange{IdentityLabel: "bob", Method: "GET",
		URL: "https://lab.test/api/users/42", Status: 403,
		ResponseBody: `{"error":"forbidden"}`}
	conflict := other
	conflict.Status = 200
	conflict.ResponseBody = `{"id":42,"email":"a@lab.test"}`
	if _, err := Extract([]Exchange{owner, other, conflict}, "alice", "bob"); err == nil {
		t.Error("conflicting duplicate other view accepted; first copy silently wins")
	}
	conflictOwner := owner
	conflictOwner.Status = 500
	if _, err := Extract([]Exchange{owner, conflictOwner, other}, "alice", "bob"); err == nil {
		t.Error("conflicting duplicate owner view accepted; first copy silently wins")
	}
	// Controls: identical duplicates and the plain pair extract.
	rows, err := Extract([]Exchange{owner, owner, other, other}, "alice", "bob")
	if err != nil || len(rows) != 1 {
		t.Errorf("identical duplicates: rows=%d err=%v, want 1 row", len(rows), err)
	}
}
