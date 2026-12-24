package replayplan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AV (2026-12-24): shared_with is an operator
// declaration in the matrix plan. draft-plan must never
// invent it — not even when the recorded exchanges
// themselves declare sharing with the peer identity.
// Inferring the declaration from recorded metadata would
// silently suppress the very checks the operator asked
// to draft (a declared-shared row sends no traffic).
// Only the operator may add shared_with, by hand, after
// reviewing the draft.
func TestDraftNeverInventsSharedWith(t *testing.T) {
	shared := `{"id":42,"title":"note","visibility":"shared","shared_with":["bob"]}`
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL:          "https://lab.example/api/notes/42",
			Status:       200,
			ResponseBody: shared},
		{IdentityLabel: "alice", Method: "PUT",
			URL:          "https://lab.example/api/notes/42",
			Status:       200,
			RequestBody:  shared,
			ResponseBody: shared},
		{IdentityLabel: "bob", Method: "GET",
			URL:          "https://lab.example/api/notes/42",
			Status:       200,
			ResponseBody: shared},
	}
	for _, peer := range []string{"", "bob"} {
		checks := DraftWithPeer(exchanges, "alice", peer)
		if len(checks) == 0 {
			t.Fatalf("peer %q: no checks drafted", peer)
		}
		raw, err := json.Marshal(struct {
			Checks []DraftCheck `json:"checks"`
		}{Checks: checks})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `"shared_with"`) {
			t.Fatalf("peer %q: draft invented shared_with: %s", peer, raw)
		}
		// Belt and braces: no check object may carry the
		// key under any spelling the plan parser accepts.
		var plan struct {
			Checks []map[string]json.RawMessage `json:"checks"`
		}
		if err := json.Unmarshal(raw, &plan); err != nil {
			t.Fatal(err)
		}
		for _, check := range plan.Checks {
			for key := range check {
				if strings.EqualFold(strings.ReplaceAll(key, "-", "_"), "shared_with") {
					t.Fatalf("peer %q: check carries %q key: %s", peer, key, raw)
				}
			}
		}
	}
}
