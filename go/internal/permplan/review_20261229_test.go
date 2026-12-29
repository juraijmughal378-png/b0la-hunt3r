package permplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane E): destructive GETs planned
// as harmless reads via double-encoding, an encoded
// slash hiding the action, and missing verbs; Parse
// echoed numeric values in decoder errors.
func TestReview20261229DestructiveGetSpellings(t *testing.T) {
	ids := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}
	for _, tc := range []struct{ path, want string }{
		{"/notes/{id}/%2564elete", ClassDelete},
		{"/notes%2fdelete/{id}", ClassDelete},
		{"/notes/{id}/unpublish", ClassWrite},
		{"/notes/{id}/deprovision", ClassWrite},
		{"/notes/{id}/logout", ClassWrite},
		{"/notes/{id}/run", ClassWrite},
		{"/notes/{id}/deploy", ClassWrite},
	} {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: "GET", Path: tc.path}},
			Identities: ids,
		})
		if len(plan.Rows) == 0 {
			t.Fatalf("%s: no rows planned (%+v)", tc.path, plan.Summary)
		}
		for _, row := range plan.Rows {
			if row.Class != tc.want || !row.RequiresRestore {
				t.Fatalf("%s planned as class %s restore=%v, want %s with restore",
					tc.path, row.Class, row.RequiresRestore, tc.want)
			}
		}
	}
	// Positive control: plain read stays read, no restore.
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: ids,
	})
	for _, row := range plan.Rows {
		if row.Class != ClassRead || row.RequiresRestore {
			t.Fatalf("plain read misplanned: %+v", row)
		}
	}
}

func TestReview20261229ParseNumericEcho(t *testing.T) {
	_, err := ParseRequest([]byte(
		`{"operations":[],"identities":[{"label":"alice","privilege":4111111111111111.5}]}`))
	if err == nil || strings.Contains(err.Error(), "4111111111111111") {
		t.Fatalf("numeric value echoed: %v", err)
	}
}
