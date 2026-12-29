package injectmark

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 third pass: MongoDB update operators
// ($set/$unset/$inc/$push) were not in the operator
// vocabulary, so a served body carrying an update document
// was not operator-accepted. $ne still flags and an
// ordinary body stays quiet (positive controls).
func TestReview20261229cUpdateOperators(t *testing.T) {
	for _, body := range []string{
		`{"$set":{"role":"admin"}}`,
		`{"$unset":{"password":""}}`,
		`{"$inc":{"balance":100}}`,
		`{"$push":{"roles":"admin"}}`,
		`{"$pull":{"roles":"user"}}`,
		`{"$addToSet":{"roles":"admin"}}`,
		`{"$rename":{"a":"b"}}`,
	} {
		entries := Analyze([]models.Exchange{
			h19Ex(200, "https://api.example.test/api/update", body, `{"ok":true}`),
		})
		found := false
		for _, e := range entries {
			if e.Verdict == VerdictOperatorAccepted && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("body %s: operator verdict missing: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		h19Ex(200, "https://api.example.test/api/search",
			`{"user":{"$ne":null}}`, `{"ok":true}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOperatorAccepted {
		t.Fatalf("$ne control broke: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		h19Ex(200, "https://api.example.test/api/search",
			`{"user":"alice"}`, `{"ok":true}`),
	})
	if len(entries) != 0 {
		t.Fatalf("ordinary body flagged: %+v", entries)
	}
}
