package secondpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: floatingRefs/collectBodyIDs deduped
// on (id, collection) only, so a bare "id" seen before a
// hinted "document_id" for the same object dropped the
// hinted ref — the positive evidence that attributes the
// floating ID to the anchored documents family. The same
// exchange with the keys in the other order attributed
// fine, so a second path appeared or vanished on JSON
// key order alone.
func TestReviewBareIDDoesNotDropHintedRef(t *testing.T) {
	anchored := ex("alice", "GET", "http://lab/documents/42", 200, "", "")
	for _, body := range []string{
		`{"id":42,"document_id":42}`,
		`{"document_id":42,"id":42}`,
		`{"document_id":42}`,
	} {
		got := Analyze([]models.Exchange{
			anchored,
			ex("alice", "POST", "http://lab/api/annotate", 200, body, ""),
		})
		if len(got) != 1 || got[0].Collection != "documents" ||
			len(got[0].Paths) != 1 {
			t.Errorf("body %s families = %+v, want one documents family with one second path", body, got)
		}
	}
	// Positive control: a bare id alone on a route that
	// names no collection still attributes to nothing —
	// the fix must not invent evidence.
	got := Analyze([]models.Exchange{
		anchored,
		ex("alice", "POST", "http://lab/api/annotate", 200, `{"id":42}`, ""),
	})
	if len(got) != 0 {
		t.Errorf("bare-id-only families = %+v, want none", got)
	}
	// Veto control: merging bare+hinted must keep the
	// hint's veto — a bare UUID beside user_id naming
	// the same value is a user, not a document path,
	// in either key order.
	u := "123e4567-e89b-12d3-a456-426614174000"
	for _, body := range []string{
		`{"id":"` + u + `","user_id":"` + u + `"}`,
		`{"user_id":"` + u + `","id":"` + u + `"}`,
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/documents/"+u, 200, "", ""),
			ex("alice", "POST", "http://lab/admin/impersonate", 200, body, ""),
		})
		if len(got) != 0 {
			t.Errorf("body %s families = %+v, want none (user_id veto)", body, got)
		}
	}
}
