package secondpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: hintOf compared the raw
// key stem, so a fullwidth/homoglyph spelling of the hint
// ("ｄocument_id", "ｕser_id") named no collection even
// though foldRouteWord folds exactly those spellings for
// route collections. The document hint was lost (second
// path missed on spelling alone) and, worse, the user
// hint's veto was lost, so a bare long ID beside
// "ｕser_id" attributed to documents and invented a
// second path for a user object.
func TestReview20261228bFoldedHintAttribution(t *testing.T) {
	anchored := ex("alice", "GET", "http://lab/documents/42", 200, "", "")
	for _, body := range []string{
		`{"ｄocument_id":42}`,
		`{"dоcument_id":42}`, // Cyrillic о
		`{"ｄocumentId":42}`,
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
	// Veto control: a folded user_id beside the same bare
	// UUID is a user, not a document path, either order.
	u := "123e4567-e89b-12d3-a456-426614174000"
	for _, body := range []string{
		`{"id":"` + u + `","ｕser_id":"` + u + `"}`,
		`{"ｕser_id":"` + u + `","id":"` + u + `"}`,
		`{"id":"` + u + `","user_id":"` + u + `"}`,
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/documents/"+u, 200, "", ""),
			ex("alice", "POST", "http://lab/admin/impersonate", 200, body, ""),
		})
		if len(got) != 0 {
			t.Errorf("body %s families = %+v, want none (user_id veto)", body, got)
		}
	}
	// Positive control: a folded hint naming another
	// collection does not attribute to documents.
	got := Analyze([]models.Exchange{
		anchored,
		ex("alice", "POST", "http://lab/api/annotate", 200, `{"ｏrder_id":42}`, ""),
	})
	if len(got) != 0 {
		t.Errorf("folded order_id families = %+v, want none", got)
	}
}
