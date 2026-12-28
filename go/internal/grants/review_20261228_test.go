package grants

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a form-encoded grant body
// (action=follow&document_id=123) is the same standing
// grant as the JSON spelling, but only JSON bodies were
// read — the grant, its object and its revocation were
// all invisible.
func TestReviewFormEncodedGrantBody(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/actions", 201,
			"action=follow&document_id=123", ""),
		ex("alice", "POST", "/api/actions", 200,
			"action=unfollow&document_id=123", ""),
		ex("alice", "GET", "/api/digest", 200, "",
			`{"items":[{"document_id":123}]}`),
	})
	if len(got) != 1 || got[0].Kind != "follow" || got[0].ObjectID != "123" ||
		got[0].Verdict != VerdictOutlivesRevocation {
		t.Fatalf("form grant lifecycle = %+v, want follow/123 outlives revocation", got)
	}
	// Positive control: prose that merely mentions the pair
	// shape is not a form body and creates nothing.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/actions", 201,
			"note: action=follow was requested by the user", ""),
	})
	if len(got) != 0 {
		t.Errorf("prose body fabricated a grant: %+v", got)
	}
}
