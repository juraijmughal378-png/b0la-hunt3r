package grants

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 third pass: star/unstar is a standing
// saved-object grant like bookmark (GitHub-style starring),
// but neither word was in the vocabulary, so the lifetime
// was invisible. Follow still works (positive control).
func TestReview20261229cStarGrant(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/stars", 201, `{"document_id": 456}`, ""),
		ex("alice", "POST", "/api/unstar", 200, `{"document_id": 456}`, ""),
		ex("alice", "POST", "/api/follow", 201, `{"user_id": 123}`, ""),
	})
	if len(got) != 2 {
		t.Fatalf("grants = %+v, want 2", got)
	}
	if got[0].Kind != "star" || got[0].ObjectID != "456" ||
		got[0].Verdict != VerdictRevokedCleanly {
		t.Fatalf("star grant = %+v", got[0])
	}
	if got[1].Kind != "follow" {
		t.Fatalf("follow control broke: %+v", got[1])
	}
}
