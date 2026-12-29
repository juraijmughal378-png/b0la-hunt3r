package grants

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: bookmark/favourite are
// standing saved-object grants like saved-search, with
// unbookmark/unfavourite revocations. Neither spelling
// was in the vocabulary, so the whole lifetime was
// invisible. Follow still works (positive control).
func TestReview20261229bBookmarkFavouriteGrants(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/bookmarks", 201,
			`{"document_id": 456}`, ""),
		ex("alice", "POST", "/api/unbookmark", 200,
			`{"document_id": 456}`, ""),
		ex("alice", "POST", "/api/favourites", 201,
			`{"document_id": 789}`, ""),
		ex("alice", "POST", "/api/unfavourite", 200,
			`{"document_id": 789}`, ""),
		ex("alice", "POST", "/api/follow", 201,
			`{"user_id": 123}`, ""),
	})
	if len(got) != 3 {
		t.Fatalf("grants = %+v, want 3", got)
	}
	if got[0].Kind != "bookmark" || got[0].ObjectID != "456" ||
		got[0].Verdict != VerdictRevokedCleanly {
		t.Fatalf("bookmark grant = %+v", got[0])
	}
	if got[1].Kind != "favourite" || got[1].ObjectID != "789" ||
		got[1].Verdict != VerdictRevokedCleanly {
		t.Fatalf("favourite grant = %+v", got[1])
	}
	if got[2].Kind != "follow" || got[2].Verdict != VerdictUnvalidated {
		t.Fatalf("follow control broke: %+v", got[2])
	}
}
