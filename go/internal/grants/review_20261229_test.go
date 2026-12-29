package grants

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a pure principal-side ID (the share
// recipient, the follower) is not the granted object. A
// lone recipient_id/follower_id must leave the grant
// unscoped instead of attributing it to that person, and
// a follower_id naming the object must not revoke a
// follow of that user. A lone user_id is still the
// followed user (positive control).
func TestReview20261229PurePrincipalIsNotObject(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/share", 201,
			`{"recipient_id": 7}`, ""),
		ex("alice", "POST", "/api/follow", 201,
			`{"follower_id": 8}`, ""),
		ex("alice", "POST", "/api/share", 201,
			`{"recipient": {"id": 9}}`, ""),
		ex("alice", "POST", "/api/follow", 201,
			"follower_id=10", ""),
	})
	if len(got) != 4 {
		t.Fatalf("grants = %+v, want 4", got)
	}
	for _, g := range got {
		if g.ObjectID != "" || g.Verdict != VerdictInconclusive {
			t.Fatalf("pure principal attributed as object: %+v", g)
		}
	}
	// A follower_id coinciding with the followed user
	// does not revoke the follow; a user_id does.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201,
			`{"user_id": 123}`, ""),
		ex("alice", "POST", "/api/unfollow", 200,
			`{"follower_id": 123}`, ""),
	})
	if len(got) != 1 || got[0].ObjectID != "123" ||
		got[0].Verdict != VerdictUnvalidated {
		t.Fatalf("follower_id fabricated revocation: %+v", got)
	}
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201,
			`{"user_id": 123}`, ""),
		ex("alice", "POST", "/api/unfollow", 200,
			`{"user_id": 123}`, ""),
		// Recipient beside a real object: object wins.
		ex("alice", "POST", "/api/share", 201,
			`{"recipient_id": 7, "document_id": 456}`, ""),
	})
	if len(got) != 2 || got[0].Verdict != VerdictRevokedCleanly ||
		got[1].ObjectID != "456" {
		t.Fatalf("positive controls broke: %+v", got)
	}
}
