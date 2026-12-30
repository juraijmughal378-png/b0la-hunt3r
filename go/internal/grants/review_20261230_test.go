package grants

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-30 lane W: a credential-side ID
// (session_id, accessTokenId, a bare id under session,
// an ID under a /sessions/ path segment) is not the
// granted object. Collected as a primary ID it stole
// attribution from the real document_id beside it,
// printed in ObjectID/Detail, and a session_id in a
// later response fabricated post-revocation delivery.
func TestReview20261230CredentialIDIsNotObject(t *testing.T) {
	for _, tc := range []struct{ url, body string }{
		{"/api/share", `{"session_id": 987654, "document_id": 456}`},
		{"/api/share", "session_id=987654&document_id=456"},
		{"/api/share", `{"session": {"id": 987654}, "document_id": 456}`},
		{"/api/share", `{"accessTokenId": 987654, "document_id": 456}`},
		{"/api/share", `{"csrf_id": 987654, "document_id": 456}`},
		{"/api/sessions/987654/share", `{"document_id": 456}`},
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", tc.url, 201, tc.body, ""),
		})
		if len(got) != 1 || got[0].ObjectID != "456" {
			t.Fatalf("%s %s: grants = %+v, want object 456", tc.url, tc.body, got)
		}
		if strings.Contains(got[0].Detail(), "987654") {
			t.Fatalf("%s %s: detail leaks credential id: %q", tc.url, tc.body, got[0].Detail())
		}
	}
	// A lone credential ID leaves the grant unscoped.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/share", 201, `{"session_id": 987654}`, ""),
	})
	if len(got) != 1 || got[0].ObjectID != "" || got[0].Verdict != VerdictInconclusive {
		t.Fatalf("lone session_id grants = %+v, want unscoped inconclusive", got)
	}
	// A session_id coinciding with the object does not
	// deliver it after revocation; a document_id does.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/follow", 201, `{"document_id": 456}`, ""),
		ex("alice", "POST", "/api/unfollow", 200, `{"document_id": 456}`, ""),
		ex("alice", "GET", "/api/me", 200, "", `{"session_id": 456}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly {
		t.Fatalf("session_id fabricated delivery: %+v", got)
	}
	// Positive controls: the plain document grant, an
	// author_id beside it (auth is a substring, not a
	// name part), and real post-revocation delivery.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/share", 201,
			`{"author_id": 7, "document_id": 456}`, ""),
		ex("alice", "POST", "/api/follow", 201, `{"document_id": 456}`, ""),
		ex("alice", "POST", "/api/unfollow", 200, `{"document_id": 456}`, ""),
		ex("alice", "GET", "/api/me", 200, "", `{"document_id": 456}`),
	})
	if len(got) != 2 || got[0].ObjectID != "456" ||
		got[1].Verdict != VerdictOutlivesRevocation {
		t.Fatalf("positive controls broke: %+v", got)
	}
}
