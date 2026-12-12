package sessionfix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening round 2 (2026-12-12 extra): sort
// verdict tiebreak and hasSegment token matching.
func TestSortVerdictTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/account?sid=1"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/account/logout", ResponseHeaders: noHeaders()},
	})
	if len(entries) != 2 || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHasSegmentTokens(t *testing.T) {
	if !hasSegment("/user-login", "login") {
		t.Fatal("user-login token missed")
	}
	if !hasSegment("/auth.signin", "signin") {
		t.Fatal("auth.signin token missed")
	}
	if hasSegment("/logins", "login") {
		t.Fatal("logins matched login")
	}
}
