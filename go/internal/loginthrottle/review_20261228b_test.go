package loginthrottle

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AN: WordPress wp-login.php, IdentityServer
// connect/token and NextAuth callback/credentials are login
// surfaces; eight failures there must reach the verdict.
func TestReview20261228bFrameworkLoginSurfaces(t *testing.T) {
	for _, url := range []string{
		"https://app.example.test/wp-login.php",
		"https://app.example.test/connect/token",
		"https://app.example.test/api/auth/callback/credentials",
	} {
		entries := Analyze(failuresAt(url, 8))
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictNoThrottleObserved {
			t.Fatalf("%s missed: %+v", url, entries)
		}
	}
	// Positive controls: plain login unchanged, a
	// login-history page is still not a login surface.
	if entries := Analyze(failuresAt(
		"https://app.example.test/login", 8)); len(entries) != 1 ||
		entries[0].Verdict != VerdictNoThrottleObserved {
		t.Fatalf("plain login broke: %+v", entries)
	}
	if entries := Analyze(failuresAt(
		"https://app.example.test/login-history", 8)); len(entries) != 0 {
		t.Fatalf("login-history flagged: %+v", entries)
	}
}

func failuresAt(url string, n int) []models.Exchange {
	out := make([]models.Exchange, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ex("alice", "POST", url, 401))
	}
	return out
}
