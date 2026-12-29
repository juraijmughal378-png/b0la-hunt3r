package recovery

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: a token carried as a matrix parameter
// (/reset;token=…) or nested in a bracketed query name
// (user[reset_token]=…) is still a token in the URL; only
// the parameter name may be recorded, never the value.
func TestReview29MatrixAndNestedTokenParams(t *testing.T) {
	value := "v" + strings.Repeat("7", 12)
	for _, rawURL := range []string{
		"https://app.example.test/reset;token=" + value,
		"https://app.example.test/reset/confirm;reset_token=" + value,
		"https://app.example.test/reset?user[reset_token]=" + value,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", rawURL, 200, "{}"),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictResetTokenInURL ||
			len(entries[0].TokenParams) == 0 {
			t.Fatalf("token param missed in %s: %+v", rawURL, entries)
		}
		if strings.Contains(entries[0].Endpoint+entries[0].Detail(), value) {
			t.Fatalf("token value leaked for %s: %+v", rawURL, entries[0])
		}
	}

	// Positive controls: a session-id matrix parameter and
	// an empty nested token are not token-in-URL evidence.
	for _, rawURL := range []string{
		"https://app.example.test/forgot;jsessionid=" + value,
		"https://app.example.test/reset?user[reset_token]=",
		"https://app.example.test/reset?user[name]=" + value,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", rawURL, 200, "{}"),
		})
		if len(entries) != 1 || entries[0].Verdict == VerdictResetTokenInURL {
			t.Fatalf("benign param invented token verdict for %s: %+v", rawURL, entries)
		}
		if strings.Contains(entries[0].Endpoint+entries[0].Detail(), value) {
			t.Fatalf("value leaked for %s: %+v", rawURL, entries[0])
		}
	}
}
