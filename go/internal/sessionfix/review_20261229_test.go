package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane H: session_token, auth_session
// and sess URL parameters carried a session ID past the
// inventory while jsessionid/sid were judged. Values
// are assembled at runtime and never recorded; an
// ordinary parameter stays quiet.
func TestReview20261229SessionIDParamNames(t *testing.T) {
	value := strings.Repeat("a", 12)
	for _, name := range []string{
		"session_token", "auth_session", "sess",
		// Positive control: known carrier still fires.
		"jsessionid",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/home?" + name + "=" + value,
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictIDInURL ||
			!entries[0].Loud {
			t.Errorf("?%s=: entries = %+v, want loud id-in-url", name, entries)
			continue
		}
		if strings.Contains(entries[0].Detail(), value) {
			t.Errorf("?%s=: detail leaks value: %s", name, entries[0].Detail())
		}
	}
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/home?theme=dark",
	}})
	if len(entries) != 0 {
		t.Errorf("ordinary parameter flagged: %+v", entries)
	}
}
