package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AC second pass: a session ID
// whose "=" is percent-encoded (?jsessionid%3D…,
// ;jsessionid%3D…) carried the ID in the URL past the
// inventory — the same encoded-equals carrier session
// validation already refuses for credential names.
// Values are assembled at runtime and never recorded.
func TestReview20261229bEncodedEqualsSessionID(t *testing.T) {
	value := strings.Repeat("a", 12)
	for _, url := range []string{
		"https://app.example.test/home?jsessionid%3D" + value,
		"https://app.example.test/home?JSESSIONID%3d" + value,
		"https://app.example.test/home;jsessionid%3D" + value,
		// Positive control: plain carrier still fires.
		"https://app.example.test/home?jsessionid=" + value,
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200, URL: url,
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictIDInURL ||
			!entries[0].Loud {
			t.Errorf("%s: entries = %+v, want loud id-in-url", url, entries)
			continue
		}
		if strings.Contains(entries[0].Detail(), value) {
			t.Errorf("%s: detail leaks value: %s", url, entries[0].Detail())
		}
	}
	// Double-encoded equals and an ordinary encoded
	// pair stay quiet.
	for _, url := range []string{
		"https://app.example.test/home?jsessionid%253D" + value,
		"https://app.example.test/home?theme%3Ddark",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200, URL: url,
		}})
		if len(entries) != 0 {
			t.Errorf("%s flagged: %+v", url, entries)
		}
	}
}
