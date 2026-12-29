package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AU third pass: a session ID
// glued behind a percent-encoded separator
// (?theme=dark%26jsessionid=…, %3B likewise) carried
// the ID in the URL past the inventory — the same
// decode-before-splitting stack the encoded-equals
// carrier already assumes. A double-encoded separator
// and an ordinary encoded pair stay quiet. Values are
// assembled at runtime and never recorded.
func TestReview20261229cEncodedSeparatorSessionID(t *testing.T) {
	value := strings.Repeat("a", 12)
	for _, url := range []string{
		"https://app.example.test/home?theme=dark%26jsessionid=" + value,
		"https://app.example.test/home?theme=dark%26jsessionid%3D" + value,
		"https://app.example.test/home?theme=dark%3Bjsessionid=" + value,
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
	for _, url := range []string{
		"https://app.example.test/home?theme=dark%2526jsessionid%3D" + value,
		"https://app.example.test/home?theme=dark%26lang=en",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200, URL: url,
		}})
		if len(entries) != 0 {
			t.Errorf("%s flagged: %+v", url, entries)
		}
	}
}
