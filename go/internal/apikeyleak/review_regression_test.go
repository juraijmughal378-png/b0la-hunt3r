package apikeyleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 self-review: a key-shaped value riding as a URL
// path segment was copied verbatim into the endpoint
// template — the module printed the very value it exists
// to keep out of reports. Such segments must be redacted.
func TestKeyInPathSegmentNotPrinted(t *testing.T) {
	key := "ghp_" + strings.Repeat("A1", 18) // 36 chars after prefix
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://api.example.test/keys/" + key + "/use",
	}})
	if len(entries) == 0 {
		t.Fatal("expected a key-in-URL entry")
	}
	for _, e := range entries {
		if strings.Contains(e.Endpoint+e.Detail(), key) {
			t.Fatalf("key value leaked via endpoint: %+v", e)
		}
	}
}
