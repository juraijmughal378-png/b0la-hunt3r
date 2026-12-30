package deserial

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 7 2026-12-30 (lane AU): a percent-encoded secret
// in the method field must not print, however it was
// spelled; the decoded spelling judges like the plain
// one (sibling of the wave 6 identity fix).
func TestWave7PercentEncodedSecretMethodRedacted(t *testing.T) {
	encoded := []string{
		"%73" + "k-" + "live-" + "zz9",   // %73 = s
		"sk%2D" + "live-" + "zz9",        // %2D = -
		"%2573" + "k-" + "live-" + "zz9", // double-encoded s
		"a%40b.test",                     // %40 = @ (email)
		"token%3Dzz9",                    // %3D = = (credential pair)
	}
	for _, method := range encoded {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: method,
			URL: "https://app.test/import", Status: 200,
			RequestBody: `O:8:"stdClass":0:{}`,
		}})
		if len(entries) != 1 {
			t.Fatalf("method %q: entries = %+v, want one", method, entries)
		}
		joined := entries[0].Method + " " + entries[0].Detail()
		if strings.Contains(strings.ToUpper(joined), "ZZ9") || strings.Contains(joined, "%40") ||
			strings.Contains(joined, "%3D") {
			t.Errorf("method %q leaked encoded value: %q", method, joined)
		}
	}
	// Positive controls: ordinary methods still print.
	for _, method := range []string{"POST", "GET"} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: method,
			URL: "https://app.test/import", Status: 200,
			RequestBody: `O:8:"stdClass":0:{}`,
		}})
		if len(entries) != 1 || entries[0].Method != method {
			t.Errorf("control method %q: %+v", method, entries)
		}
	}
}
