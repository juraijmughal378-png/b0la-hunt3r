package protopollution

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 lane AG: a percent-encoded credential is
// the same secret one decode away, but the secret check
// read only the spelled form, so "%67hp_…" / "ghp%5f…"
// printed verbatim as an identity and as an endpoint
// path segment (and in Detail) while the plain spelling
// redacts. Double-encoded and invalid-escape-sibling
// spellings leak the same way.
func TestReview30PercentEncodedSecretRedacted(t *testing.T) {
	secret := "ghp_" + "abcdefghij"
	encoded := []string{
		"%67" + secret[1:],         // encoded first letter
		"ghp%5f" + "abcdefghij",    // encoded underscore
		"%2567" + secret[1:],       // double-encoded
		"ghp%5f" + "abcdefghij%zz", // invalid escape sibling
	}
	for _, enc := range encoded {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: enc, Method: "POST",
			URL: "https://app.example/merge/" + enc, Status: 200,
			RequestBody: `{"__proto__":{"x":1}}`,
		}})
		if len(entries) != 1 {
			t.Fatalf("encoded %q: entries = %+v, want one", enc, entries)
		}
		e := entries[0]
		rendered := e.Endpoint + " " + strings.Join(e.Identities, " ") + " " + e.Detail()
		if strings.Contains(rendered, enc) || strings.Contains(rendered, "abcdefghij") {
			t.Errorf("encoded secret %q leaked: endpoint=%q identities=%v detail=%q",
				enc, e.Endpoint, e.Identities, e.Detail())
		}
	}
	// Positive controls: the plain secret still redacts,
	// a benign percent-encoded identity/path still prints
	// as spelled, and the pollution key still inventories.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: secret, Method: "POST",
		URL: "https://app.example/merge/" + secret, Status: 200,
		RequestBody: `{"__proto__":{"x":1}}`,
	}})
	if len(entries) != 1 || strings.Contains(entries[0].Endpoint+entries[0].Detail(), "abcdefghij") {
		t.Errorf("plain secret control: %+v", entries)
	}
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice%2D1", Method: "POST",
		URL: "https://app.example/merge%2Dv2", Status: 200,
		RequestBody: `{"__proto__":{"x":1}}`,
	}})
	if len(entries) != 1 || entries[0].Key != KeyProto ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice%2D1" ||
		!strings.Contains(entries[0].Endpoint, "merge%2Dv2") {
		t.Errorf("benign percent control: %+v", entries)
	}
}
