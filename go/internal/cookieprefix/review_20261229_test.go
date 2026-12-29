package cookieprefix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane H: a wrong-case prefix cookie
// without the Secure attribute reported only the
// wrong-case shape — the missing Secure attribute it
// also carried was silently dropped from the loud
// entry's shapes.
func TestReview20261229CaseMismatchShapes(t *testing.T) {
	mk := func(url string, c models.CookieFlags) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", URL: url, Status: 200,
			ResponseHeaders: []models.HeaderRecord{{
				Name: "set-cookie", Present: true,
				Cookies: []models.CookieFlags{c},
			}},
		}})
	}
	entries := mk("http://app.example.test/x",
		models.CookieFlags{Prefix: "host-case"})
	if len(entries) != 1 || entries[0].Verdict != VerdictCaseMismatch ||
		!entries[0].Loud {
		t.Fatalf("entries = %+v, want loud case mismatch", entries)
	}
	for _, want := range []string{
		"host-prefix-wrong-case", "missing-secure",
	} {
		found := false
		for _, shape := range entries[0].Shapes {
			if shape == want {
				found = true
			}
		}
		if !found {
			t.Errorf("shapes %v missing %s", entries[0].Shapes, want)
		}
	}
	// Positive control: wrong case over https with Secure
	// names only the wrong-case shape.
	entries = mk("https://app.example.test/x",
		models.CookieFlags{Prefix: "secure-case", Secure: true})
	if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "secure-prefix-wrong-case" {
		t.Errorf("control entries = %+v", entries)
	}
}
