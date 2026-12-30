package jwtalg

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane CF wave11 2026-12-30 second pass: kid/jku/x5u/jwk/x5c
// presence was judged by key alone, so a null/empty/false
// value — which names no key and no key source — claimed
// kid presence or the loud key-url verdict.
func TestReview20261230bEmptyKeyHeadersCarryNothing(t *testing.T) {
	for _, header := range []string{
		`{"alg":"RS256","jku":null}`,
		`{"alg":"RS256","jku":""}`,
		`{"alg":"RS256","x5u":false}`,
		`{"alg":"RS256","jwk":{}}`,
		`{"alg":"RS256","x5c":[]}`,
		`{"alg":"HS256","kid":null}`,
		`{"alg":"HS256","kid":""}`,
		`{"alg":"HS256","typ":""}`,
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/me?t=" + token(header, "c2ln"),
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictJWTServed ||
			entries[0].HasKid || entries[0].HasKeyURL || entries[0].Type != "" {
			t.Errorf("header %s: entries %+v, want plain jwt_served, no kid/key-url", header, entries)
		}
	}
	// Positive controls: material values still claim.
	for header, verdict := range map[string]string{
		`{"alg":"RS256","jku":"https://keys.example.net/jwks.json"}`: VerdictKeyURLServed,
		`{"alg":"RS256","jwk":{"kty":"RSA"}}`:                        VerdictKeyURLServed,
		`{"alg":"HS256","kid":"key-1"}`:                              VerdictJWTServed,
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/me?t=" + token(header, "c2ln"),
		}})
		if len(entries) != 1 || entries[0].Verdict != verdict {
			t.Errorf("header %s: entries %+v, want %s", header, entries, verdict)
		}
		if header == `{"alg":"HS256","kid":"key-1"}` && !entries[0].HasKid {
			t.Errorf("material kid lost: %+v", entries)
		}
	}
}
