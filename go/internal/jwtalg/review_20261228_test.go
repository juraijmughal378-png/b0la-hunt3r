package jwtalg

import (
	"strings"
	"testing"
)

// Review 2026-12-28 wave S: jku/x5u header parameters
// tell a verifier where to fetch the signing key — the
// classic key-substitution shape. Presence only is
// recorded; the URL value never prints.
func TestReview20261228KeyURLHeader(t *testing.T) {
	for _, header := range []string{
		`{"alg":"RS256","jku":"https://keys.example.net/jwks.json"}`,
		`{"alg":"RS256","x5u":"https://keys.example.net/cert.pem"}`,
	} {
		tok := token(header, "c2ln")
		e := only(t, Analyze(modelsExchange(tok)))
		if !e.HasKeyURL || e.Verdict != VerdictKeyURLServed {
			t.Errorf("header %s: entry = %+v, want key-url served", header, e)
		}
		if strings.Contains(e.Detail(), "keys.example.net") {
			t.Errorf("key URL leaked: %s", e.Detail())
		}
		assertValueFree(t, e, tok)
	}
	// Positive control: ordinary kid token stays plain
	// served inventory, no key-url flag.
	tok := token(`{"alg":"HS256","kid":"key-2026-01"}`, "c2ln")
	e := only(t, Analyze(modelsExchange(tok)))
	if e.HasKeyURL || e.Verdict != VerdictJWTServed {
		t.Fatalf("positive control changed: %+v", e)
	}
}
