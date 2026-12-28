package jwtalg

import (
	"strings"
	"testing"
)

// Review 2026-12-28b wave AZ: embedded jwk / x5c
// headers hand the verifier its key just like jku/x5u;
// presence only, values never print.
func TestReview20261228bEmbeddedKeyHeader(t *testing.T) {
	for _, header := range []string{
		`{"alg":"RS256","jwk":{"kty":"RSA","n":"secretmodulus9"}}`,
		`{"alg":"RS256","x5c":["secretcert9"]}`,
	} {
		tok := token(header, "c2ln")
		e := only(t, Analyze(modelsExchange(tok)))
		if !e.HasKeyURL || e.Verdict != VerdictKeyURLServed {
			t.Errorf("header %s: entry = %+v, want key-url served", header, e)
		}
		if strings.Contains(e.Detail(), "secretmodulus9") ||
			strings.Contains(e.Detail(), "secretcert9") {
			t.Errorf("key material leaked: %s", e.Detail())
		}
		assertValueFree(t, e, tok)
	}
	// Positive control: ordinary kid token unchanged.
	tok := token(`{"alg":"HS256","kid":"key-2026-01"}`, "c2ln")
	e := only(t, Analyze(modelsExchange(tok)))
	if e.HasKeyURL || e.Verdict != VerdictJWTServed {
		t.Fatalf("positive control changed: %+v", e)
	}
}
