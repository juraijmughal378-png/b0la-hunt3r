package jwtalg

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AU third pass: an alg carried
// as a JSON array (["none"], ["HS256","none"])
// inventoried as nothing at all — not even a served
// JWT — while the string spelling is judged loud and
// an array kid already is. A verifier that coerces or
// takes an element reads the same unsigned shape.
// Tokens are assembled at runtime.
func TestReview20261229cArrayAlg(t *testing.T) {
	enc := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	sig := strings.Repeat("s", 8)
	mk := func(header string) string {
		return enc(header) + "." + enc(`{"sub":"u1"}`) + "." + sig
	}
	for _, header := range []string{
		`{"alg":["none"]}`,
		`{"alg":["HS256","none"]}`,
		`{"alg":[["none"]]}`,
		// Positive control: string alg still fires.
		`{"alg":"none"}`,
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", RequestBody: mk(header),
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictAlgNoneServed ||
			entries[0].Algorithm != "none" {
			t.Errorf("header %s: entries = %+v, want alg-none served", header, entries)
		}
	}
	// An ordinary array alg stays an ordinary served JWT.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/x", RequestBody: mk(`{"alg":["HS256"]}`),
	}})
	if len(entries) != 1 || entries[0].Verdict != VerdictJWTServed ||
		entries[0].Algorithm != "HS256" {
		t.Errorf("ordinary array alg: entries = %+v", entries)
	}
}
