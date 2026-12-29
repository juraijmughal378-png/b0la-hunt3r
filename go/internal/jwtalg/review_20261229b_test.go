package jwtalg

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AC second pass: a kid carried
// as a JSON array (["x UNION SELECT"]) inventoried as
// an ordinary served JWT — a lookup that coerces or
// takes the first element reads the same injection
// shape the string spelling is judged for. Tokens are
// assembled at runtime; kid values never echo.
func TestReview20261229bArrayKid(t *testing.T) {
	enc := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	sig := strings.Repeat("s", 8)
	token := func(header string) string {
		return enc(header) + "." + enc(`{"sub":"u1"}`) + "." + sig
	}
	for name, header := range map[string]string{
		"array":        `{"alg":"HS256","kid":["x UNION SELECT"]}`,
		"nested array": `{"alg":"HS256","kid":[["x UNION SELECT"]]}`,
		"dup array":    `{"alg":"HS256","kid":"key-2026","kid":["x UNION SELECT"]}`,
		// Positive control: string kid still fires.
		"string": `{"alg":"HS256","kid":"x UNION SELECT"}`,
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", RequestBody: token(header),
		}})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictKidInjectionShapedServed ||
			!entries[0].KidInjectionShaped {
			t.Errorf("%s: entries = %+v, want kid-injection served", name, entries)
		}
	}
	// An ordinary array kid stays an ordinary served JWT.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:         "https://app.example.test/x",
		RequestBody: token(`{"alg":"HS256","kid":["key-2026"]}`),
	}})
	if len(entries) != 1 || entries[0].Verdict != VerdictJWTServed ||
		entries[0].KidInjectionShaped {
		t.Errorf("ordinary array kid flagged: %+v", entries)
	}
}
