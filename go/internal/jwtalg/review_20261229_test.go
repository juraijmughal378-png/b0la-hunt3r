package jwtalg

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane H: a kid spelling UNION with a
// parenthesised SELECT — UNION(SELECT ...) is valid SQL
// with no whitespace for the union pattern to anchor on —
// and a stacked ;SELECT kid inventoried as an ordinary
// served JWT. Tokens are assembled at runtime; kid
// values never echo.
func TestReview20261229KidSQLShapes(t *testing.T) {
	enc := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	token := func(kid string) string {
		return enc(`{"alg":"HS256","kid":"`+kid+`"}`) + "." +
			enc(`{"sub":"u1"}`) + "." + strings.Repeat("s", 8)
	}
	for _, kid := range []string{
		"UNION(SELECT)", "x UNION ALL(SELECT)", "x;SELECT",
		// Positive control: spaced UNION SELECT still fires.
		"x UNION SELECT",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", RequestBody: token(kid),
		}})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictKidInjectionShapedServed ||
			!entries[0].KidInjectionShaped {
			t.Errorf("kid %q: entries = %+v, want kid-injection served", kid, entries)
			continue
		}
		if strings.Contains(entries[0].Detail(), kid) {
			t.Errorf("kid %q echoes in detail: %s", kid, entries[0].Detail())
		}
	}
	// An ordinary kid stays an ordinary served JWT.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/x", RequestBody: token("key-2026"),
	}})
	if len(entries) != 1 || entries[0].Verdict != VerdictJWTServed ||
		entries[0].KidInjectionShaped {
		t.Errorf("ordinary kid flagged: %+v", entries)
	}
}
