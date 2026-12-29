package signedurl

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass, duplicate keys: a JWT payload carrying duplicate
// exp claims — a long window first, a short one shadowing it —
// was judged by the last claim only, though duplicated
// parameters elsewhere prove the longest window and a
// first-wins parser honours exactly the long claim.
func TestReview29cDuplicateJWTExpClaims(t *testing.T) {
	enc := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	payload := `{"iat":1767225600,"exp":1769817600,"exp":1767229200}`
	jwt := enc(`{"alg":"none"}`) + "." + enc(payload) + "." +
		strings.Join([]string{"fake", "sig", "29"}, "-")
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://cdn.example/o?token=" + jwt,
	}})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 2592000 {
		t.Fatalf("duplicate exp claims: %+v, want long-lived 2592000", entries)
	}
	// Control: a single short exp stays short-lived.
	short := enc(`{"alg":"none"}`) + "." +
		enc(`{"iat":1767225600,"exp":1767229200}`) + "." +
		strings.Join([]string{"fake", "sig", "29"}, "-")
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://cdn.example/o?token=" + short,
	}})
	if len(entries) != 1 || entries[0].MaxLifetimeSeconds != 3600 {
		t.Fatalf("short exp control: %+v", entries)
	}
}
