package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-23 adversarial review, Lane X. Credential-pair
// segments/labels (camelCase *key compounds, short
// values) and dotless email segments printed verbatim
// in the template, identities and Detail. Ordinary
// words ending in "key" stay route structure, and the
// pinned unknown prefix categories stay unknown.
func TestReview23CredentialPairRedaction(t *testing.T) {
	ex := exchange("GET",
		"https://app.example.test/sessionKey=huntersecret/encryptionKey=abc123/alice@intranet/monkey=banana",
		200, models.CookieFlags{Prefix: "secure", Secure: false})
	ex.IdentityLabel = "sessionKey=huntersecret"
	got := Analyze([]models.Exchange{ex})
	if len(got) != 1 || got[0].Verdict != VerdictSecureViolation {
		t.Fatalf("entries = %+v", got)
	}
	e := got[0]
	joined := e.Template + e.Detail() + strings.Join(e.Identities, ",")
	for _, leak := range []string{"huntersecret", "abc123", "alice@intranet"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("leakage of %q: %q", leak, joined)
		}
	}
	if !strings.Contains(e.Template, "monkey=banana") {
		t.Fatalf("ordinary segment redacted: %q", e.Template)
	}
	hand := Entry{Template: "/signingKey=abc123/alice@intranet", Method: "GET",
		Verdict: VerdictSecureViolation, Shapes: []string{"missing-secure"},
		Identities: []string{"signingKey=abc123"}}
	if strings.Contains(hand.Detail(), "abc123") ||
		strings.Contains(hand.Detail(), "alice@intranet") {
		t.Fatalf("hand-built detail leakage: %q", hand.Detail())
	}
	// Pinned: a trailing-separator category and the
	// literal prefix name are not categories.
	for _, prefix := range []string{"secure-", "host-", "__Host-"} {
		got := Analyze([]models.Exchange{exchange("GET",
			"https://app.example.test/", 200,
			models.CookieFlags{Prefix: prefix, Secure: false})})
		if len(got) != 0 {
			t.Fatalf("prefix %q judged: %+v", prefix, got)
		}
	}
}
