package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-25 guard sample 3: mathematical/circled letter
// disguises (cookieprefix wave-41 parity). Before the
// fold, a math-bold twin of an identity fabricated the
// multi-identity verdict, a math-bold credential label
// printed readable, and a math-bold OPTIONS evaded the
// inventory entirely.
func TestGuardSample3MathCircledDisguise20261225(t *testing.T) {
	ex := func(id, method string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method,
			URL: "https://a.test/x", Status: 204}
	}
	// math-bold "alice" and circled "alice" are alice.
	for _, twin := range []string{
		"\U0001d41a\U0001d425\U0001d422\U0001d41c\U0001d41e",
		"\u24d0\u24db\u24d8\u24d2\u24d4",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "OPTIONS"), ex(twin, "OPTIONS")})
		if len(entries) != 1 || entries[0].Verdict != VerdictPreflightServed ||
			len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
			t.Errorf("disguised twin %q fabricated multi-identity: %+v", twin, entries)
		}
	}
	// math-bold "ghp_..." is a credential label, never printed.
	entries := Analyze([]models.Exchange{
		ex("\U0001d420\U0001d421\U0001d429_abcdefghij", "OPTIONS")})
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}~") ||
		strings.Contains(entries[0].Detail(), "abcdefghij") {
		t.Errorf("math-bold secret label leaked: %+v", entries)
	}
	// math-bold "OPTIONS" is OPTIONS.
	entries = Analyze([]models.Exchange{
		ex("alice", "\U0001d40e\U0001d40f\U0001d413\U0001d408\U0001d40e\U0001d40d\U0001d412")})
	if len(entries) != 1 || entries[0].Method != "OPTIONS" {
		t.Errorf("math-bold OPTIONS evaded inventory: %+v", entries)
	}
}
