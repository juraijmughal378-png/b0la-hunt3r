package signals

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 5C hardening: the roll-up boundary guard folded
// control/format characters but carried a token-shaped
// word verbatim if any module let one into a subject or
// detail (a token-shaped identity label did exactly
// that via searchfilter). The boundary now redacts
// token-shaped words. (Remediation matching stays exact
// by design — wave4H pins case/padding variants to the
// generic fallback.)
func TestWave5CCleanSignalFieldRedactsTokenWords(t *testing.T) {
	token := strings.Repeat("aB3", 12)
	for _, in := range []string{
		"identities " + token + ", statuses 200",
		"GET /search/" + token,
		token,
		"field=" + token,
	} {
		got := cleanSignalField(in)
		if strings.Contains(got, token) {
			t.Errorf("cleanSignalField(%q) leaked token: %q", in, got)
		}
		if !strings.Contains(got, "{redacted}") {
			t.Errorf("cleanSignalField(%q) = %q, want a {redacted} marker", in, got)
		}
	}
	// Ordinary subjects/details stay byte-identical.
	for _, in := range []string{
		"GET /v1/products/search",
		"wildcard or empty search term served; 1 hit(s), identities alice, statuses 200",
		"searchfilter_deep_filter",
		"GET /api/v1/user-profile-settings",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
	// End to end: a token-shaped identity label on a
	// served wildcard search never reaches the roll-up.
	found := Collect([]models.Exchange{{
		IdentityLabel: token, Method: "GET", Status: 200,
		URL: "https://x.test/search?q=*",
	}}, nil)
	seen := false
	for _, s := range found {
		if s.Module == "searchfilter" {
			seen = true
		}
		if strings.Contains(s.Subject, token) || strings.Contains(s.Detail, token) {
			t.Fatalf("token identity leaked into roll-up: %+v", s)
		}
	}
	if !seen {
		t.Fatalf("searchfilter signal missing: %+v", found)
	}
}
