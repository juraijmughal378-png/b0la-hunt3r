package csrfguard

import (
	"strings"
	"testing"
)

// Review 2026-12-28 (wave X): the secret-prefix list was
// stale next to the sibling guard lanes — a label
// carrying a sk-proj-/xoxs-/xoxe-/dop_v1_/pypi-/shpat_/
// ya29. credential echoed verbatim in identities/Detail.
func TestReview20261228StaleSecretPrefixEcho(t *testing.T) {
	for _, secret := range []string{
		"alice-sk-proj-0123456789abcdef",
		"alice-xoxs-0123456789abcdef",
		"alice-xoxe-0123456789abcdef",
		"alice-dop_v1_0123456789abcdef",
		"alice-pypi-0123456789abcdef",
		"alice-shpat_0123456789abcdef",
		"alice-ya29.0123456789abcdef",
		"alice-sk_test_0123456789abcdef",
	} {
		if got := cleanIdentity(secret); strings.Contains(got, "0123456789abcdef") {
			t.Errorf("secret label echoed: %q -> %q", secret, got)
		}
		e := Entry{Verdict: VerdictNoDefence, Identities: []string{secret}, Hits: 1}
		if strings.Contains(e.Detail(), "0123456789abcdef") {
			t.Errorf("secret label echoed in Detail: %q", e.Detail())
		}
	}
	// Positive control: an ordinary label stays readable.
	if got := cleanIdentity("alice"); got != "alice" {
		t.Errorf("ordinary label changed: %q", got)
	}
}
