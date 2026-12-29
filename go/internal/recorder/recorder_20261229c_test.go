package recorder

import (
	"strings"
	"testing"
)

// 2026-12-29 lane AR (third pass): the recorded-URL scrubber
// decoded a parameter name exactly once and split pairs on
// literal separators, so a double-encoded credential name
// (tok%2565n=…), an encoded-separator pair
// (x=1%26token%3d…) and an encoded purpose segment
// (/%72eset/…, /reset%2f…) all exported their secret verbatim
// while the plain spellings were redacted.
func TestLaneAR20261229cEncodedCredentialURLScrubbed(t *testing.T) {
	secret := strings.Join([]string{"SECRET", "VALUE", "29"}, "-")
	for _, raw := range []string{
		"https://lab.test/x?tok%2565n=" + secret,
		"https://lab.test/x?x=1%26token%3d" + secret,
		"https://lab.test/x?token%3d" + secret,
		"https://lab.test/%72eset/" + secret,
		"https://lab.test/reset%2dpassword/" + secret,
		"https://lab.test/reset%2f" + secret,
		"https://lab.test/reset_password/" + secret,
	} {
		if got := scrubRecordedURL(raw); strings.Contains(got, secret) {
			t.Errorf("scrubRecordedURL(%q) = %q, secret survives", raw, got)
		}
	}
	// Positive controls: ordinary paths and benign encoded
	// data stay byte-for-byte.
	for _, raw := range []string{
		"https://lab.test/notes/42?note=a%26b%3dc",
		"https://lab.test/reset/login",
		"https://lab.test/%72eset/login",
	} {
		if got := scrubRecordedURL(raw); got != raw {
			t.Errorf("scrubRecordedURL(%q) = %q, want unchanged", raw, got)
		}
	}
}
