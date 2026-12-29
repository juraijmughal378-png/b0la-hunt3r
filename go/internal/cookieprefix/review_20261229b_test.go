package cookieprefix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AC second pass: a prefix
// category spelled percent- or entity-encoded
// (%68ost, &#104;ost) judged nothing, while case,
// lookalike and separator spellings of the same
// recorder category were folded. A double-encoded
// category stays unknown.
func TestReview20261229bEncodedPrefixCategory(t *testing.T) {
	mk := func(prefix string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x",
			ResponseHeaders: []models.HeaderRecord{{
				Name: "set-cookie", Present: true,
				Cookies: []models.CookieFlags{{Prefix: prefix}},
			}},
		}})
	}
	for _, prefix := range []string{
		"%68ost", "&#104;ost", "%73ecure",
		// Positive control: plain category still fires.
		"host",
	} {
		entries := mk(prefix)
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("prefix %q: entries = %+v, want loud violation", prefix, entries)
		}
	}
	if entries := mk("%2568ost"); len(entries) != 0 {
		t.Errorf("double-encoded category flagged: %+v", entries)
	}
}
