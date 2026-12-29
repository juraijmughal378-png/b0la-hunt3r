package cookieprefix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AU third pass: a prefix
// category spelled with combining marks (h + U+0301 +
// ost) or a long s (ſecure) judged nothing, while
// case, lookalike, percent- and entity-encoded
// spellings of the same recorder category were
// folded. An unrelated accented category stays
// unknown.
func TestReview20261229cUnicodeFoldedPrefixCategory(t *testing.T) {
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
		"h\u0301ost", "ho\u0301st", "\u017fecure",
		"secu\u0301re", "h\u0301ost-case",
		// Positive control: plain category still fires.
		"host",
	} {
		entries := mk(prefix)
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("prefix %q: entries = %+v, want loud violation", prefix, entries)
		}
	}
	if entries := mk("caf\u0301e"); len(entries) != 0 {
		t.Errorf("unrelated category flagged: %+v", entries)
	}
}
