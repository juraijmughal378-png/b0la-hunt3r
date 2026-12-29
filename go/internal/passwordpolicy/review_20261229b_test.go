package passwordpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AC second pass: a pattern
// spelled with JS unicode escapes (\u002e, \u{2e},
// [\u0061-z]) is a real browser constraint (patterns
// compile with the v flag), but RE2 rejects the
// spelling, so it inventoried as no-minlength instead
// of being judged weak or strong on its merits.
func TestReview20261229bUnicodeEscapePattern(t *testing.T) {
	page := func(pattern string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/signup",
			ResponseBody: `<form><input type="password" pattern="` + pattern +
				`" autocomplete="new-password"></form>`,
		}})
	}
	for _, pattern := range []string{`\u002e{4,}`, `\u{2e}{4,}`, `[\u0061-z]{4,}`} {
		entries := page(pattern)
		if len(entries) != 1 || entries[0].Verdict != VerdictWeakMinlength ||
			!entries[0].Loud {
			t.Errorf("pattern %q: entries = %+v, want loud weak", pattern, entries)
		}
	}
	// Positive controls: the same escapes requiring
	// 12+ stay strong.
	for _, pattern := range []string{`\u002e{12,}`, `\u{2e}{12,}`} {
		entries := page(pattern)
		if len(entries) != 1 || entries[0].Verdict != VerdictStrongShape {
			t.Errorf("pattern %q: entries = %+v, want strong", pattern, entries)
		}
	}
}
