package passwordpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane H: a JS-only lookahead pattern
// got the benefit of the doubt and posed as a strong
// shape even when it allows a 4-character password:
// pattern="(?=.{4,}).*" inventoried quiet strong. The
// lookahead is a constraint a candidate must satisfy,
// not a reason to stop judging the pattern.
func TestReview20261229LookaheadPatternWeak(t *testing.T) {
	page := func(pattern string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/signup",
			ResponseBody: `<form><input type="password" pattern="` + pattern +
				`" autocomplete="new-password"></form>`,
		}})
	}
	for _, pattern := range []string{
		`(?=.{4,}).*`,
		`(?=.*\d).{6,}`,
		`(?=.*[a-z])(?=.*\d).{4,}`,
		`(?!.*\s).{5,}`,
	} {
		entries := page(pattern)
		if len(entries) != 1 || entries[0].Verdict != VerdictWeakMinlength ||
			!entries[0].Loud {
			t.Errorf("pattern %q: entries = %+v, want loud weak", pattern, entries)
		}
	}
	// Positive controls: lookaheads that really require
	// 12+ stay strong, as does a plain strong pattern.
	for _, pattern := range []string{
		`(?=.{12,}).*`,
		`(?=.*\d)(?=.*[a-z]).{12,}`,
		`.{12,}`,
	} {
		entries := page(pattern)
		if len(entries) != 1 || entries[0].Verdict != VerdictStrongShape {
			t.Errorf("pattern %q: entries = %+v, want strong", pattern, entries)
		}
	}
}
