package webrtcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a credential expression composed
// only of known empty/falsy literals evaluates to an
// empty credential (” || ”, undefined ?? ”), so it
// must stay quiet like credential:” — only a value
// that can actually be non-empty is loud.
func TestReview20261228EmptyCredentialExpressionsQuiet(t *testing.T) {
	for _, expr := range []string{
		`'' || ''`,
		`undefined || ''`,
		`null ?? ''`,
		`'' ?? 's3cr3tvalue'`, // ?? keeps '' — only null/undefined fall through
		`false || 0`,
		`0 || '' || null`,
	} {
		body := `const c={urls:'turn:relay.example.test:3478',credential:` + expr + `};`
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		by := verdicts(entries)
		if _, loud := by[VerdictTURNCredentials]; loud {
			t.Errorf("credential:%s flagged loud: %+v", expr, entries)
		}
		if e, ok := by[VerdictTURNServer]; !ok || e.Loud {
			t.Errorf("credential:%s want quiet TURN server: %+v", expr, entries)
		}
	}
	// Positive controls: an expression that can yield a
	// non-empty credential stays loud.
	for _, expr := range []string{
		`'s3cr3tvalue' || ''`,
		`'' || 's3cr3tvalue'`,
		`null ?? 's3cr3tvalue'`,
		`token || ''`,
		`'' || token`,
	} {
		body := `const c={urls:'turn:relay.example.test:3478',credential:` + expr + `};`
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/call", body),
		})
		if e, ok := verdicts(entries)[VerdictTURNCredentials]; !ok || !e.Loud {
			t.Errorf("credential:%s want loud credentials: %+v", expr, entries)
		}
	}
}
