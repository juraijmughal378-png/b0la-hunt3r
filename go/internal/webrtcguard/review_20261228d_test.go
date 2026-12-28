package webrtcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: a credential ternary whose condition
// is a known constant and whose taken branch is empty
// (false ? 'secret' : ”, true ? ” : 'secret') evaluates
// to an empty credential and must stay quiet, like the
// empty || / ?? expressions. A ternary that can yield a
// non-empty credential stays loud.
func TestReview20261228dConstantTernaryCredentialQuiet(t *testing.T) {
	for _, expr := range []string{
		`false ? 's3cr3tvalue' : ''`,
		`true ? '' : 's3cr3tvalue'`,
		`0 ? 's3cr3tvalue' : ''`,
		`1 ? '' : 's3cr3tvalue'`,
		`!true ? 's3cr3tvalue' : ''`,
		`null ? 's3cr3tvalue' : undefined`,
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
	// Positive controls: a ternary that can yield a
	// non-empty credential stays loud.
	for _, expr := range []string{
		`true ? 's3cr3tvalue' : ''`,
		`false ? '' : 's3cr3tvalue'`,
		`cond ? 's3cr3tvalue' : ''`,
		`cond ? '' : token`,
		`'s3cr3tvalue'`,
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
