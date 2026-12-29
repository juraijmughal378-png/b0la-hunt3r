package replayplan

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: authSegments knew login/signin/
// oauth but not authenticate/authentication/logon/
// logoff/signout, so a recorded GET /authenticate/42
// drafted PUT/PATCH/DELETE write checks against the
// authentication endpoint itself — the exact surface
// the auth refusal exists to keep out of a plan. The
// GraphQL root-field check already refused
// authenticate/authentication spellings.
func TestReview20261229AuthSegmentSpellings(t *testing.T) {
	for _, seg := range []string{
		"authenticate", "authentication", "logon",
		"logoff", "signout", "sign-out",
	} {
		checks := Draft([]models.Exchange{
			owner("GET", "https://lab.example/"+seg+"/42"),
		}, "alice")
		if len(checks) != 0 {
			t.Errorf("/%s/42 drafted %d checks: %+v", seg, len(checks), checks)
		}
	}
	// The same words as a GraphQL root field refuse too.
	checks := Draft([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL:         "https://lab.example/graphql",
		RequestBody: `{"query":"mutation { logon { id } }"}`,
	}}, "alice")
	if len(checks) != 0 {
		t.Errorf("logon mutation drafted: %+v", checks)
	}
	// Positive controls: ordinary object routes,
	// including an authors collection, still draft the
	// standard set, and an ordinary GraphQL query
	// still drafts its read check.
	for _, url := range []string{
		"https://lab.example/notes/42",
		"https://lab.example/authors/42",
	} {
		if checks := Draft([]models.Exchange{owner("GET", url)}, "alice"); len(checks) != 4 {
			t.Errorf("%s drafted %d checks, want 4: %+v", url, len(checks), checks)
		}
	}
	checks = Draft([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL:         "https://lab.example/graphql",
		RequestBody: `{"query":"query { note(id:\"42\") { id } }"}`,
	}}, "alice")
	if len(checks) != 1 || checks[0].Kind != "read" {
		t.Errorf("ordinary GraphQL query changed: %+v", checks)
	}
}
