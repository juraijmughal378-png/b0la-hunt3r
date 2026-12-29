package replayplan

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass, vocabulary: recovery,
// passwordless, passkeys, credentials and activation are
// auth surface exactly like authenticate/logon, but the
// segment set missed them, so a recorded GET drafted
// PUT/PATCH/DELETE write checks against them.
func TestReview29bAuthSegmentVocabulary(t *testing.T) {
	for _, seg := range []string{
		"recovery", "passwordless", "passkeys",
		"credential", "credentials", "activation",
	} {
		checks := Draft([]models.Exchange{
			owner("GET", "https://lab.example/"+seg+"/42"),
		}, "alice")
		if len(checks) != 0 {
			t.Errorf("/%s/42 drafted %d checks: %+v", seg, len(checks), checks)
		}
	}
	// Positive controls: ordinary object routes still draft
	// the standard set.
	for _, url := range []string{
		"https://lab.example/notes/42",
		"https://lab.example/authors/42",
	} {
		if checks := Draft([]models.Exchange{owner("GET", url)}, "alice"); len(checks) != 4 {
			t.Errorf("%s drafted %d checks, want 4: %+v", url, len(checks), checks)
		}
	}
}
