package adminpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane F): privileged-function
// vocabulary beyond the original segment list —
// sysadmin / superadmin / staff / moderator /
// privileged routes served successes with no refusal
// and were not inventoried at all.
func TestReview20261229PrivilegedVocabulary(t *testing.T) {
	for _, path := range []string{
		"/sysadmin/users", "/superadmin/users",
		"/staff/users", "/moderator/users",
		"/privileged/users",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test"+path, 200),
		})
		if len(got) != 1 || got[0].Verdict != VerdictOpen {
			t.Errorf("%s: got %+v, want one open privileged route", path, got)
		}
	}
	// Positive controls: near-miss spellings stay quiet
	// (pinned), and a refusal still reads refused.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/administrator/users", 200),
	}); len(got) != 0 {
		t.Errorf("administrator flagged: %+v", got)
	}
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/staff/users", 403),
	})
	if len(got) != 1 || got[0].Verdict != VerdictRefused {
		t.Errorf("staff 403: got %+v, want refused", got)
	}
}
