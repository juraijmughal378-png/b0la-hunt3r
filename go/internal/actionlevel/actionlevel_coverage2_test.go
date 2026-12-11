package actionlevel

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's refused,
// inconclusive, own-only and default sentences and
// its re-read variant, pathSegments' unparseable URL,
// and the sort's template tiebreak.
func TestDetailEveryVerdict(t *testing.T) {
	cases := []struct {
		family Family
		want   string
	}{
		{Family{Template: "/api/docs/{id}", Verdict: VerdictCrossWriteSucceeded, CrossWriteSuccesses: 1, Verbs: []VerbStat{{Verb: "DELETE"}}},
			"1 cross-identity write(s) returned 2xx on objects another identity also touched (state-changing verbs exercised: DELETE); and no later re-read by another identity verified the change"},
		{Family{Template: "/api/docs/{id}", Verdict: VerdictCrossWriteSucceeded, CrossWriteSuccesses: 1, RereadAfterCrossWrite: true},
			"and a later re-read by another identity followed it"},
		{Family{Template: "/api/docs/{id}", Verdict: VerdictCrossWriteRefused, CrossWrites: 2},
			"2 cross-identity write(s) attempted, every one refused (401/403/404)"},
		{Family{Template: "/api/docs/{id}", Verdict: VerdictCrossWriteInconclusive, CrossWrites: 1},
			"1 cross-identity write(s) attempted, none succeeded but not every one was refused"},
		{Family{Template: "/api/docs/{id}", Verdict: VerdictOwnOnly, Writes: 3},
			"3 write(s) observed, never on an object another identity also touched"},
		{Family{Template: "/api/docs/{id}", Verdict: VerdictUnexercised, Reads: 2},
			"2 read(s) observed and no state-changing verb was ever exercised"},
	}
	for _, tc := range cases {
		if got := tc.family.Detail(); !strings.Contains(got, tc.want) {
			t.Errorf("Detail(%s) = %q, want %q", tc.family.Verdict, got, tc.want)
		}
	}
}

func TestPathSegmentsUnparseable(t *testing.T) {
	if got := pathSegments("://bad url"); got != nil {
		t.Fatalf("unparseable = %v, want nil", got)
	}
}

func TestSortTemplateTiebreak(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/z/docs/1", 200),
		ex("alice", "GET", "https://api.example.test/a/docs/1", 200),
	})
	if len(families) != 2 {
		t.Fatalf("families = %d, want 2", len(families))
	}
	// Both unexercised (same rank): template order
	// decides.
	if families[0].Template != "/a/docs/{id}" || families[1].Template != "/z/docs/{id}" {
		t.Fatalf("order = %s, %s", families[0].Template, families[1].Template)
	}
}
