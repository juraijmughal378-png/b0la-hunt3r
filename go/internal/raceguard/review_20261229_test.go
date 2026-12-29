package raceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: the punycode and unicode spellings of one
// host are one origin; splitting them hides a duplicate
// success recorded once under each spelling.
func TestReview29PunycodeHostGroupsWithUnicode(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://xn--mnchen-3ya.example.test/api/redeem", 200, `{}`),
		ex("alice", "POST", "https://münchen.example.test/api/redeem", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDuplicateSuccess ||
		entries[0].MaxDuplicates != 2 || entries[0].Hits != 2 {
		t.Fatalf("punycode/unicode host split duplicate: %+v", entries)
	}

	// Positive control: a genuinely different host stays a
	// separate group, so one success per host is no duplicate.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://xn--mnchen-3ya.example.test/api/redeem", 200, `{}`),
		ex("alice", "POST", "https://other.example.test/api/redeem", 200, `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("distinct hosts merged: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictDuplicateSuccess {
			t.Fatalf("cross-host duplicate fabricated: %+v", entries)
		}
	}
}
