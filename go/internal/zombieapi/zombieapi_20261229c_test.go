package zombieapi

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (vocabulary): hyphenated semver
// prerelease segments (v1-rc1, v1.0.0-rc.1) are the same
// stage spelling as the glued v1rc1 — a served v1-rc1
// beside v2 formed no family, so the old-version verdict
// never fired. The stage digit is still required.
func TestZombieapi20261229cHyphenatedStageSegments(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1-rc1/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/v2/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
		entries[0].Oldest != "v1rc1" || entries[0].Newest != "v2" {
		t.Fatalf("v1-rc1+v2: entries=%+v, want old-version v1rc1..v2", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1.0.0-rc.1/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/v1/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
		entries[0].Oldest != "v1rc1" || entries[0].Newest != "v1" {
		t.Fatalf("v1.0.0-rc.1+v1: entries=%+v, want old-version v1rc1..v1", entries)
	}
	// Positive control: the glued spelling still verdicts.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1rc1/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/v2/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Fatalf("glued control: entries=%+v, want old-version", entries)
	}
	// Benign controls: digit-less and unknown hyphenated
	// suffixes stay route words.
	for _, pair := range [][2]string{
		{"https://api.example.test/v1-rc/users", "https://api.example.test/users"},
		{"https://api.example.test/v1-foo1/users", "https://api.example.test/users"},
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 200, `{}`),
			ex("alice", "GET", pair[1], 200, `{}`),
		}); len(got) != 0 {
			t.Errorf("%s + %s: entries=%+v, want none", pair[0], pair[1], got)
		}
	}
}
