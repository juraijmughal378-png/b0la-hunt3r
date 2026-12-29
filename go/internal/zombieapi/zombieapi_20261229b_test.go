package zombieapi

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (vocabulary): stage-suffixed version
// segments (v1beta1, v1rc1 — the Google-style spellings
// versiondrift learned today) were not version segments here,
// so a served v1beta1 beside v2 formed no family and the
// old-version verdict never fired. A stage variant ranks
// below its release: v1beta1 beside v1 alone is still sprawl.
func TestZombieapi20261229bStageVersionSegments(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1beta1/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/v2/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
		entries[0].Oldest != "v1beta1" || entries[0].Newest != "v2" {
		t.Fatalf("v1beta1+v2: entries=%+v, want old-version v1beta1..v2", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1rc1/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/v1/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
		entries[0].Oldest != "v1rc1" || entries[0].Newest != "v1" {
		t.Fatalf("v1rc1+v1: entries=%+v, want old-version v1rc1..v1", entries)
	}
	// Positive control: a plain v1 beside v2 still verdicts.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/v2/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Fatalf("plain control: entries=%+v, want old-version", entries)
	}
	// Benign control: the digit-less stage spelling stays a
	// route word, and one stage variant alone is no sprawl.
	for _, pair := range [][2]string{
		{"https://api.example.test/v2beta/users", "https://api.example.test/users"},
		{"https://api.example.test/v1beta1/users", "https://api.example.test/v1beta1/orders"},
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 200, `{}`),
			ex("alice", "GET", pair[1], 200, `{}`),
		}); len(got) != 0 {
			t.Errorf("%s + %s: entries=%+v, want none", pair[0], pair[1], got)
		}
	}
}
