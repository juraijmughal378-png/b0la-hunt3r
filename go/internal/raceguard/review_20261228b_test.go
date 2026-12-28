package raceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave Z (2026-12-28): tokens() folds fullwidth
// lookalikes, so api／redeem became the single glued
// token "api/redeem" — the folded separator was never
// split on, and a unicode-slash spelling of a
// race-prone route inventoried nothing (searchfilter
// already treats these as path separators).
func TestReview20261228UnicodeSlashSeparatesTokens(t *testing.T) {
	for _, u := range []string{
		"https://h.test/api／redeem", // fullwidth solidus
		"https://h.test/api＼redeem", // fullwidth backslash
		"https://h.test/api∕redeem", // division slash
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", u, 200, `{}`),
		})
		if len(entries) != 1 {
			t.Fatalf("unicode-slash race route missed: %s -> %+v", u, entries)
		}
	}
	// The fullwidth spelling is the same route as the
	// ASCII one: identical bodies duplicate together.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://h.test/api／redeem", 200, `{}`),
		ex("alice", "POST", "https://h.test/api/redeem", 200, `{}`),
	})
	e := find(t, entries, VerdictDuplicateSuccess)
	if e.MaxDuplicates != 2 || e.Template != "/api/redeem" {
		t.Fatalf("unicode-slash spelling must group with ASCII route: %+v", entries)
	}
	// Lookalikes behind a unicode slash stay quiet.
	for _, u := range []string{
		"https://h.test/api／likely",
		"https://h.test/api／redeemed",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", u, 200, `{}`),
		})
		if len(entries) != 0 {
			t.Fatalf("lookalike must stay quiet: %s -> %+v", u, entries)
		}
	}
}
