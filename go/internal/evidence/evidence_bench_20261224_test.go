package evidence

// Benchmarks (2026-12-24): pack building is on the
// finding path; measure it rather than guess.

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func BenchmarkBuildPack(b *testing.B) {
	ex := func(label string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			URL: "http://127.0.0.1:8888/api/notes/1", Status: 200,
			ResponseBody: `{"id":"note-1","body":"private"}`}
	}
	in := Input{
		Decision: oracle.Decision{
			Verdict: oracle.Confirmed, Rule: oracle.RuleCanaryMarker,
			Class: oracle.ClassObjectRead, OwnerLabel: "alice",
			AccessedAs: "bob", Reportable: true, Reproductions: 2,
			MarkerHash: strings.Repeat("a", 64),
			Reason:     "canary marker present in cross-identity response",
		},
		Baseline:    ex("alice"),
		First:       replay.Result{Exchange: ex("bob")},
		Second:      replay.Result{Exchange: ex("bob")},
		GeneratedAt: time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC),
		RunTimestamps: []time.Time{
			time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
			time.Date(2026, 12, 24, 10, 1, 0, 0, time.UTC),
		},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Build(in); err != nil {
			b.Fatal(err)
		}
	}
}
