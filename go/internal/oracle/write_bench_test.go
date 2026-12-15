package oracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Speed is an official requirement: canonical hashing
// and write judging must stay cheap on realistic
// object bodies.
func BenchmarkCanonicalHash(b *testing.B) {
	body := `{"id":"42","title":"note","body":"` + strings.Repeat("x", 4096) +
		`","updated_at":"2026-12-15","version":3,"tags":["a","b","c"]}`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = CanonicalHash(body)
	}
}

func BenchmarkJudgeWrite(b *testing.B) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	snap := func(body string) Snapshot {
		return SnapshotFrom(replay.Result{Exchange: models.Exchange{
			Status: 200, ResponseBody: body,
		}}, marker)
	}
	pre := snap(`{"id":"42","body":"` + marker + `"}`)
	post := snap(`{"id":"42","body":"pwned"}`)
	in := WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: "PUT",
		Pre: pre, Post: post,
		Write: replay.Result{Exchange: models.Exchange{Status: 200}},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = JudgeWrite(in)
	}
}
