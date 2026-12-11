package deserial

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         fmt.Sprintf("https://api.example.test/load/%d", i),
			RequestBody: `{"data":"rO0ABXNyABFqYXZhLmxhbmcuU3RyaW5n"}`,
		})
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if entries := Analyze(exchanges); len(entries) == 0 {
			b.Fatal("no entries")
		}
	}
}
