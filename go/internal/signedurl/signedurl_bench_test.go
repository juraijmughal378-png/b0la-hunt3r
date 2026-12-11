package signedurl

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, ex("alice", "GET",
			"http://h.test/api/download", 200,
			fmt.Sprintf(`{"url":"https://bucket%d.example.test/o?X-Amz-Expires=%d&X-Amz-Signature=x"}`, i%50, 900+i)))
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if entries := Analyze(exchanges); len(entries) == 0 {
			b.Fatal("no entries")
		}
	}
}
