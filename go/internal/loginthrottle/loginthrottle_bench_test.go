package loginthrottle

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "POST", Status: 401,
			URL: "http://lab.example.test/api/auth/login", ResponseBody: `{"error":"bad"}`,
		})
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if len(Analyze(exchanges)) != 1 {
			b.Fatal("want 1 entry")
		}
	}
}
