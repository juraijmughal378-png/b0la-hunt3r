package recovery

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		identity := "alice"
		status := 200
		if i%2 == 1 {
			identity = "bob"
			status = 404
		}
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: identity, Method: "POST", Status: status,
			URL:          fmt.Sprintf("http://lab.example.test/api/auth/forgot-password?ref=%d", i%50),
			ResponseBody: `{"message":"ok"}`,
		})
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if len(Analyze(exchanges)) == 0 {
			b.Fatal("no entries")
		}
	}
}
