package websocket

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		identity := "alice"
		if i%2 == 1 {
			identity = "bob"
		}
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: identity, Method: "GET", Status: 101,
			URL: fmt.Sprintf("wss://lab.example.test/ws/room/%d?token=x", i%50),
		})
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if len(Analyze(exchanges)) == 0 {
			b.Fatal("no entries")
		}
	}
}
