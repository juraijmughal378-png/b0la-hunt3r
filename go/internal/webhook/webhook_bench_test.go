package webhook

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Speed is an official requirement (2026-12-05): the
// inventory must stay cheap over large recordings.
func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		identity := "alice"
		if i%2 == 1 {
			identity = "bob"
		}
		exchanges = append(exchanges, ex(identity, "POST",
			"http://h.test/api/webhooks", 201,
			fmt.Sprintf(`{"callback_url":"https://hooks%d.example.test/x"}`, i%50), `{}`))
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if entries := Analyze(exchanges); len(entries) == 0 {
			b.Fatal("no entries")
		}
	}
}
