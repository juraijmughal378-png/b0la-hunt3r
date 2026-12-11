package apicost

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
		exchanges = append(exchanges, ex(identity, "GET",
			fmt.Sprintf("http://h.test/api/items?limit=%d&page=%d", 20+i%5000, i%10),
			200, "", `[{"id":1},{"id":2}]`))
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if entries := Analyze(exchanges); len(entries) == 0 {
			b.Fatal("no entries")
		}
	}
}
