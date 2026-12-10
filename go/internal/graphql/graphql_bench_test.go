package graphql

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
		exchanges = append(exchanges, ex(identity, "POST", gqlURL, 200,
			gqlReq(`query($id: ID!) { user(id: $id) { id email profile { bio } } }`,
				fmt.Sprintf(`{"id":"%d"}`, i%50)),
			`{"data":{"user":{"id":"1","email":"a@x","profile":{"bio":"hi"}}}}`))
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if entries := Analyze(exchanges); len(entries) != 1 {
			b.Fatalf("entries = %d", len(entries))
		}
	}
}
