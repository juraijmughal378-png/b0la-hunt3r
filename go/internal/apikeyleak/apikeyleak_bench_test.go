package apikeyleak

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, ex(
			fmt.Sprintf("user%d", i%10), "GET",
			fmt.Sprintf("https://api.example.test/keys/%d", i), 200, "",
			`{"api_key":"Zq9W8e7R6t5Y4u3I2o1P0aSdF"}`))
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if entries := Analyze(exchanges); len(entries) == 0 {
			b.Fatal("no entries")
		}
	}
}
