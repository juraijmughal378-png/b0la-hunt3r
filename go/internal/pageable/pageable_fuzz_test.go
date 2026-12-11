package pageable

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "GET", "https://api.example.test/v1/orders?limit=5000", 200, `[]`)
	f.Add("bob", "GET", "https://api.example.test/v1/orders", 200, `[{"id":1}]`)
	f.Add("alice", "GET", "https://api.example.test/v1/orders?offset=20000", 200, ``)
	f.Add("alice", "POST", "https://api.example.test/v1/orders?limit=5000", 200, `[]`)
	f.Fuzz(func(t *testing.T, identity, method, url string, status int, body string) {
		if status < 100 || status > 599 {
			return
		}
		entries := Analyze([]models.Exchange{{
			IdentityLabel: identity, Method: method, URL: url,
			Status: status, ResponseBody: body,
		}})
		for _, e := range entries {
			// No verdict may ever carry a raw value from the
			// input: templates fold IDs/tokens, details carry
			// counts and thresholds only.
			if e.Template == url && url != "" {
				t.Fatalf("template echoed raw URL: %q", url)
			}
			if e.MaxPageSize < 0 || e.MaxOffset < 0 || e.MaxPage < 0 || e.MaxBodyBytes < 0 {
				t.Fatalf("negative maximum: %+v", e)
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL:    fmt.Sprintf("https://api.example.test/v1/orders?limit=%d", i%2000),
			Status: 200, ResponseBody: `[{"id":1},{"id":2}]`,
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
