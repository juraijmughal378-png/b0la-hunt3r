package searchfilter

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "GET", "https://api.example.test/v1/products/search?q=widget", 200)
	f.Add("alice", "GET", "https://api.example.test/v1/products?filter[a][b][c]=1", 200)
	f.Add("alice", "GET", "https://api.example.test/v1/products/search?q=*", 200)
	f.Add("alice", "GET", "https://api.example.test/v1/orders/42", 200)
	f.Fuzz(func(t *testing.T, identity, method, url string, status int) {
		if status < 100 || status > 599 {
			return
		}
		entries := Analyze([]models.Exchange{{
			IdentityLabel: identity, Method: method, URL: url, Status: status,
		}})
		for _, e := range entries {
			// Templates fold ID segments to {id} and
			// token segments to {redacted}: no raw numeric
			// or UUID segment may survive in a template.
			for _, seg := range strings.Split(e.Template, "/") {
				if numericRe.MatchString(seg) || uuidRe.MatchString(seg) {
					t.Fatalf("raw ID segment in template %q from %q", e.Template, url)
				}
			}
			if e.MaxDepth < 0 || e.MaxFilters < 0 || e.Hits < 1 {
				t.Fatalf("bad entry: %+v", e)
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL:    fmt.Sprintf("https://api.example.test/v1/products/search?q=item%d&sort=price", i),
			Status: 200,
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
