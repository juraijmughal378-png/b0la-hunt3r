package hpp

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "GET", "https://api.example.test/v1/orders?id=1&id=2", 200, "")
	f.Add("bob", "POST", "https://api.example.test/v1/x?role=a", 200, `{"role": "b", "role": "c"}`)
	f.Add("alice", "POST", "https://api.example.test/v1/x", 400, "amount=1&amount=2")
	f.Add("alice", "POST", "https://api.example.test/v1/x", 200, `{"a": {"b": [1, {"c": "d"}]}, "a": 1}`)
	f.Add("alice", "GET", "https://api.example.test/v1/x?tag=%zz&tag=a", 200, "{broken")
	f.Add("alice", "POST", "/", 200, "id=1&id=2")
	f.Fuzz(func(t *testing.T, identity, method, url string, status int, body string) {
		if status < 100 || status > 599 {
			return
		}
		entries := Analyze([]models.Exchange{{
			IdentityLabel: identity, Method: method, URL: url,
			Status: status, RequestBody: body,
		}})
		for _, e := range entries {
			if e.MaxCopies < 2 {
				t.Fatalf("duplicate verdict with <2 copies: %+v", e)
			}
			if e.Hits < 1 || len(e.Statuses) == 0 {
				t.Fatalf("entry without hits/statuses: %+v", e)
			}
			switch e.Verdict {
			case VerdictSecurityDuplicated, VerdictCrossSource, VerdictDuplicatedMany:
				if !e.Loud {
					t.Fatalf("loud verdict marked quiet: %+v", e)
				}
			case VerdictDuplicated, VerdictRefusedOnly:
				if e.Loud {
					t.Fatalf("quiet verdict marked loud: %+v", e)
				}
			default:
				t.Fatalf("unknown verdict: %+v", e)
			}
			if e.Verdict == VerdictRefusedOnly && (status < 400 || status > 499) {
				t.Fatalf("refused-only from status %d: %+v", status, e)
			}
			if e.Verdict != VerdictRefusedOnly && (status < 200 || status > 299) {
				t.Fatalf("served verdict from status %d: %+v", status, e)
			}
			// The template never echoes the raw URL (which
			// would carry query values).
			if strings.Contains(url, "?") && e.Template == url {
				t.Fatalf("template echoed raw URL: %q", url)
			}
			if strings.Contains(e.Detail(), body) && len(body) > 12 {
				t.Fatalf("detail echoed request body: %s", e.Detail())
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "POST",
			URL:    fmt.Sprintf("https://api.example.test/v1/orders/%d?id=%d&id=%d", i, i, i+1),
			Status: 200,
			RequestBody: fmt.Sprintf(
				`{"role": "viewer", "role": "admin", "amount": %d, "note": "x"}`, i),
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
