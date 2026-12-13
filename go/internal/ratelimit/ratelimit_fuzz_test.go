package ratelimit

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "POST", "https://api.example.test/v1/otp/verify", 200, `{}`, "retry-after")
	f.Add("bob", "GET", "https://api.example.test/search", 429, `too many`, "")
	f.Add("alice", "POST", "https://api.example.test/login", 200, ``, "x-ratelimit-limit")
	f.Add("alice", "", "/export", 503, `rate limit`, "content-type")
	f.Fuzz(func(t *testing.T, identity, method, url string, status int, body, headerName string) {
		if status < 100 || status > 599 {
			return
		}
		var headers []models.HeaderRecord
		if headerName != "" {
			headers = []models.HeaderRecord{
				{Name: headerName, Present: true, Value: "FUZZ-SECRET-VALUE"}}
		}
		xs := make([]models.Exchange, 0, ServedThreshold)
		for i := 0; i < ServedThreshold; i++ {
			xs = append(xs, models.Exchange{
				IdentityLabel: identity, Method: method, URL: url,
				Status: status, ResponseBody: body,
				ResponseHeaders: headers,
			})
		}
		for _, e := range Analyze(xs) {
			if e.Hits != ServedThreshold || e.Served < 0 ||
				e.Served > e.Hits || e.Throttled < 0 ||
				e.Throttled > e.Hits {
				t.Fatalf("counts out of range: %+v", e)
			}
			if e.Loud != (e.Verdict == VerdictNoEvidenceManyHits) {
				t.Fatalf("loud only for no-evidence: %+v", e)
			}
			if strings.Contains(e.Detail(), "FUZZ-SECRET-VALUE") {
				t.Fatalf("header value leaked: %s", e.Detail())
			}
			// A bare path URL templates to itself —
			// that is correct, not a leak (fuzz
			// finding 2026-12-13, corpus f480afa3).
			// The leak shape is a template carrying
			// scheme/host/query/fragment from the
			// raw URL.
			if e.Template == url && url != "" &&
				(strings.Contains(url, "://") ||
					strings.ContainsAny(url, "?#")) {
				t.Fatalf("template echoed raw URL: %q", url)
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		status := 200
		if i%50 == 49 {
			status = 429
		}
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: fmt.Sprintf("user%d", i%4),
			Method:        "POST",
			URL:           fmt.Sprintf("https://api.example.test/v1/otp/verify/%d", i),
			Status:        status,
			ResponseBody:  `{"ok":true}`,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true},
				{Name: "x-ratelimit-remaining", Present: true},
			},
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
