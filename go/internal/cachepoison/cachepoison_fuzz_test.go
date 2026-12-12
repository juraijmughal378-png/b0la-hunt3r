package cachepoison

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "GET", "https://a.example.test/home", 200,
		"public, max-age=60", "", `<a href="https://evil.example.net/">x</a>`, true)
	f.Add("bob", "HEAD", "https://a.example.test/account", 200,
		"private, no-store", "x-forwarded-host", "", true)
	f.Add("alice", "POST", "https://a.example.test/home", 403,
		"public", "*", "https://a.example.test/self", false)
	f.Fuzz(func(t *testing.T, identity, method, rawURL string, status int,
		cc, vary, body string, unkeyed bool) {
		if status < 100 || status > 599 {
			return
		}
		var req []models.HeaderRecord
		if unkeyed {
			req = []models.HeaderRecord{hdr("x-forwarded-host", "")}
		}
		resp := []models.HeaderRecord{hdr("cache-control", cc)}
		if vary != "" {
			resp = append(resp, hdr("vary", vary))
		}
		entries := Analyze([]models.Exchange{{
			IdentityLabel: identity, Method: method, URL: rawURL,
			Status: status, RequestHeaders: req, ResponseHeaders: resp,
			ResponseBody: body,
		}})
		for _, e := range entries {
			if e.Hits <= 0 || e.ForeignHosts < 0 {
				t.Fatalf("bad counts: %+v", e)
			}
			if e.Loud && e.Verdict != VerdictUnkeyedCacheable && e.Verdict != VerdictForeignHost {
				t.Fatalf("quiet verdict marked loud: %+v", e)
			}
			// No raw input value may surface: the template
			// folds, the detail carries names/counts only.
			if rawURL != "" && e.Template == rawURL {
				t.Fatalf("template echoed raw URL: %q", rawURL)
			}
			// Distinctive values only: a 1-char cc like
			// "0" legitimately appears in counts/statuses
			// (fuzz corpus d44039d9, 2026-12-12).
			if len(cc) >= 10 && strings.Contains(e.Detail(), cc) {
				t.Fatalf("detail echoed cache-control value: %q", e.Detail())
			}
			if strings.Contains(e.Detail(), "evil.example.net") {
				t.Fatalf("detail leaked foreign host: %q", e.Detail())
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL:    fmt.Sprintf("https://a.example.test/items/%d", i),
			Status: 200,
			RequestHeaders: []models.HeaderRecord{
				hdr("x-forwarded-host", ""),
			},
			ResponseHeaders: []models.HeaderRecord{
				hdr("cache-control", "public, max-age=300"),
				hdr("vary", "accept-encoding"),
			},
			ResponseBody: `<a href="https://a.example.test/self">s</a>` +
				`<a href="https://cdn.other.test/x">c</a>`,
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
