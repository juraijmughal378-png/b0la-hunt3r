package injectmark

import (
	"slices"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "GET", "https://api.example.test/search?q=' OR 1=1-- ", 500,
		`{"q":"x"}`, "You have an error in your SQL syntax")
	f.Add("bob", "POST", "https://api.example.test/login", 200,
		`{"password":{"$ne":null}}`, `{"ok":true}`)
	f.Add("alice", "GET", "https://api.example.test/report", 200, "", "syntax error at or near")
	f.Fuzz(func(t *testing.T, identity, method, rawURL string, status int, reqBody, respBody string) {
		if status < 100 || status > 599 {
			return
		}
		ex := models.Exchange{
			IdentityLabel: identity, Method: method, URL: rawURL, Status: status,
			RequestBody: reqBody, ResponseBody: respBody,
		}
		entries := Analyze([]models.Exchange{ex, ex})
		for _, e := range entries {
			// Body text must never be copied into the entry.
			if len(respBody) > 24 && strings.Contains(e.Detail(), respBody) {
				t.Fatalf("response body leaked: %+v", e)
			}
			if e.Hits < 1 || e.Hits > 2 {
				t.Fatalf("hits out of range: %+v", e)
			}
			if !slices.IsSorted(e.Families) || !slices.IsSorted(e.Probes) {
				t.Fatalf("unsorted entry: %+v", e)
			}
		}
		again := Analyze([]models.Exchange{ex, ex})
		if len(again) != len(entries) {
			t.Fatalf("non-deterministic: %d vs %d", len(entries), len(again))
		}
	})
}
