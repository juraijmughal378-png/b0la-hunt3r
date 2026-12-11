package piileak

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "GET", "https://api.example.test/v1/users/42", 200,
		`{"email": "alice@example.test", "apiKey": "secret"}`)
	f.Add("bob", "GET", "https://api.example.test/v1/orders/7", 200,
		`{"ref": "4111111111111111"}`)
	f.Add("alice", "GET", "https://api.example.test/v1/users/42", 200, `not json`)
	f.Add("alice", "GET", "https://api.example.test/v1/users/42", 404,
		`{"email": "alice@example.test"}`)
	f.Fuzz(func(t *testing.T, identity, method, url string, status int, body string) {
		if status < 100 || status > 599 {
			return
		}
		entries := Analyze([]models.Exchange{{
			IdentityLabel: identity, Method: method, URL: url,
			Status: status, ResponseBody: body,
		}})
		for _, e := range entries {
			// A detail must never carry a *value* from the
			// body: field names are schema and are allowed,
			// but no value fragment may appear. Check only
			// the verdict sentence (before the identities
			// list — a fuzz identity label may itself
			// contain "@" or digits). Values are checked by
			// shape: any digit run of 6+ from the body, or
			// an "@" from an email value, in the verdict
			// sentence is a leak.
			sentence := e.Detail()
			if i := strings.Index(sentence, ";"); i >= 0 {
				sentence = sentence[:i]
			}
			if strings.Contains(sentence, "@") {
				t.Fatalf("detail leaked an email value: %s", e.Detail())
			}
			for _, run := range digitRuns(body, 6) {
				if strings.Contains(sentence, run) {
					t.Fatalf("detail leaked digit run %q: %s", run, e.Detail())
				}
			}
			if e.Hits < 1 || len(e.Identities) == 0 {
				t.Fatalf("bad entry: %+v", e)
			}
		}
	})
}

// digitRuns returns the maximal digit runs of at
// least min length in s.
func digitRuns(s string, min int) []string {
	var out []string
	start := -1
	for i, r := range s {
		if r >= '0' && r <= '9' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start >= min {
				out = append(out, s[start:i])
			}
			start = -1
		}
	}
	if start >= 0 && len(s)-start >= min {
		out = append(out, s[start:])
	}
	return out
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL:          fmt.Sprintf("https://api.example.test/v1/users/%d", i),
			Status:       200,
			ResponseBody: `{"id": 1, "email": "a@example.test", "role": "user"}`,
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
