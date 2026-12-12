package sessionfix

import (
	"slices"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "POST", "https://api.example.test/login", 200, 0)
	f.Add("anonymous", "GET", "https://api.example.test/login", 200, 1)
	f.Add("alice", "GET", "https://api.example.test/account;jsessionid=ABC", 200, 2)
	f.Add("alice", "POST", "https://api.example.test/logout", 302, 3)
	f.Fuzz(func(t *testing.T, identity, method, rawURL string, status, mode int) {
		if status < 100 || status > 599 {
			return
		}
		const secret = "fuzz-secret-value"
		ex := models.Exchange{
			IdentityLabel: identity, Method: method, URL: rawURL, Status: status,
			RequestBody: secret, ResponseBody: secret,
		}
		switch mode % 4 {
		case 0: // headers not captured
		case 1: // session cookie set
			ex.ResponseHeaders = []models.HeaderRecord{{
				Name: "set-cookie", Present: true, Value: secret,
				Cookies: []models.CookieFlags{{SessionLike: true}},
			}}
		case 2: // plain cookie set
			ex.ResponseHeaders = []models.HeaderRecord{{
				Name: "set-cookie", Present: true, Value: secret,
				Cookies: []models.CookieFlags{{SessionLike: false}},
			}}
		case 3: // headers captured, no cookie
			ex.ResponseHeaders = []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "application/json"},
			}
		}
		entries := Analyze([]models.Exchange{ex, ex})
		for _, e := range entries {
			if strings.Contains(e.Detail()+e.Template, secret) {
				t.Fatalf("value leaked: %+v", e)
			}
			if e.Hits < 1 || e.Hits > 2 {
				t.Fatalf("hits out of range: %+v", e)
			}
			if !slices.IsSorted(e.Identities) || !slices.IsSorted(e.Statuses) {
				t.Fatalf("unsorted entry: %+v", e)
			}
		}
		// Deterministic: same input, same output.
		again := Analyze([]models.Exchange{ex, ex})
		if len(again) != len(entries) {
			t.Fatalf("non-deterministic: %d vs %d", len(entries), len(again))
		}
		for i := range entries {
			if entries[i].Verdict != again[i].Verdict ||
				entries[i].Template != again[i].Template ||
				entries[i].Hits != again[i].Hits {
				t.Fatalf("non-deterministic entry %d", i)
			}
		}
	})
}
