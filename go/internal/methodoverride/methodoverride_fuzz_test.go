package methodoverride

import (
	"slices"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "GET", "https://api.example.test/orders/42?_method=DELETE", 200, "", 0)
	f.Add("bob", "POST", "https://api.example.test/orders/42", 200, "_method=patch", 1)
	f.Add("alice", "GET", "https://api.example.test/orders/42", 403, "", 2)
	f.Fuzz(func(t *testing.T, identity, method, rawURL string, status int, body string, mode int) {
		if status < 100 || status > 599 {
			return
		}
		const secret = "fuzz-secret-value"
		ex := models.Exchange{
			IdentityLabel: identity, Method: method, URL: rawURL, Status: status,
			RequestBody: body, ResponseBody: secret,
		}
		switch mode % 3 {
		case 0: // headers not captured
		case 1: // override header present, value must not leak
			ex.RequestHeaders = []models.HeaderRecord{
				{Name: "x-http-method-override", Present: true, Value: secret},
			}
		case 2: // headers captured, no override
			ex.RequestHeaders = []models.HeaderRecord{
				{Name: "accept", Present: true, Value: "application/json"},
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
			if !slices.IsSorted(e.Carriers) || !slices.IsSorted(e.Targets) {
				t.Fatalf("unsorted entry: %+v", e)
			}
			for _, target := range e.Targets {
				if !isVerb(target) {
					t.Fatalf("non-verb target recorded: %+v", e)
				}
			}
		}
		again := Analyze([]models.Exchange{ex, ex})
		if len(again) != len(entries) {
			t.Fatalf("non-deterministic: %d vs %d", len(entries), len(again))
		}
	})
}
