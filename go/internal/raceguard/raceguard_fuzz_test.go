package raceguard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("POST", "https://api.example.test/v1/coupon/redeem", 200, `{"code":"x"}`)
	f.Add("POST", "https://api.example.test/v1/wallet/withdraw", 409, `{}`)
	f.Add("GET", "https://api.example.test/v1/balance", 200, ``)
	f.Add("DELETE", "https://api.example.test/v1/reserve/42", 204, ``)
	f.Add("POST", "https://api.example.test/v1/profile", 200, `{"name":"a"}`)
	f.Fuzz(func(t *testing.T, method, url string, status int, body string) {
		if status < 100 || status > 599 {
			return
		}
		// The marker rides in the request body only; it
		// must never surface in a template or a detail.
		// The exchange is duplicated so the duplicate
		// path is exercised whenever the shape allows.
		marked := "zzsecretzz" + body
		e := models.Exchange{
			IdentityLabel: "alice", Method: method, URL: url,
			Status: status, RequestBody: marked,
		}
		entries := Analyze([]models.Exchange{e, e})
		for _, en := range entries {
			if strings.Contains(en.Template, "zzsecretzz") ||
				strings.Contains(en.Detail(), "zzsecretzz") {
				t.Fatalf("request body leaked: template=%q detail=%q",
					en.Template, en.Detail())
			}
			if en.Template == url && (strings.Contains(url, "?") ||
				strings.Contains(url, "://")) {
				t.Fatalf("template echoed raw URL: %q", url)
			}
			if !strings.HasPrefix(en.Template, "/") ||
				strings.Contains(en.Template, "?") {
				t.Fatalf("template is not a folded path: %q", en.Template)
			}
			if en.Hits < 0 || en.Successes < 0 || en.MaxDuplicates < 0 {
				t.Fatalf("negative count: %+v", en)
			}
			if en.Successes > en.Hits || en.MaxDuplicates > en.Successes {
				t.Fatalf("inconsistent counts: %+v", en)
			}
			if !slices.IsSorted(en.Identities) ||
				!slices.IsSorted(en.Statuses) {
				t.Fatalf("unsorted identities/statuses: %+v", en)
			}
			loud := en.Verdict == VerdictDuplicateSuccess ||
				en.Verdict == VerdictNoIdempotencyGuard
			if en.Loud != loud {
				t.Fatalf("loud flag disagrees with verdict: %+v", en)
			}
			// Headers are never captured in this fuzz, so
			// the guard verdict is unjudgeable throughout.
			if en.Verdict == VerdictNoIdempotencyGuard || en.HeadersCaptured {
				t.Fatalf("guard judged without captured headers: %+v", en)
			}
		}
		// Loud entries sort before quiet ones.
		for i := 1; i < len(entries); i++ {
			if !entries[i-1].Loud && entries[i].Loud {
				t.Fatalf("loud entry after quiet: %+v", entries)
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		e := models.Exchange{
			IdentityLabel: fmt.Sprintf("user-%d", i%10),
			Method:        "POST",
			URL: fmt.Sprintf("https://api.example.test/v1/wallet/%d/transfer",
				i%50),
			Status:      200,
			RequestBody: fmt.Sprintf(`{"amount":%d}`, i%25),
		}
		if i%3 == 0 {
			e.RequestHeaders = []models.HeaderRecord{
				{Name: "content-type", Present: true},
			}
		}
		if i%7 == 0 {
			e.Status = 409
		}
		exchanges = append(exchanges, e)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
