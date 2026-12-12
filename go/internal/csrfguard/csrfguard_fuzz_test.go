package csrfguard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "POST", "https://api.example.test/v1/transfer", 200, 0, "lax")
	f.Add("bob", "DELETE", "https://api.example.test/v1/users/12345", 204, 1, "none")
	f.Add("alice", "GET", "https://api.example.test/v1/transfer", 200, 2, "invalid")
	f.Add("alice", "PUT", "https://api.example.test/v1/transfer", 403, 3, "")
	f.Fuzz(func(t *testing.T, identity, method, url string, status, mode int, sameSite string) {
		if status < 100 || status > 599 {
			return
		}
		const secret = "fuzz-secret-value"
		ex := models.Exchange{
			IdentityLabel: identity, Method: method, URL: url, Status: status,
			RequestBody: secret, ResponseBody: secret,
		}
		switch mode % 4 {
		case 0: // headers not captured
		case 1: // cookie-authenticated, token header with a value that must not leak
			ex.RequestHeaders = []models.HeaderRecord{
				{Name: "cookie", Present: true, Value: secret},
				{Name: "x-csrf-token", Present: true, Value: secret},
			}
			ex.ResponseHeaders = []models.HeaderRecord{setCookie(session(sameSite, mode%8 == 1))}
		case 2: // cookie-authenticated, no defence
			ex.RequestHeaders = []models.HeaderRecord{{Name: "cookie", Present: true, Value: secret}}
			ex.ResponseHeaders = []models.HeaderRecord{setCookie(session(sameSite, false))}
		case 3: // bearer only
			ex.RequestHeaders = []models.HeaderRecord{{Name: "authorization", Present: true, Value: secret}}
			ex.ResponseHeaders = []models.HeaderRecord{}
		}
		entries := Analyze([]models.Exchange{ex})
		seen := map[string]bool{}
		for _, e := range entries {
			blob := fmt.Sprintf("%+v %s", e, e.Detail())
			if strings.Contains(blob, secret) {
				t.Fatalf("secret leaked: %s", blob)
			}
			if e.Hits < 1 {
				t.Fatalf("non-positive hits: %+v", e)
			}
			if !isStateChanging(e.Method) {
				t.Fatalf("non-state-changing method judged: %+v", e)
			}
			for _, s := range e.Statuses {
				if s < 200 || s > 299 {
					t.Fatalf("unserved status recorded: %+v", e)
				}
			}
			loud := e.Verdict == VerdictNoDefence || e.Verdict == VerdictWeakCookie
			if e.Loud != loud {
				t.Fatalf("loud flag wrong for verdict: %+v", e)
			}
			if e.Verdict == VerdictNoDefence && len(e.Defences) != 0 {
				t.Fatalf("no-defence entry carries defences: %+v", e)
			}
			if e.Verdict == VerdictDefence && len(e.Defences) == 0 {
				t.Fatalf("defence entry without defences: %+v", e)
			}
			if !slices.IsSorted(e.Defences) || !slices.IsSorted(e.WeakShapes) {
				t.Fatalf("unsorted names: %+v", e)
			}
			k := e.Method + " " + e.Template + " " + e.Verdict
			if seen[k] {
				t.Fatalf("duplicate entry key %q", k)
			}
			seen[k] = true
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		ex := cookiePost("alice",
			fmt.Sprintf("https://api.example.test/v1/users/%d/transfer", i), 200)
		switch i % 4 {
		case 0:
			ex.RequestHeaders = append(ex.RequestHeaders, hdr("origin"))
		case 1:
			ex.ResponseHeaders = []models.HeaderRecord{setCookie(session("lax", true))}
		case 2:
			ex.ResponseHeaders = []models.HeaderRecord{setCookie(session("none", false))}
		case 3:
			ex.RequestHeaders = nil
		}
		exchanges = append(exchanges, ex)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
