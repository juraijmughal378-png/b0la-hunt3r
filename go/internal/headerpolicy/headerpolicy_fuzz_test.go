package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyzeNeverLeaksHeaderValues: arbitrary recorded
// header names/values and cookie flags must never crash
// the analysis or echo a planted secret into a verdict,
// endpoint or detail line (details are fixed templates).
func FuzzAnalyzeNeverLeaksHeaderValues(f *testing.F) {
	f.Add("cache-control", "public", "lax", true)
	f.Add("strict-transport-security", "max-age=1", "none", true)
	f.Add("x-frame-options", "ALLOW-FROM https://x.example.test", "", false)
	f.Add("", "", "", false)
	f.Fuzz(func(t *testing.T, name, value, sameSite string, sessionLike bool) {
		const secret = "planted-secret-value"
		resp := []models.HeaderRecord{
			{Name: name, Present: true, Value: value + secret},
			{Name: "set-cookie", Present: true, Value: secret,
				Cookies: []models.CookieFlags{
					{SessionLike: sessionLike, SameSite: sameSite + secret},
				}},
			{Name: "cache-control", Present: true, Value: "public"},
		}
		ex := models.Exchange{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:             "https://api.example.test/page",
			RequestHeaders:  []models.HeaderRecord{{Name: "authorization", Present: true}},
			ResponseHeaders: resp,
		}
		for _, e := range Analyze([]models.Exchange{ex}) {
			if strings.Contains(e.Verdict+e.Endpoint+e.Detail(), secret) {
				t.Fatalf("secret leaked: %+v", e)
			}
		}
		_ = CoverageOf([]models.Exchange{ex})
	})
}
