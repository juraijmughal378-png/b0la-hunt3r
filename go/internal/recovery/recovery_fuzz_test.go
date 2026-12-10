package recovery

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyzeNeverLeaksResetToken(f *testing.F) {
	f.Add("http://lab.example.test/reset-password?reset_token=seed-secret", `{"reset_token":"seed-secret"}`, 200)
	f.Add("http://lab.example.test/forgot-password", `{}`, 404)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", URL: rawURL, Status: status, ResponseBody: body},
			{IdentityLabel: "bob", Method: "POST", URL: rawURL, Status: status, ResponseBody: body},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail()+e.Endpoint, "seed-secret") {
				t.Fatalf("secret leaked: %s %s", e.Endpoint, e.Detail())
			}
		}
	})
}
