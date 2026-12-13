package jwtalg

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Added 2026-12-13: this module had no fuzz target.
// The kid value and signature carry a unique marker;
// neither must reach Detail or the endpoint template.
func FuzzAnalyzeNeverLeaksToken(f *testing.F) {
	f.Add("none", "../../etc/passwd", 200)
	f.Add("HS256", "key-1", 401)
	f.Fuzz(func(t *testing.T, alg, kid string, status int) {
		const marker = "FUZZKIDMARKER"
		header := `{"alg":"` + strings.ReplaceAll(alg, `"`, "") +
			`","kid":"` + marker + strings.ReplaceAll(kid, `"`, "") + `"}`
		token := base64.RawURLEncoding.EncodeToString([]byte(header)) +
			"." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1"}`)) +
			"." + marker
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL:    "http://lab.example.test/api/me?t=" + token,
				Status: status, ResponseBody: token},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), marker) ||
				strings.Contains(e.Endpoint, marker) {
				t.Fatalf("token material leaked: %s", e.Detail())
			}
			if e.Hits < 1 || len(e.Identities) == 0 {
				t.Fatalf("entry counts out of range: %+v", e)
			}
		}
	})
}
