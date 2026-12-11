package signedurl

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The host is kept by design (scheme://host, as every
// module keeps its endpoint host); what must never leak
// is the object path or the signature value. The canary
// rides in both, under a fixed host.
func FuzzAnalyzeNeverLeaksSignature(f *testing.F) {
	f.Add("X-Amz-Expires=9999999")
	f.Add("Expires=1893456000")
	f.Fuzz(func(t *testing.T, extra string) {
		extra = strings.ReplaceAll(extra, "canary-secret", "x")
		body := "https://bucket.example.test/canary-secret?X-Amz-Signature=canary-secret&" + extra
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "http://lab.example.test/api/download", ResponseBody: body},
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), "canary-secret") ||
				strings.Contains(e.Endpoint, "canary-secret") {
				t.Fatalf("signature/path leaked: %s", e.Detail())
			}
		}
	})
}
