package isolationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/", "unsafe-none", "camera=*", 200)
	f.Add("https://app.example.test/", "same-origin", "geolocation=(self *)", 200)
	f.Add("https://app.example.test/", "", "payment=(*)", 404)
	f.Fuzz(func(t *testing.T, rawURL, coop, pp string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				Status:       status,
				ResponseBody: "<html></html>",
				RequestHeaders: []models.HeaderRecord{
					{Name: "cookie", Present: true},
				},
				ResponseHeaders: []models.HeaderRecord{
					{Name: "cross-origin-opener-policy", Present: true, Value: coop},
					{Name: "cross-origin-embedder-policy", Present: true, Value: "require-corp"},
					{Name: "cross-origin-resource-policy", Present: true, Value: "cross-origin"},
					{Name: "permissions-policy", Present: true, Value: pp},
					{Name: "feature-policy", Present: true, Value: "camera 'none'"},
					{Name: "content-type", Present: true, Value: "text/html"},
				}},
		})
		known := map[string]bool{
			VerdictCOOPUnsafeNone:      true,
			VerdictCOOPMissing:         true,
			VerdictCOEPWithoutCOOP:     true,
			VerdictCORPCrossOriginAuth: true,
			VerdictPermissionsWildcard: true,
			VerdictFeaturePolicyLegacy: true,
			VerdictIsolated:            true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
