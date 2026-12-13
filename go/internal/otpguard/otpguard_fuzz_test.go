package otpguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("https://app.example.test/auth/otp?otp=123456", "", 200)
	f.Add("https://app.example.test/auth/2fa", `{"code":"1234"}`, 200)
	f.Add("https://app.example.test/auth/mfa", "pin=123456", 429)
	f.Fuzz(func(t *testing.T, rawURL, reqBody string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", URL: rawURL,
				RequestBody: reqBody, Status: status},
		})
		known := map[string]bool{
			VerdictCodeInURL:         true,
			VerdictShortCodeAccepted: true,
			VerdictAttemptVolume:     true,
			VerdictCodeAccepted:      true,
			VerdictThrottled:         true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
