package otpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AN: passcode/mfa_code/security_code/
// auth_code/2fa_code are specifically-named one-time codes
// like otp_code; a short one accepted anywhere is loud.
func TestReview20261228bCodeParamNames(t *testing.T) {
	for _, body := range []string{
		"passcode=1234", "mfa_code=1234", "securityCode=1234",
		"auth_code=123", `{"two_factor_code":"1234"}`,
		"2fa_code=1234",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/account/confirm",
			RequestBody: body,
		}})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictShortCodeAccepted ||
			!entries[0].Loud {
			t.Fatalf("body %s missed: %+v", body, entries)
		}
		if strings.Contains(entries[0].Detail(), "1234") {
			t.Fatalf("detail leaks code: %s", entries[0].Detail())
		}
	}
	// Positive controls: otp still counts; a generic code
	// on a plain endpoint still does not.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/account/confirm",
			RequestBody: "otp=1234"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/profile",
			RequestBody: "code=1234"},
	})
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("controls broke: %+v", entries)
	}
}
