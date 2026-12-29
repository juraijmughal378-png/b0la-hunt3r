package otpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane H: one-time-password,
// two-factor and confirm-code endpoints, a namespaced
// XML code element and a JSON array code value all
// carried a short accepted code past the inventory.
// Code values are assembled at runtime and never echo.
func TestReview20261229CodeShapes(t *testing.T) {
	code := strings.Repeat("7", 4)
	cases := map[string]struct{ url, body string }{
		"one-time-password": {"https://app.example.test/one-time-password", "code=" + code},
		"two-factor":        {"https://app.example.test/two-factor", "code=" + code},
		"confirm-code":      {"https://app.example.test/confirm-code", "code=" + code},
		"xml namespaced":    {"https://app.example.test/account", `<x:req xmlns:x="urn:x"><x:otp>` + code + `</x:otp></x:req>`},
		"json array value":  {"https://app.example.test/account", `{"otp":["` + code + `"]}`},
		// Positive control: plain otp endpoint still fires.
		"otp control": {"https://app.example.test/otp", "code=" + code},
	}
	for name, tc := range cases {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: tc.url, RequestBody: tc.body,
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictShortCodeAccepted ||
			!entries[0].Loud {
			t.Errorf("%s: entries = %+v, want loud short-code", name, entries)
			continue
		}
		if strings.Contains(entries[0].Detail(), code) {
			t.Errorf("%s: detail leaks code: %s", name, entries[0].Detail())
		}
	}
	// A generic code on a plain endpoint still does not
	// count, and /auth/verify stays a non-OTP endpoint.
	for _, url := range []string{
		"https://app.example.test/profile",
		"https://app.example.test/auth/verify",
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: url, RequestBody: "code=" + code,
		}})
		if len(entries) != 0 {
			t.Errorf("%s flagged: %+v", url, entries)
		}
	}
}
