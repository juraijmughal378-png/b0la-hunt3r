package exposure

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (wave W): the has-/reset- inventory
// exemptions in sensitiveMaterial were unconditional, so a
// value-bearing name laundered real credential material:
// passwordResetCode / passwordResetLink carry the reset
// credential itself, and hasPasswordValue carries the
// password — exactly the laundering the metadata rule was
// fixed for (passwordChangedValue), left open on these two
// prefixes. Inventory spellings stay quiet.
func TestReview20261228HasResetCannotLaunderMaterial(t *testing.T) {
	body := `{"hasPassword":true,"hasApiKey":true,
		"passwordResetAt":"2026-01-01T00:00:00Z",
		"passwordResetCode":"483920",
		"passwordResetLink":"https://lab/reset/abc123tokenvalue",
		"hasPasswordValue":"hunter2",
		"hasTokenValue":"tok-value-123",
		"resetPasswordValue":"hunter3",
		"passwordResetToken":"reset-material",
		"resetCode":"918273","statusCode":200,"zipCode":"10001",
		"realPassword":"hunter4"}`
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://lab/api/me", 200, body),
	}, nil)
	kinds := wave5zKinds(report)
	for _, quiet := range []string{
		"hasPassword", "hasApiKey", "passwordResetAt",
		"statusCode", "zipCode",
	} {
		if kinds[[2]string{quiet, "sensitive_field"}] {
			t.Fatalf("%s reported sensitive_field: %+v", quiet, report.Findings)
		}
	}
	for _, loud := range []string{
		"passwordResetCode", "passwordResetLink",
		"hasPasswordValue", "hasTokenValue",
		"resetPasswordValue", "passwordResetToken",
		"resetCode", "realPassword",
	} {
		if !kinds[[2]string{loud, "sensitive_field"}] {
			t.Fatalf("%s not reported sensitive_field: %+v", loud, report.Findings)
		}
	}
	for _, f := range report.Findings {
		for _, secret := range []string{
			"483920", "abc123tokenvalue", "hunter2",
			"tok-value-123", "hunter3", "reset-material", "hunter4",
		} {
			if strings.Contains(f.FieldPath, secret) ||
				strings.Contains(f.URL, secret) {
				t.Fatalf("secret %q leaked: %+v", secret, f)
			}
		}
	}
}
