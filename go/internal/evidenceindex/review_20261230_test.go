package evidenceindex

import (
	"strings"
	"testing"
)

// Review 2026-12-30 (lane V wave3): suffix secret
// labels (password_hash=, token_value=, otp_code=)
// and credential/csrf/passphrase labels indexed raw
// and Valid=yes, although findingstore learned the
// suffix forms on 2026-12-29. Duplicate entries and
// recount arithmetic are pinned as recorded.
// Failing-first, with prose controls.
func TestReview20261230SecretLabelParity(t *testing.T) {
	secret := strings.Join([]string{"probe", "value", "7319"}, "-")
	labels := []string{
		"password_hash", "auth_token_value", "token_value",
		"otp_code", "credentials", "credential",
		"csrf", "xsrf", "passphrase", "passcode",
		"recovery_code", "backup_code",
		"database_url", "connection_string", "dsn",
	}
	for _, label := range labels {
		md := Markdown([]Entry{{
			Dir: "p", Title: label + "=" + secret, Valid: true,
		}})
		if strings.Contains(md, secret) {
			t.Errorf("title %s= leaked secret", label)
		}
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("title %s= counted valid\n%s", label, md)
		}
	}
	// Positive controls: vocabulary/prose stay valid.
	for _, title := range []string{
		"token_count=5 password_policy=strict monkey=banana keyboard=us",
		"csrf rotation required; credentials rotation required",
		"passphrase rotation required; passcode expired",
	} {
		md := Markdown([]Entry{{Dir: "p", Title: title, Valid: true}})
		if !strings.Contains(md, "- Valid: 1") {
			t.Errorf("prose title %q demoted\n%s", title, md)
		}
	}
}
