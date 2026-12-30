package matrixreport

import (
	"strings"
	"testing"
)

// Review 2026-12-30 (lane V wave3): recount/duplicate
// behaviour is pinned (duplicates count as recorded),
// but secret-label parity lagged sibling surfaces.
// Suffix forms (password_hash=, token_value=,
// otp_code=), camelCase names (dbPassword=), *_key
// names (encryption_key=) and credential/csrf labels
// reached the client report verbatim, as did token
// shapes evidenceindex already redacts. Failing-first,
// with prose controls.
func TestReview20261230SecretLabelParity(t *testing.T) {
	secret := strings.Join([]string{"probe", "value", "7319"}, "-")
	labels := []string{
		"password_hash", "auth_token_value", "token_value",
		"passwd_hash", "otp_code", "cookie_value",
		"dbPassword", "awsSecretAccessKey",
		"credentials", "credential", "csrf", "xsrf",
		"encryption_key", "signing_key", "master_key",
		"access_key", "secret_access_key", "session_key",
		"key", "recovery_code", "backup_code", "mfa_code",
		"database_url", "connection_string", "dsn",
	}
	for _, label := range labels {
		rows := []Row{{
			Name: "read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true,
			CleanupVerified: true, Detail: label + "=" + secret,
		}}
		for name, out := range map[string]string{
			"markdown": Markdown(rows, "alice", "bob"),
			"html":     HTML(rows, "alice", "bob"),
		} {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaks %s value", name, label)
			}
		}
	}
	shapes := []string{
		"AIza" + strings.Repeat("A", 35),
		"SG." + strings.Repeat("A", 22) + "." + strings.Repeat("B", 43),
		"dop_v1_" + strings.Repeat("a", 64),
		"pypi-" + strings.Repeat("A", 20),
		"xapp-1-" + strings.Repeat("A", 20),
		"ya29." + strings.Repeat("A", 20),
		"GOCSPX-" + strings.Repeat("A", 20),
		"shpat_" + strings.Repeat("a", 32),
		"ASIA" + strings.Repeat("A", 16),
		"xai-" + strings.Repeat("A", 20),
	}
	for _, shape := range shapes {
		out := Markdown([]Row{{
			Name: "read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true,
			CleanupVerified: true, Detail: "seen " + shape,
		}}, "alice", "bob")
		if strings.Contains(out, shape) {
			t.Errorf("markdown leaks token shape %.12s", shape)
		}
	}
	// Positive controls: vocabulary and prose stay.
	prose := Markdown([]Row{{
		Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true,
		Detail: "token_count=5 password_policy=strict " +
			"monkey=banana keyboard=us csrf rotation required; " +
			"credentials rotation required; key rotation required; " +
			"password=" + secret,
	}}, "alice", "bob")
	for _, want := range []string{
		"token_count=5", "password_policy=strict",
		"monkey=banana", "keyboard=us",
		"csrf rotation required", "credentials rotation required",
		"key rotation required",
	} {
		if !strings.Contains(prose, want) {
			t.Errorf("prose %q over-redacted\n%s", want, prose)
		}
	}
	if strings.Contains(prose, secret) {
		t.Errorf("plain labelled secret leaked\n%s", prose)
	}
}
