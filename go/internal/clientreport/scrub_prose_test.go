package clientreport

// 2026-12-20: generating a client report from live
// packs showed remediation prose mangled —
// "object-level authorization [redacted] the data
// layer" — because the labelled-secret redactor
// treated the word after "authorization" as a
// credential. Prose must survive; labelled secrets
// must not.

import (
	"strings"
	"testing"
)

func TestScrubKeepsProseRedactsSecrets(t *testing.T) {
	prose := []string{
		"Enforce object-level authorization in the data layer on every request",
		"the token never stored or printed",
		"a secret is not a finding",
	}
	for _, s := range prose {
		if got := scrub(s); got != s {
			t.Errorf("prose mangled: %q -> %q", s, got)
		}
	}
	secrets := []string{
		"Authorization: Bearer abcdef123456",
		"token=hunter2secret",
		"password: correcthorsebatterystaple",
		"api_key AKIAIOSFODNN7EXAMPLE",
		"session_id abc123def456",
		"secret \"quoted-value-123\"",
		"password abc12",
		"password correct",
		"pwd abc123456",
		"secret \"abc\"",
	}
	for _, s := range secrets {
		got := scrub(s)
		for _, leak := range []string{"abcdef123456", "hunter2secret",
			"correcthorsebatterystaple", "AKIAIOSFODNN7EXAMPLE",
			"abc123def456", "quoted-value-123", "abc12",
			"correct", "abc123456", "\"abc\""} {
			if strings.Contains(got, leak) {
				t.Errorf("secret leaked: %q -> %q", s, got)
			}
		}
		if !strings.Contains(got, "[redacted") {
			t.Errorf("no redaction marker: %q -> %q", s, got)
		}
	}
}
