package findingstore

import (
	"strings"
	"testing"
)

// Review 2026-12-30 (lane V wave3): credential/csrf/
// passphrase/*_key labels and several known token
// shapes persisted verbatim at rest, although
// evidenceindex redacts the shapes and matrixreport
// learned passphrase/passcode on 2026-12-29.
// Duplicate/recount behaviour is pinned (first wins,
// reportable upgrade). Failing-first, with controls.
func TestReview20261230SecretLabelParity(t *testing.T) {
	secret := strings.Join([]string{"probe", "value", "7319"}, "-")
	base := Finding{Class: "object_read", OwnerLabel: "alice",
		AccessedAs: "bob", Method: "GET",
		URL: "https://h.test/api/orders/1", Reportable: true}
	labels := []string{
		"credentials", "credential", "csrf", "xsrf",
		"encryption_key", "signing_key", "master_key",
		"access_key", "key", "recovery_code",
		"database_url", "connection_string", "dsn",
		"passphrase", "passcode", "phpsessid",
	}
	for _, label := range labels {
		s := New()
		f := base
		f.Title = label + "=" + secret
		s.Add(f)
		if got := s.All()[0].Title; strings.Contains(got, secret) {
			t.Errorf("title %s= stored with secret intact: %q", label, got)
		}
	}
	shapes := []string{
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
		s := New()
		f := base
		f.Title = "seen " + shape
		s.Add(f)
		if got := s.All()[0].Title; strings.Contains(got, shape) {
			t.Errorf("token shape %.12s stored intact: %q", shape, got)
		}
	}
	// Positive controls: vocabulary/prose survive, and
	// a plain labelled secret is still redacted.
	s := New()
	f := base
	f.Title = "token_count=5 password_policy=strict monkey=banana " +
		"keyboard=us csrf rotation required"
	s.Add(f)
	if got := s.All()[0].Title; got != f.Title {
		t.Errorf("ordinary labels over-redacted: %q", got)
	}
	s = New()
	f.Title = "password=" + secret
	s.Add(f)
	if got := s.All()[0].Title; strings.Contains(got, secret) {
		t.Errorf("plain labelled secret stored intact: %q", got)
	}
}
