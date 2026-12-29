package findingstore

// Adversarial review 2026-12-29 (lane Q3): compound
// secret labels (db_password=, aws_secret_access_key=,
// password_hash=, my_api_key=) persisted verbatim at
// rest because the labelled-secret pattern required a
// word boundary immediately before the core label and
// the separator immediately after it. A token-shaped
// host label and a non-numeric port likewise rode into
// the stored URL and the fingerprint template verbatim
// (a path segment with the same shape is hashed).
// Failing-first, with positive controls that ordinary
// labels, hosts and ports are preserved and distinct
// token hosts stay distinct.

import (
	"strings"
	"testing"
)

func TestReview20261229CompoundSecretLabelsRedacted(t *testing.T) {
	base := Finding{Class: "object_read", OwnerLabel: "alice",
		AccessedAs: "bob", Method: "GET",
		URL: "https://h.test/api/orders/1", Reportable: true}
	for _, tc := range []struct{ title, secret string }{
		{"db_password=hunter2x", "hunter2x"},
		{"aws_secret_access_key=wJalrXUtnFEMIK7MDENG", "wJalrXUtnFEMIK7MDENG"},
		{"my_api_key=abcdef123456", "abcdef123456"},
		{"password_hash=$2b$12$abcdefghijklmnopqrstuv", "abcdefghijklmnopqrstuv"},
		{"user_password=hunter2x", "hunter2x"},
		{"auth_token_value=abcdef123456", "abcdef123456"},
		{"dbPassword=hunter2x", "hunter2x"},
		{"awsSecretAccessKey=wJalrXUtnFEMIK7MDENG", "wJalrXUtnFEMIK7MDENG"},
	} {
		s := New()
		f := base
		f.Title = tc.title
		s.Add(f)
		if got := s.All()[0].Title; strings.Contains(got, tc.secret) {
			t.Errorf("title %q stored with secret intact: %q", tc.title, got)
		}
	}
	// Compound label in a URL path segment: stored URL
	// and template both clean, fingerprint stable.
	f := base
	f.URL = "https://h.test/api/db_password=hunter2x/orders/1"
	s := New()
	s.Add(f)
	stored := s.All()[0]
	if strings.Contains(stored.URL, "hunter2x") ||
		strings.Contains(TemplateURL(f.URL), "hunter2x") {
		t.Errorf("compound label leaked: stored %q template %q",
			stored.URL, TemplateURL(f.URL))
	}
	if Fingerprint(stored) != Fingerprint(f) {
		t.Error("stored finding fingerprints differently from original")
	}
	// Positive controls: non-secret compound labels and
	// ordinary text survive.
	s = New()
	f = base
	f.Title = "token_count=5 password_policy=strict"
	s.Add(f)
	if got := s.All()[0].Title; got != f.Title {
		t.Errorf("ordinary labels over-redacted: %q", got)
	}
}

func TestReview20261229TokenHostAndPortHashed(t *testing.T) {
	base := Finding{Title: "x", Class: "object_read", OwnerLabel: "alice",
		AccessedAs: "bob", Method: "GET", Reportable: true}
	tokenHost := "a1b2c3d4e5f6g7h8i9j0k1"
	f := base
	f.URL = "https://" + tokenHost + ".example.test/api/orders/1"
	s := New()
	s.Add(f)
	stored := s.All()[0]
	if strings.Contains(stored.URL, tokenHost) ||
		strings.Contains(TemplateURL(f.URL), tokenHost) {
		t.Errorf("token host label leaked: stored %q template %q",
			stored.URL, TemplateURL(f.URL))
	}
	if Fingerprint(stored) != Fingerprint(f) {
		t.Error("token-host stored finding fingerprints differently")
	}
	// A different token host is a different finding.
	g := base
	g.URL = "https://z9y8x7w6v5u4t3s2r1q0p9.example.test/api/orders/1"
	if Fingerprint(g) == Fingerprint(f) {
		t.Error("distinct token hosts merged into one fingerprint")
	}
	// Non-numeric port is a credential carrier, not a port.
	f.URL = "https://h.test:hunter2pass/api/orders/1"
	s = New()
	s.Add(f)
	stored = s.All()[0]
	if strings.Contains(stored.URL, "hunter2pass") ||
		strings.Contains(TemplateURL(f.URL), "hunter2pass") {
		t.Errorf("non-numeric port leaked: stored %q template %q",
			stored.URL, TemplateURL(f.URL))
	}
	if Fingerprint(stored) != Fingerprint(f) {
		t.Error("port stored finding fingerprints differently")
	}
	// Positive controls: ordinary host and numeric port
	// are preserved verbatim.
	f.URL = "https://api.example.test:8443/api/orders/1"
	s = New()
	s.Add(f)
	if got := s.All()[0].URL; got != f.URL {
		t.Errorf("ordinary authority mangled: %q", got)
	}
	if got := TemplateURL(f.URL); got != "https://api.example.test:8443/api/orders/{id}" {
		t.Errorf("ordinary template = %q", got)
	}
}
