package session

import "testing"

// Review 2026-12-28 second pass (wave AJ): bare
// sid/pass/pin/mfa/hmac query names carried credentials
// in the login URL past Validate (planlint already
// refuses sid/hmac; session was the weaker door).
func TestReview20261228cCredentialQuerySpellings(t *testing.T) {
	base := LoginFlow{
		Label: "alice", TokenJSONPath: "token",
		HeaderName: "Authorization", BearerPrefix: true,
	}
	for _, q := range []string{
		"?sid=abc123xyz", "?pass=hunter2xyz", "?pin=123456",
		"?mfa=123456", "?hmac=abc123xyz", "?phpsessid=abc123xyz",
	} {
		f := base
		f.LoginURL = "http://127.0.0.1:8080/login" + q
		if err := f.Validate(); err == nil {
			t.Errorf("login URL carrier %s validated clean", q)
		}
	}
	// Positive controls: ordinary query names stay clean.
	for _, q := range []string{"", "?next=/home", "?passage=1&side=left"} {
		f := base
		f.LoginURL = "http://127.0.0.1:8080/login" + q
		if err := f.Validate(); err != nil {
			t.Errorf("ordinary login URL %q refused: %v", q, err)
		}
	}
}
