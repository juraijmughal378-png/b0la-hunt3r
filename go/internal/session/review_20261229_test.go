package session

import (
	"strings"
	"testing"
)

// Review 2026-12-29 lane H: compound one-time-code and
// SAML parameter names carried credentials in the login
// URL past Validate — ?mfa_code=, ?verification_code=,
// ?2fa= and ?samlresponse= validated clean while the
// bare spellings were refused. Values are assembled at
// runtime; ordinary routing parameters stay clean.
func TestReview20261229CredentialQueryCompounds(t *testing.T) {
	base := LoginFlow{
		Label: "alice", TokenJSONPath: "token",
		HeaderName: "Authorization", BearerPrefix: true,
	}
	value := strings.Repeat("x", 8)
	for _, name := range []string{
		"mfa_code", "verification_code", "security_code",
		"2fa", "samlresponse", "samlrequest",
	} {
		f := base
		f.LoginURL = "http://127.0.0.1:8080/login?" + name + "=" + value
		if err := f.Validate(); err == nil {
			t.Errorf("login URL carrier ?%s= validated clean", name)
		}
	}
	// Positive controls: routing parameters stay clean.
	for _, q := range []string{"", "?next=/home", "?client_id=" + value, "?relaystate=/home"} {
		f := base
		f.LoginURL = "http://127.0.0.1:8080/login" + q
		if err := f.Validate(); err != nil {
			t.Errorf("ordinary login URL %q refused: %v", q, err)
		}
	}
}
