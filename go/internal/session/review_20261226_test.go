package session

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: math-bold/circled/small-cap/combining
// and Armenian-homoglyph spellings of one label are one
// identity; they must not register as two sessions (the
// identities-lane fold set, applied here).
func TestReviewLabelLookalikeTwins(t *testing.T) {
	flow := func(label string) LoginFlow {
		return LoginFlow{Label: label, LoginURL: "http://lab/login",
			TokenJSONPath: "token", HeaderName: "Authorization"}
	}
	creds := func(email string) Credentials {
		return Credentials{Email: email, Password: "pw"}
	}
	for _, twin := range []string{
		"𝐚lice", "ⓐlice", "ᴀlice", "a\u0301lice", "աlice",
	} {
		m := NewSessionManager(nil, nil)
		if err := m.Add(flow("alice"), creds("alice@lab.test")); err != nil {
			t.Fatal(err)
		}
		if err := m.Add(flow(twin), creds("other@lab.test")); err == nil {
			t.Errorf("twin label %q registered as a second session", twin)
		}
	}
	// Positive control: a genuinely different label registers.
	m := NewSessionManager(nil, nil)
	if err := m.Add(flow("alice"), creds("alice@lab.test")); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(flow("bob"), creds("bob@lab.test")); err != nil {
		t.Errorf("distinct label refused: %v", err)
	}
}

// Review 2026-12-26: secret-shaped labels/field names and
// credential-shaped config paths must not print verbatim
// in String/errors; a credential matrix parameter in the
// login URL path is refused like a query credential.
func TestReviewSecretShapedDisplayAndMatrixCredential(t *testing.T) {
	secret := "whsec_" + strings.Repeat("0", 16)
	flow := LoginFlow{Label: secret, LoginURL: "http://lab/login",
		TokenJSONPath: "token", HeaderName: "Authorization"}
	if strings.Contains(flow.String(), secret) {
		t.Errorf("flow String leaks secret label: %s", flow.String())
	}
	if got := safeFieldName(secret); strings.Contains(got, secret) {
		t.Errorf("safeFieldName leaks %q", got)
	}
	if got := safeFieldName("npm_" + strings.Repeat("0", 16)); strings.Contains(got, "npm_") {
		t.Errorf("safeFieldName leaks %q", got)
	}
	_, err := LoadLoginFlows("/nonexistent/" + secret + "/flows.yaml")
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("config path error leaks secret component: %v", err)
	}
	_, err = LoadLoginFlows("/nonexistent/a\nb/flows.yaml")
	if err == nil || strings.Contains(err.Error(), "\n") {
		t.Errorf("config path error injects a line: %v", err)
	}
	matrix := LoginFlow{Label: "alice",
		LoginURL:      "http://lab/login;token=abc123",
		TokenJSONPath: "token", HeaderName: "Authorization"}
	if err := matrix.Validate(); err == nil {
		t.Error("credential matrix parameter in login URL accepted")
	}
	// Positive controls: ordinary label/path still print,
	// ordinary matrix parameter still validates.
	ok := LoginFlow{Label: "alice", LoginURL: "http://lab/login;v=2",
		TokenJSONPath: "token", HeaderName: "Authorization"}
	if err := ok.Validate(); err != nil {
		t.Errorf("ordinary matrix parameter refused: %v", err)
	}
	if !strings.Contains(ok.String(), "alice") {
		t.Errorf("ordinary label redacted: %s", ok.String())
	}
}

// Review 2026-12-26: percent-encoded, standard-base64 and
// tab-Bearer spellings of one token are one credential for
// the masquerade check.
func TestReviewCredentialSpellingMasquerade(t *testing.T) {
	a := models.Identity{Label: "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer abc+def/ghi"}}
	for _, spelling := range []string{
		"abc-def_ghi", "abc%2Bdef%2Fghi", "Bearer\tabc+def/ghi",
	} {
		b := models.Identity{Label: "bob",
			Cookies: map[string]string{"token": spelling}}
		if !sharesCredential(a, b) {
			t.Errorf("spelling %q not recognised as the same credential", spelling)
		}
	}
	// Positive control: a different token stays different.
	b := models.Identity{Label: "bob",
		Cookies: map[string]string{"token": "xyz-123_456"}}
	if sharesCredential(a, b) {
		t.Error("distinct tokens judged one credential")
	}
}
