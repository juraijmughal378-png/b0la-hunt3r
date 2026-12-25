package session

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"gopkg.in/yaml.v3"
)

// Lane O 2026-12-25: Credentials serialised their live
// password to JSON/YAML, a SessionManager formatted with
// %v printed live tokens, homoglyph/case label twins
// registered as distinct sessions, a credential query
// parameter in the login URL validated cleanly, expired
// JWTs slipped the dead-token check via standard-alphabet
// base64 / duplicate / case-variant exp, duplicate keys
// in the login response planted the last token, and
// padding/quoting spellings evaded the masquerade check.
func TestCredentialsAndManagerRedacted20261225(t *testing.T) {
	creds := Credentials{Email: "alice@lab.local", Password: "hunter2secret"}
	for name, render := range map[string]func() string{
		"json": func() string { b, _ := json.Marshal(creds); return string(b) },
		"yaml": func() string { b, _ := yaml.Marshal(creds); return string(b) },
		"text": func() string { b, _ := creds.MarshalText(); return string(b) },
	} {
		if out := render(); strings.Contains(out, "hunter2secret") {
			t.Errorf("credentials %s leaks password: %s", name, out)
		}
	}
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	flow := LoginFlow{Label: "alice", LoginURL: "http://127.0.0.1/login",
		TokenJSONPath: "token", HeaderName: "Authorization"}
	if err := m.Add(flow, creds); err != nil {
		t.Fatal(err)
	}
	m.current["alice"] = models.Identity{Label: "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer livetokenvalue123"}}
	for _, out := range []string{
		m.String(), m.GoString(),
		func() string { b, _ := json.Marshal(m); return string(b) }(),
		func() string { b, _ := yaml.Marshal(m); return string(b) }(),
	} {
		if strings.Contains(out, "livetokenvalue123") ||
			strings.Contains(out, "hunter2secret") {
			t.Errorf("manager rendering leaks session material: %s", out)
		}
	}
}

func TestLabelConfusionAndCredentialQuery20261225(t *testing.T) {
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	base := LoginFlow{Label: "alice", LoginURL: "http://127.0.0.1/login",
		TokenJSONPath: "token", HeaderName: "Authorization"}
	if err := m.Add(base, Credentials{Email: "a@lab.local", Password: "x"}); err != nil {
		t.Fatal(err)
	}
	for _, twin := range []string{"ALICE", "аlice", "ａｌｉｃｅ"} {
		f := base
		f.Label = twin
		if err := m.Add(f, Credentials{Email: "b@lab.local", Password: "x"}); err == nil {
			t.Errorf("lookalike label %q registered beside alice", twin)
		}
	}
	f := base
	f.Label = "bob"
	f.LoginURL = "http://127.0.0.1/login?token=supersecretvalue"
	if err := f.Validate(); err == nil {
		t.Error("credential query parameter in login URL validated")
	}
	if strings.Contains(f.String(), "supersecretvalue") {
		t.Errorf("flow String leaks query credential: %s", f.String())
	}
}

func TestDeadJWTAndDuplicateKeys20261225(t *testing.T) {
	std := base64.StdEncoding.EncodeToString([]byte("{\"exp\":1,\"a\":\"~\x7f~\x7f\"}"))
	if reason := deadJWTReason("eyJhbGciOiJIUzI1NiJ9." + std + ".sig"); reason == "" {
		t.Error("expired standard-alphabet JWT not judged dead")
	}
	for _, payload := range []string{
		`{"EXP":1}`, `{"exp":1,"exp":9999999999}`,
		`{"exp":9999999999,"exp":1}`, `{"NBF":9999999999}`,
	} {
		seg := base64.RawURLEncoding.EncodeToString([]byte(payload))
		if reason := deadJWTReason("h." + seg + ".s"); reason == "" {
			t.Errorf("payload %s not judged dead", payload)
		}
	}
	if _, err := extractToken(
		[]byte(`{"token":"firsttoken","token":"secondtoken"}`), "token"); err == nil {
		t.Error("duplicate token keys in login response accepted")
	}
	if !sharesCredential(
		models.Identity{AuthHeaders: map[string]string{"Authorization": "Bearer abc123=="}},
		models.Identity{Cookies: map[string]string{"session": "abc123"}}) {
		t.Error("padding spelling evaded masquerade check")
	}
	if !sharesCredential(
		models.Identity{AuthHeaders: map[string]string{"Authorization": `Bearer "abc123"`}},
		models.Identity{Cookies: map[string]string{"session": "abc123"}}) {
		t.Error("quoted spelling evaded masquerade check")
	}
}
