package session

import (
	"encoding/json"
	"strings"
	"testing"
)

// Wave5 lane AA (2026-12-25): a LoginFlow must not leak
// its login URL credential through JSON/text export or
// the display form, and Validate must refuse the
// credential query spellings it previously accepted.
func TestLaneAA20261225LoginFlowExportRedaction(t *testing.T) {
	flow := LoginFlow{
		Label:         "alice",
		LoginURL:      "https://lab.example/login/SUPERSECRETTOKEN123456?pwd=hunter2secret&next=/home",
		TokenJSONPath: "token",
		HeaderName:    "Authorization",
		BearerPrefix:  true,
		CookieNames:   []string{"token"},
	}
	raw, err := json.Marshal(flow)
	if err != nil {
		t.Fatal(err)
	}
	text, err := flow.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"json": string(raw), "text": string(text), "string": flow.String(),
	} {
		for _, secret := range []string{"SUPERSECRETTOKEN123456", "hunter2secret", "pwd="} {
			if strings.Contains(out, secret) {
				t.Errorf("%s export leaks %q: %s", name, secret, out)
			}
		}
	}
	if !strings.Contains(string(raw), "lab.example/login/{redacted}") {
		t.Errorf("json export lost the readable route shape: %s", raw)
	}
	// Ordinary lab route stays readable in display form.
	if got := displayLoginURL("https://lab.example/identity/api/auth/login"); got !=
		"https://lab.example/identity/api/auth/login" {
		t.Errorf("displayLoginURL ordinary route = %q", got)
	}
}

func TestLaneAA20261225CredentialQuerySpellings(t *testing.T) {
	base := LoginFlow{
		Label: "alice", TokenJSONPath: "token",
		HeaderName: "Authorization",
	}
	for _, raw := range []string{
		"https://lab.example/login?pwd=x",
		"https://lab.example/login?passcode=x",
		"https://lab.example/login?passphrase=x",
		"https://lab.example/login?bearer=x",
		"https://lab.example/login?authorization=x",
		"https://lab.example/login?refresh=x",
		"https://lab.example/login?otp_code=x",
		"https://lab.example/login?client_assertion=x",
		"https://lab.example/login?next=/home;pwd=x",
		"https://lab.example/login?data%5Bpwd%5D=x",
	} {
		flow := base
		flow.LoginURL = raw
		if err := flow.Validate(); err == nil {
			t.Errorf("Validate(%s) = nil, want credential-query refusal", raw)
		}
	}
	for _, raw := range []string{
		"https://lab.example/login?next=/home",
		"https://lab.example/login?footpath=/x",
		"https://lab.example/login?author=alice",
	} {
		flow := base
		flow.LoginURL = raw
		if err := flow.Validate(); err != nil {
			t.Errorf("Validate(%s) = %v, want nil", raw, err)
		}
	}
}
