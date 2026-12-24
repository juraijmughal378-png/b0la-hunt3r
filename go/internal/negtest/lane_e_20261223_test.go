package negtest

// Lane E 2026-12-23: descriptor secret shapes the earlier
// waves missed (credential assignments and connection
// strings in the embedded request body, more provider
// prefixes, encoded/fullwidth spellings) and generated
// shell secret handling (canary and bearer token must not
// ride in a child process argv, visible in ps).
// Fake secrets are assembled at runtime only.

import (
	"strings"
	"testing"
)

func laneEFinding(body string) Finding {
	return Finding{
		Method: "POST", URLTemplate: "/api/v1/orders/{id}", ObjectID: "ord-1",
		Owner: "alice", Attacker: "bob", RequestBody: body,
	}
}

func TestLaneEDescriptorExtraSecretShapes(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	cases := map[string]string{
		"password assignment": `{"password":"` + secret + `"}`,
		"api key assignment":  `{"api_key":"` + secret + `"}`,
		"token assignment":    `{"token":"` + secret + `"}`,
		"session assignment":  "session=" + secret,
		"cookie header":       "Cookie: session=" + secret,
		"auth token scheme":   "Authorization: Token " + secret,
		"db url":              "postgres://svc:" + secret + "@db.example/app",
		"azure account key":   "AccountKey=" + secret + "==",
		"stripe webhook":      "whsec_" + secret,
		"huggingface":         "hf_" + secret,
		"signed param":        `{"url":"https://files.example/x?sig=` + secret + `"}`,
		"percent encoded gh":  "%67hp_" + secret,
		"unicode escaped gh":  `\u0067hp_` + secret,
		"fullwidth gh":        "ｇｈｐ＿" + secret,
		"zero width split gh": "ghp_\u200b" + secret,
	}
	for name, body := range cases {
		_, err := Generate([]Finding{laneEFinding(body)}, Options{})
		if err == nil {
			t.Errorf("%s: secret-shaped request body generated artefacts", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: refusal echoes the secret value: %v", name, err)
		}
	}
}

func TestLaneEDescriptorDummyDataStillGenerates(t *testing.T) {
	for name, body := range map[string]string{
		"changeme":      `{"password":"changeme"}`,
		"redacted":      `{"api_key":"[redacted]"}`,
		"token expired": `{"note":"token: expired"}`,
		"example":       `{"password":"example-password"}`,
	} {
		if _, err := Generate([]Finding{laneEFinding(body)}, Options{}); err != nil {
			t.Errorf("%s: dummy test data refused: %v", name, err)
		}
	}
}

func TestLaneEShellSecretsNotInArgv(t *testing.T) {
	s, err := Generate([]Finding{laneEFinding("")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// The canary reaches grep as an argv pattern and the
	// bearer token reaches curl as a -H argv value: both
	// are world-readable in ps while the child runs.
	for _, banned := range []string{
		`grep -a -F -q -- "$3"`,
		`-H "Authorization: Bearer $_rq_token"`,
	} {
		if strings.Contains(s.ShellScript, banned) {
			t.Errorf("shell suite puts a secret in argv: %q", banned)
		}
	}
	for _, want := range []string{
		"grep -a -F -q -f -",
		"-K -",
		"header = \"Authorization: Bearer ",
	} {
		if !strings.Contains(s.ShellScript, want) {
			t.Errorf("shell suite missing argv-free secret channel %q", want)
		}
	}
}
