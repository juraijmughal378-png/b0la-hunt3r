package negtest

// Adversarial review 2026-12-23: dummy data that was
// refused and missed encodings/parity shapes. Fake
// secrets are assembled at runtime only.

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestAdvDescriptorDummyDataStillGenerates(t *testing.T) {
	for name, body := range map[string]string{
		"basic example":     "https://user:password@example.com/",
		"demo userinfo":     "https://admin:admin@staging.example/",
		"fetch credentials": `{"credentials":"include"}`,
		"hyphen prose":      "password: reset-required",
		"benign cookie":     "Cookie: theme=dark-mode-preference",
		"sk package":        "sk-image-processing-pipeline-v2",
		"aws docs example":  "AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
		"oauth enum":        `{"auth":"oauth2"}`,
		"benign b64 prose":  base64.StdEncoding.EncodeToString([]byte("methodology: two provisioned test accounts, canary objects")),
	} {
		if _, err := Generate([]Finding{laneEFinding(body)}, Options{}); err != nil {
			t.Errorf("%s: dummy data refused: %v", name, err)
		}
	}
}

func TestAdvDescriptorMissedEncodingsRefused(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	gh := "gh" + "p_" + secret
	cases := map[string]string{
		"b64 whole":        base64.StdEncoding.EncodeToString([]byte(gh)),
		"hex whole":        hex.EncodeToString([]byte(gh)),
		"base32 whole":     base32.StdEncoding.EncodeToString([]byte(gh)),
		"quoted printable": "=67hp=5F" + secret,
		"xml password":     "<password>" + secret + "</password>",
		"generic scheme":   "nats://svc:" + secret + "@mq.example",
		"query key":        "https://api.example/?key=" + secret,
		"bearer colon":     "Bearer: " + secret,
		"bearer quoted":    `Bearer "` + secret + `"`,
		"slack webhook":    "https://hooks.slack.com/services/T" + secret,
		"discord webhook":  "https://discord.com/api/webhooks/123456789012345678/" + secret,
		"sendgrid":         "SG." + secret + "." + secret,
		"twilio":           "SK" + strings.Repeat("ab12", 8),
		"xapp":             "xapp-" + secret,
		"xoxe":             "xoxe-" + secret,
		"age":              "AGE-SECRET-KEY-1" + strings.Repeat("Q", 50),
		"entity lowbar":    "api&lowbar;key&equals;" + secret,
		"entity percnt":    "&percnt;67hp_" + secret,
		"es6 unicode":      `\u{67}hp_` + secret,
		"math bold":        "𝐠𝐡𝐩_" + secret,
		"invisible op":     "ghp_\u2061" + secret,
		"token userinfo":   "https://" + secret + "@git.example/repo.git",
		"digest response":  `Authorization: Digest response="` + strings.Repeat("ab12", 8) + `"`,
		"password is":      "the password is " + secret,
	}
	for name, body := range cases {
		_, err := Generate([]Finding{laneEFinding(body)}, Options{})
		if err == nil {
			t.Errorf("%s: secret-shaped body generated artefacts", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: refusal echoes the secret", name)
		}
	}
}
