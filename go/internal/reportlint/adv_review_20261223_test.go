package reportlint

// Adversarial review 2026-12-23: benign-report false
// positives and missed encodings. Fake secrets are
// assembled at runtime only.

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func advSecret() string { return strings.Repeat("aB3x", 8) }

func TestAdvBenignReportProseStaysClean(t *testing.T) {
	for name, body := range map[string]string{
		"hyphen prose":      "password: reset-required for all users",
		"hyphen prose 2":    "api_key: rotation-required; secret: scanning-enabled",
		"header name":       "api_key: X-Api-Key header is used",
		"oauth enum":        "token: oauth2 flow; auth=oauth2 was tested",
		"fetch credentials": `fetch was called with credentials: "include" and credentials: 'same-origin'`,
		"config flags":      "secret=enabled in CI, password=enabled in staging",
		"benign cookies":    "Cookie: theme=dark-mode-preference; consent=accepted-all",
		"benign cookie 2":   "Set-Cookie: ab_variant=control-group; Path=/",
		"demo userinfo":     "https://admin:admin@staging.example/login and https://demo:demo@staging.example/",
		"example host":      "https://user:secret123@example.com/callback",
		"local db":          "postgres://app:app@localhost:5432/app",
		"sig algorithm":     "signature=ecdsa-p256 and signature=verified-ok",
		"sk package":        "sk-image-processing-pipeline-v2 and sk-learn-model-training-pipeline",
		"npm identifier":    "npm_packageconfigurationguide",
		"aws docs example":  "AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
		"dsn driver":        "dsn=postgres",
		"token state":       "token: refresh-required; session: cookie-based",
		"benign b64 prose":  base64.StdEncoding.EncodeToString([]byte("methodology: two provisioned test accounts, canary objects, cross-identity replay")),
		"sha256 hex":        hex.EncodeToString([]byte(strings.Repeat("methodology note ", 2))),
		"password is prose": "the password is required and the token is expired",
		"xml state":         "<token>expired</token> and <auth>oauth2</auth>",
		"query code state":  "https://api.example/cb?code=oauth2&key=primary",
	} {
		if res := Lint(laneEDoc(body)); res.HasCode(CodeSecretShaped) {
			t.Errorf("%s: benign prose flagged: %+v", name, res.Issues)
		}
	}
}

func TestAdvMissedEncodingsFlagged(t *testing.T) {
	secret := advSecret()
	gh := "gh" + "p_" + secret
	b64 := base64.StdEncoding.EncodeToString([]byte(gh))
	cases := map[string]string{
		"b64 whole":        b64,
		"b64url whole":     base64.URLEncoding.EncodeToString([]byte(gh)),
		"b64 assignment":   base64.StdEncoding.EncodeToString([]byte("password=" + secret)),
		"double b64":       base64.StdEncoding.EncodeToString([]byte(b64)),
		"hex whole":        hex.EncodeToString([]byte(gh)),
		"base32 whole":     base32.StdEncoding.EncodeToString([]byte(gh)),
		"quoted printable": "=67hp=5F" + secret,
		"entity no semi":   "&#103hp_" + secret,
		"named no semi":    "password&equals" + secret,
		"es6 unicode":      `\u{67}hp_` + secret,
		"python unicode":   `\U00000067hp_` + secret,
		"octal escape":     `\147hp_` + secret,
		"percent-u":        "%u0067hp_" + secret,
		"math bold":        "𝐠𝐡𝐩_" + secret,
		"circled":          "ⓖⓗⓟ_" + secret,
		"cyrillic keyword": "p\u0430ssword=" + secret,
		"invisible op":     "ghp_\u2061" + secret,
		"hangul filler":    "ghp_\u3164" + secret,
		"combining split":  "g\u0301hp_" + secret,
		"quad percent":     "%25252567hp_" + secret,
		"xml password":     "<password>" + secret + "</password>",
		"xml apikey attr":  `<apiKey value="` + secret + `"/>`,
		"generic scheme":   "nats://svc:" + secret + "@mq.example:4222",
		"cassandra scheme": "cassandra://svc:" + secret + "@db.example",
		"token userinfo":   "https://" + secret + "@git.example/repo.git",
		"query key":        "https://api.example/v1?key=" + secret,
		"query code":       "https://api.example/cb?code=" + secret,
		"digest response":  `Authorization: Digest username="alice", response="` + strings.Repeat("ab12", 8) + `"`,
		"password is":      "the password is " + secret,
		"password arrow":   "password -> " + secret,
		"assignment digit": "password=2a" + secret,
		"real cookie":      "Cookie: session=" + secret,
		"real userinfo":    "https://admin:" + secret + "@staging.example.com/api",
		"real sk key":      "sk-" + secret,
	}
	for name, body := range cases {
		res := Lint(laneEDoc(body))
		if !res.HasCode(CodeSecretShaped) {
			t.Errorf("%s: missed secret: %+v", name, res.Issues)
		}
		for _, is := range res.Issues {
			if strings.Contains(is.Message, secret) {
				t.Errorf("%s: issue echoes the secret", name)
			}
		}
	}
}
