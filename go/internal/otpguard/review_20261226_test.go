package otpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func review26Exchange(label, method, rawURL string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: rawURL,
		Status: status, RequestBody: body}
}

// 2026-12-26 wave-6: secret labels/methods must not print,
// disguised param/endpoint/method spellings judge like
// plain ones, duplicate JSON keys cannot hide a short
// code, matrix-param codes are URL codes, duplicate params
// in one exchange count one hit, aton hosts pool.
func TestReview20261226LeaksAndDisguises(t *testing.T) {
	// Secret identity label and secret method redact.
	out := Analyze([]models.Exchange{review26Exchange(
		"ghp_hunter2secretvalue", "POST",
		"https://app.example.test/auth/otp?otp=123456", 200, "")})
	if len(out) == 0 || strings.Contains(out[0].Detail(), "hunter2") {
		t.Fatalf("secret label leaked: %+v", out)
	}
	out = Analyze([]models.Exchange{review26Exchange(
		"alice", "ghp_hunter2secretvalue",
		"https://app.example.test/auth/otp?otp=123456", 200, "")})
	if len(out) == 0 || strings.Contains(out[0].Detail(), "hunter2") ||
		strings.Contains(out[0].Method, "hunter2") {
		t.Fatalf("secret method leaked: %+v", out)
	}
	// Hand-built entry cannot print raw fields.
	e := Entry{Template: "/auth/otp/password=hunter2secret", Method: "ghp_hunter2secret",
		Verdict: VerdictCodeInURL, Loud: true,
		Identities: []string{"ghp_hunter2secret"}, Hits: -3,
		Statuses: []int{200, 200}, Params: []string{"otp=hunter2secret"}}
	if d := e.Detail(); strings.Contains(d, "hunter2") || strings.Contains(d, "-3") {
		t.Fatalf("hand-built detail leaked/inflated: %q", d)
	}
	// Fullwidth + dot-spelled code param names count.
	for _, q := range []string{"ｏｔｐ=1234", "verification.code=1234", "otp\u200b=1234"} {
		out = Analyze([]models.Exchange{review26Exchange("alice", "POST",
			"https://app.example.test/auth/otp?"+q, 200, "")})
		by := verdicts(out)
		if _, ok := by[VerdictShortCodeAccepted]; !ok {
			t.Fatalf("disguised param %q evaded: %+v", q, out)
		}
	}
	// Fullwidth endpoint segment + double extension count.
	for _, path := range []string{"/auth/ｏｔｐ", "/auth/otp.json.php"} {
		out = Analyze([]models.Exchange{review26Exchange("alice", "POST",
			"https://app.example.test"+path+"?code=1234", 200, "")})
		if _, ok := verdicts(out)[VerdictShortCodeAccepted]; !ok {
			t.Fatalf("disguised endpoint %q evaded: %+v", path, out)
		}
	}
	// Duplicate JSON keys: the short first code counts.
	out = Analyze([]models.Exchange{review26Exchange("alice", "POST",
		"https://app.example.test/auth/otp", 200,
		`{"otp":"1234","otp":"123456"}`)})
	if _, ok := verdicts(out)[VerdictShortCodeAccepted]; !ok {
		t.Fatalf("duplicate JSON key hid short code: %+v", out)
	}
	// Matrix-param code is a URL code.
	out = Analyze([]models.Exchange{review26Exchange("alice", "POST",
		"https://app.example.test/auth/otp;otp=123456", 200, "")})
	if _, ok := verdicts(out)[VerdictCodeInURL]; !ok {
		t.Fatalf("matrix code evaded: %+v", out)
	}
	// Duplicate params in one exchange = one hit.
	out = Analyze([]models.Exchange{review26Exchange("alice", "POST",
		"https://app.example.test/auth/otp?otp=123456&totp=123456", 200, "")})
	if e, ok := verdicts(out)[VerdictCodeInURL]; !ok || e.Hits != 1 ||
		len(e.Params) != 2 {
		t.Fatalf("duplicate params inflated hits: %+v", out)
	}
	// Fullwidth method twin pools toward attempt volume;
	// aton host spellings pool too.
	xs := []models.Exchange{}
	for i := 0; i < 5; i++ {
		xs = append(xs, review26Exchange("alice", "POST",
			"http://127.1/auth/otp", 401, `{"otp":"123456"}`))
		xs = append(xs, review26Exchange("alice", "ＰＯＳＴ",
			"http://2130706433/auth/otp", 401, `{"otp":"123456"}`))
	}
	if _, ok := verdicts(Analyze(xs))[VerdictAttemptVolume]; !ok {
		t.Fatalf("method/host twins split volume: %+v", Analyze(xs))
	}
	// Positive control.
	out = Analyze([]models.Exchange{review26Exchange("alice", "POST",
		"https://app.example.test/auth/otp?otp=123456", 200, "")})
	if _, ok := verdicts(out)[VerdictCodeInURL]; !ok {
		t.Fatalf("plain control broke: %+v", out)
	}
}
