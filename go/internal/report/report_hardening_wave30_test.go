package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Wave30 (extra, 2026-12-20, reviewer second pass): glued
// and suffixed credential labels, session-cookie names,
// one-time codes, account/license keys, XML element
// values, Bearer-colon form, leet/separator/combining/
// lookalike label spellings, grouped/lowercase IBAN,
// dotted card, spaced SSN, CNIC, international phone,
// unsigned JWT, age secret key and a base64 credential
// blob. None may render in Markdown or HTML.
func TestWave30SecretsNeverRendered(t *testing.T) {
	secret := "hunter2secret99"
	details := []string{
		"userPassword=" + secret,
		"passwordHash=" + secret,
		"password_hash=" + secret,
		"passwordhash=" + secret,
		"tokenValue=" + secret,
		"JSESSIONID=" + secret,
		"PHPSESSID=" + secret,
		"connect.sid=" + secret,
		"sid=" + secret,
		"csrfmiddlewaretoken=" + secret,
		"AccountKey=" + secret,
		"verification_code=847291",
		"totp=847291",
		"backup_code=8472-9192",
		"license_key=" + secret,
		"encryption_key=" + secret,
		"<password>" + secret + "</password>",
		"<apiKey>" + secret + "</apiKey>",
		"Bearer: " + secret,
		"p@ssword=" + secret,
		"passw0rd=" + secret,
		"pass-word=" + secret,
		"pass.word=" + secret,
		"sec-ret=" + secret,
		"p\u0301assword=" + secret,
		"pa\u0455\u0455word=" + secret,
		"&#X70;assword=" + secret,
		"&#112assword=" + secret,
		`\u{70}assword=` + secret,
		"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
		"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQSY96KRD",
		"iban DE89 3704 0044 0532 0130 00",
		"iban de89370400440532013000",
		"card 4111.1111.1111.1111",
		"ssn 123 45 6789",
		"cnic 35202-1234567-1",
		"phone +92 300 1234567",
		"nonce=" + secret,
		"WWW-Authenticate: Digest nonce=" + secret + ", response=Ab3dEf6hIjKlMnOp",
		"AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEf",
		"cGFzc3dvcmQ9aHVudGVyMg==",
		"remember_me=" + secret,
	}
	banned := []string{secret, "847291", "8472-9192",
		"eyJhbGciOiJub25lIn0", "AGE-SECRET-KEY-1QQQ",
		"DE89 3704", "de89370400440532013000",
		"4111.1111", "123 45 6789", "35202-1234567-1",
		"+92 300 1234567", "Ab3dEf6hIjKlMnOp",
		"AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEf",
		"cGFzc3dvcmQ9aHVudGVyMg=="}
	for _, detail := range details {
		found := []signals.Signal{{Module: "m", Verdict: "v",
			Subject: "GET /x", Detail: detail}}
		for name, out := range map[string]string{
			"markdown": Markdown(found, Meta{}),
			"html":     HTML(found, Meta{}),
		} {
			for _, b := range banned {
				if strings.Contains(out, b) {
					t.Errorf("detail %q/%s leaked %q:\n%s", detail, name, b, out)
				}
			}
		}
	}
	// Dot segments in a subject target fold.
	out := Markdown([]signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /a/../../etc/passwd", Detail: "d"}}, Meta{})
	if strings.Contains(out, "/../") {
		t.Errorf("dot segment survived:\n%s", out)
	}
}

func TestWave30OrdinaryProsePreserved(t *testing.T) {
	detail := "secretary=alice author=bob tokenizer=bert sidebar=left " +
		"authentication=enabled response: 200; the passwordHash field " +
		"was returned; sessionid field present; version 1.2.3 build " +
		"4111.1111.1111.1112; date 2026-12-20"
	out := Markdown([]signals.Signal{{Module: "m", Verdict: "v",
		Subject: "GET /x", Detail: detail}}, Meta{})
	for _, want := range []string{"secretary=alice", "author=bob",
		"tokenizer=bert", "sidebar=left", "authentication=enabled",
		"response: 200", "the passwordHash field was returned",
		"sessionid field present", "4111.1111.1111.1112",
		"2026-12-20"} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary prose %q lost:\n%s", want, out)
		}
	}
}

// The HTML file handed to a client carries a CSP that
// loads/runs/submits nothing, and the dark palette
// restyles the cards (not just the page background).
func TestWave30HTMLCSPAndDarkCards(t *testing.T) {
	out := HTML(nil, Meta{})
	for _, want := range []string{
		`http-equiv="Content-Security-Policy"`,
		"default-src 'none'",
		"form-action 'none'",
		".counts li,table,.signal,.empty{background:#1a1e24",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
}

// Module summary work is bounded per distinct module:
// names differing only past the scan bound merge, and
// counts still cover every signal.
func TestWave30ModuleScanBounded(t *testing.T) {
	long := strings.Repeat("a", 300)
	r := prepare([]signals.Signal{
		{Module: long + "x", Verdict: "v"},
		{Module: long + "y", Verdict: "v"},
		{Module: "m", Verdict: "v"},
	})
	if r.total != 3 {
		t.Errorf("total = %d, want 3", r.total)
	}
	if len(r.modules) != 2 {
		t.Errorf("modules = %+v, want merged long names + m", r.modules)
	}
}
