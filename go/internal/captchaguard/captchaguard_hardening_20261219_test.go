package captchaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: secret/email identity labels and
// credential-shaped methods must never print; lookalike
// spellings of one identity/method aggregate instead of
// splitting the entry.
func TestH19IdentityMethodLeakageSplitting(t *testing.T) {
	mk := func(label, method string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: method,
			URL: "https://app.example.test/login", Status: 200,
			ResponseBody: `<html><form></form></html>`}
	}
	entries := Analyze([]models.Exchange{
		mk("sk-live-FAKEFAKEFAKE1234", "GET"),
		mk("alice@example.test", "GET"),
		mk(strings.Repeat("a", 500), "GET"),
		mk("Alice", "GET"),
		mk("ａlice", "ＧＥＴ"),
		mk("аlice", "GET"), // Cyrillic а
		mk("alice\u202e", "GET"),
		mk("alice\u00ad", "GET"),
		mk("bob", "Bearer sk-live-FAKEFAKEFAKE1234"),
	})
	for _, e := range entries {
		blob := e.Detail() + strings.Join(e.Identities, ",") + e.Method
		for _, leak := range []string{
			"sk-live-FAKEFAKEFAKE1234", "alice@example.test",
			strings.Repeat("a", 200), "\u202e", "\u00ad",
		} {
			if strings.Contains(blob, leak) {
				t.Errorf("leak %q in %+v detail=%q", leak, e, e.Detail())
			}
		}
	}
	var loud Entry
	for _, e := range entries {
		if e.Method == "GET" {
			loud = e
		}
	}
	// alice spellings are one identity; the secret, email
	// and long labels stay distinct records.
	aliceCount := 0
	for _, id := range loud.Identities {
		if id == "alice" {
			aliceCount++
		}
	}
	if aliceCount != 1 {
		t.Fatalf("alice spellings split: %+v", entries)
	}
	if len(loud.Identities) != 4 {
		t.Fatalf("identities = %v, want alice + 3 redacted/capped", loud.Identities)
	}
}

// Template segments: bidi/format characters and unbounded
// segments must not ride into the printed template, and a
// credential pair segment must not print its value.
func TestH19TemplateHygiene(t *testing.T) {
	for _, path := range []string{
		"/login/pro\u202ejects",
		"/login/" + strings.Repeat("x", 500),
		"/login/password=hunter2secret",
		"/login/{sk-live-FAKEFAKEFAKE1234}",
	} {
		entries := Analyze([]models.Exchange{
			exchange("GET", path, "", `<html><form></form></html>`),
		})
		if len(entries) != 1 {
			t.Fatalf("path %q entries=%+v", path, entries)
		}
		e := entries[0]
		for _, leak := range []string{
			"\u202e", strings.Repeat("x", 200),
			"hunter2secret", "sk-live-FAKEFAKEFAKE1234",
		} {
			if strings.Contains(e.Template+e.Detail(), leak) {
				t.Errorf("path %q leak %q template=%q", path, leak, e.Template)
			}
		}
	}
}

// Sensitive segments in lookalike spellings (fullwidth,
// homoglyph, zero-width) and MFA vocabulary are sensitive;
// near-miss lookalikes stay quiet.
func TestH19SensitiveLookalikesAndVocab(t *testing.T) {
	for _, path := range []string{
		"/ｌogin", "/lоgin", "/lo\u200bgin", // Cyrillic о
		"/mfa", "/2fa", "/totp", "/auth/mfa-challenge",
	} {
		entries := Analyze([]models.Exchange{
			exchange("GET", path, "", `<html><form></form></html>`),
		})
		if e := verdicts(entries)[VerdictSensitiveNoCaptcha]; e.Hits != 1 {
			t.Errorf("path %q entries=%+v, want loud", path, entries)
		}
	}
	for _, path := range []string{"/mfax", "/logins-history", "/totps"} {
		if entries := Analyze([]models.Exchange{
			exchange("GET", path, "", `<html><form></form></html>`),
		}); len(entries) != 0 {
			t.Errorf("path %q entries=%+v, want none", path, entries)
		}
	}
}

// reCAPTCHA Enterprise renders through
// grecaptcha.enterprise.render/execute — a real marker;
// the same text quoted in a string stays inert.
func TestH19EnterpriseRenderCall(t *testing.T) {
	for _, body := range []string{
		`<html><script>grecaptcha.enterprise.render("box")</script></html>`,
		`<html><script>grecaptcha.enterprise.execute("key")</script></html>`,
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
		if e := verdicts(entries)[VerdictSensitiveWithCaptcha]; e.Hits != 1 {
			t.Errorf("enterprise render %q entries=%+v, want with-captcha", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{exchange("GET", "/login", "",
		`<html><script>var s = "grecaptcha.enterprise.render('box')";</script><form></form></html>`)})
	if e := verdicts(entries)[VerdictSensitiveNoCaptcha]; e.Hits != 1 {
		t.Fatalf("quoted enterprise render entries=%+v, want loud", entries)
	}
}

// Token fields in case-variant spellings, in the query
// string (GET form submission) and in multipart parts
// with extra headers still count for replay/marker; the
// token value itself never prints.
func TestH19TokenFieldSpellings(t *testing.T) {
	const token = "FAKE-TOKEN-SPELLING-1"
	replays := [][]models.Exchange{
		{ // case-variant form field names
			exchange("POST", "/login", "G-Recaptcha-Response="+token, `{"ok":true}`),
			exchange("POST", "/login", "g-recaptcha-response="+token, `{"ok":true}`),
		},
		{ // case-variant JSON key
			exchange("POST", "/login", `{"CF-Turnstile-Response":"`+token+`"}`, `{"ok":true}`),
			exchange("POST", "/login", "cf-turnstile-response="+token, `{"ok":true}`),
		},
		{ // query-string submission (GET form)
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL:          "https://app.example.test/login?g-recaptcha-response=" + token,
				ResponseBody: `{"ok":true}`},
			exchange("POST", "/login", "g-recaptcha-response="+token, `{"ok":true}`),
		},
		{ // multipart part with an extra header line
			exchange("POST", "/login",
				"--B\r\nContent-Disposition: form-data; name=\"h-captcha-response\"\r\nContent-Type: text/plain\r\n\r\n"+token+"\r\n--B--\r\n",
				`{"ok":true}`),
			exchange("POST", "/login", "h-captcha-response="+token, `{"ok":true}`),
		},
	}
	for i, input := range replays {
		entries := Analyze(input)
		total := 0
		for _, e := range entries {
			if e.Verdict == VerdictTokenReplayedShape {
				total += e.Hits
			}
		}
		if total != 2 {
			t.Errorf("case %d replay entries=%+v, want total hits=2", i, entries)
		}
		for _, e := range entries {
			if strings.Contains(e.Detail()+e.Template, token) {
				t.Errorf("case %d token value printed: %+v", i, e)
			}
		}
	}
	// A query-string token is also a submitted marker.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/login?g-recaptcha-response=" + token,
			ResponseBody: `<html><form></form></html>`},
	})
	if e := verdicts(entries)[VerdictSensitiveWithCaptcha]; e.Hits != 1 {
		t.Fatalf("query token marker entries=%+v, want with-captcha", entries)
	}
}

// A hand-built Entry must not leak through Detail().
func TestH19DetailHandBuiltScrub(t *testing.T) {
	e := Entry{
		Template:   "/login/password=hunter2secret",
		Method:     "Bearer sk-live-FAKEFAKEFAKE1234",
		Verdict:    VerdictSensitiveNoCaptcha,
		Loud:       true,
		Identities: []string{"sk-live-FAKEFAKEFAKE1234", "alice@example.test"},
		Hits:       1,
		Statuses:   []int{200},
		Fields:     []string{"g-recaptcha-response"},
	}
	for _, leak := range []string{
		"hunter2secret", "sk-live-FAKEFAKEFAKE1234", "alice@example.test",
	} {
		if strings.Contains(e.Detail(), leak) {
			t.Errorf("hand-built Detail leaks %q: %q", leak, e.Detail())
		}
	}
}
