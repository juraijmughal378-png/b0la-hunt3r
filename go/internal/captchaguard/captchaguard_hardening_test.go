package captchaguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 5: a captcha word in a comment, prose,
// an unrelated attribute, a script string or a submitted
// username is not a challenge; real widget shapes are
// (entity-encoded class, render call, token field).
func TestHardeningMarkerShapes(t *testing.T) {
	inert := []models.Exchange{
		exchange("GET", "/login", "", `<html><!-- <div class="g-recaptcha"></div> --><form></form></html>`),
		exchange("GET", "/login", "", `<html><p>We removed recaptcha last year.</p><form></form></html>`),
		exchange("GET", "/login", "", `<html><div data-note="recaptcha turnstile"></div><form></form></html>`),
		exchange("GET", "/login", "", `<html><script>var s = '<div class="g-recaptcha"></div>';</script><form></form></html>`),
		exchange("POST", "/login", "user=recaptcha-fan&pw=x", `{"ok":true}`),
		exchange("GET", "/login", "", "<html><div class=\"x\u00a0g-recaptcha\"></div><form></form></html>"),
	}
	entries := Analyze(inert)
	total := 0
	for _, e := range entries {
		if e.Verdict == VerdictSensitiveNoCaptcha && e.Loud {
			total += e.Hits
		}
	}
	if total != len(inert) {
		t.Fatalf("inert markers = %+v", entries)
	}
	real := []models.Exchange{
		exchange("GET", "/login", "", `<html><div class="g-recaptch&#97;"></div></html>`),
		exchange("GET", "/login", "", `<html><script>grecaptcha.render("box", {sitekey: "x"})</script></html>`),
		exchange("GET", "/login", "", "<html><div class=\"box\tcf-turnstile\"></div></html>"),
		exchange("POST", "/login", "g-recaptcha-response=&user=alice", `{"ok":true}`),
	}
	entries = Analyze(real)
	total = 0
	for _, e := range entries {
		if e.Verdict == VerdictSensitiveWithCaptcha && !e.Loud {
			total += e.Hits
		}
	}
	if total != len(real) {
		t.Fatalf("real markers = %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictSensitiveNoCaptcha]; ok {
		t.Fatalf("real markers also loud: %+v", entries)
	}
}

// Sensitive shapes a browser/server actually routes:
// entity-encoded password type, unquoted form action,
// '>' inside a quoted attribute before the action,
// extension/camelCase/sign-in/matrix-parameter paths.
// Lookalikes (commented markup, data-type, title text,
// space-padded type) stay inert.
func TestHardeningSensitiveShapes(t *testing.T) {
	sensitive := []models.Exchange{
		exchange("GET", "/welcome", "", `<html><input type="pass&#119;ord" name="pw"></html>`),
		exchange("GET", "/welcome", "", `<html><form action=/login></form></html>`),
		exchange("GET", "/welcome", "", `<html><form title="a>b" action="/checkout/start"></form></html>`),
		exchange("GET", "/login.html", "", `<html><form></form></html>`),
		exchange("GET", "/userLogin", "", `<html><form></form></html>`),
		exchange("GET", "/sign-in", "", `<html><form></form></html>`),
		exchange("GET", "/login;jsessionid=abc", "", `<html><form></form></html>`),
	}
	entries := Analyze(sensitive)
	total := 0
	for _, e := range entries {
		if e.Verdict == VerdictSensitiveNoCaptcha {
			total += e.Hits
		}
	}
	if total != len(sensitive) {
		t.Fatalf("sensitive hits = %d entries=%+v", total, entries)
	}
	inert := []models.Exchange{
		exchange("GET", "/welcome", "", `<html><!-- <input type="password"> --></html>`),
		exchange("GET", "/welcome", "", `<html><input data-type="password" title="type=password"></html>`),
		exchange("GET", "/welcome", "", `<html><input type=" password" name="pw"></html>`),
		exchange("GET", "/welcome", "", `<html><script>var s = '<input type="password">';</script></html>`),
	}
	if entries := Analyze(inert); len(entries) != 0 {
		t.Fatalf("inert sensitive = %+v", entries)
	}
}

// Token replay compares decoded values across encodings
// (JSON escapes, multipart), counts requests not fields,
// honours last-duplicate JSON keys, and measures the
// placeholder bound in characters.
func TestHardeningTokenReplayDecoding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("POST", "/login", `{"g-recaptcha-response":"FAKE\u002dTOKEN-JSON"}`, `{"ok":true}`),
		exchange("POST", "/login", "g-recaptcha-response=FAKE-TOKEN-JSON", `{"ok":true}`),
	})
	if e := verdicts(entries)[VerdictTokenReplayedShape]; e.Hits != 2 {
		t.Fatalf("json-escape replay = %+v", entries)
	}
	multipart := "--BOUNDARY\r\nContent-Disposition: form-data; name=\"cf-turnstile-response\"\r\n\r\nFAKE-TOKEN-MULTI\r\n--BOUNDARY--\r\n"
	entries = Analyze([]models.Exchange{
		exchange("POST", "/verify", multipart, `{"ok":true}`),
		exchange("POST", "/verify", "cf-turnstile-response=FAKE-TOKEN-MULTI", `{"ok":true}`),
	})
	if e := verdicts(entries)[VerdictTokenReplayedShape]; e.Hits != 2 {
		t.Fatalf("multipart replay = %+v", entries)
	}
	// Same value under two fields in ONE request is one
	// submission, not a replay.
	entries = Analyze([]models.Exchange{
		exchange("POST", "/login", "g-recaptcha-response=FAKE-TOKEN-ONE&h-captcha-response=FAKE-TOKEN-ONE", `{"ok":true}`),
	})
	if _, ok := verdicts(entries)[VerdictTokenReplayedShape]; ok {
		t.Fatalf("one-request dual field = %+v", entries)
	}
	// Last duplicate JSON key wins: the repeated first
	// value was overridden before submission.
	entries = Analyze([]models.Exchange{
		exchange("POST", "/login", `{"g-recaptcha-response":"FAKE-TOKEN-DUP1","g-recaptcha-response":"FAKE-TOKEN-DUP2"}`, `{"ok":true}`),
		exchange("POST", "/login", "g-recaptcha-response=FAKE-TOKEN-DUP1", `{"ok":true}`),
	})
	if _, ok := verdicts(entries)[VerdictTokenReplayedShape]; ok {
		t.Fatalf("overridden duplicate = %+v", entries)
	}
	// Four multibyte characters are a placeholder even
	// though they occupy eight bytes.
	entries = Analyze([]models.Exchange{
		exchange("POST", "/login", "g-recaptcha-response=éééé", `{"ok":true}`),
		exchange("POST", "/login", "g-recaptcha-response=éééé", `{"ok":true}`),
	})
	if _, ok := verdicts(entries)[VerdictTokenReplayedShape]; ok {
		t.Fatalf("unicode placeholder = %+v", entries)
	}
}

// Boundary lengths, huge bodies and concurrent use.
func TestHardeningBoundariesHugeConcurrent(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("POST", "/login", "g-recaptcha-response=1234567", `{"ok":true}`),
		exchange("POST", "/login", "g-recaptcha-response=1234567", `{"ok":true}`),
		exchange("POST", "/login", "g-recaptcha-response=12345678", `{"ok":true}`),
		exchange("POST", "/login", "g-recaptcha-response=12345678", `{"ok":true}`),
	})
	if e := verdicts(entries)[VerdictTokenReplayedShape]; e.Hits != 2 {
		t.Fatalf("boundary replay = %+v", entries)
	}
	huge := exchange("GET", "/login", "", "<html>"+strings.Repeat("<p>x</p>", 40000)+"</html>")
	exchanges := []models.Exchange{huge}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := Analyze(exchanges); len(got) != 1 || !got[0].Loud {
				t.Errorf("concurrent Analyze = %+v", got)
			}
		}()
	}
	wg.Wait()
}

// Adversarial markup corpus: raw-text element contents,
// unterminated constructs, duplicate attributes and
// widget shapes beyond the class token.
func TestHardeningMarkupCorpus(t *testing.T) {
	inert := []string{
		`<html><style>.x{content:'<input type="password">'}</style></html>`,
		`<html><textarea><input type="password"></textarea></html>`,
		`<html><title><input type="password"></title></html>`,
		`<html><input type="text" type="password"></html>`,
		`<html><div data-sitekey="abc"></div></html>`,
	}
	for _, body := range inert {
		if entries := Analyze([]models.Exchange{
			exchange("GET", "/welcome", "", body),
		}); len(entries) != 0 {
			t.Errorf("%q => %+v, want no signal", body, entries)
		}
	}
	// A data-sitekey alone on /login is not a widget.
	entries := Analyze([]models.Exchange{
		exchange("GET", "/login", "", `<html><div data-sitekey="abc"></div><form></form></html>`),
	})
	if e := verdicts(entries)[VerdictSensitiveNoCaptcha]; e.Hits != 1 {
		t.Fatalf("sitekey-only = %+v", entries)
	}
	real := []string{
		`<html><div id="h-captcha"></div></html>`,
		`<html><iframe src="https://www.google.com/recaptcha/api2/anchor"></iframe></html>`,
		`<html><script src="https://js.hcaptcha.com/1/api.js"></script></html>`,
		`<html><input name="h-captcha-response" type="hidden"></html>`,
	}
	for _, body := range real {
		entries := Analyze([]models.Exchange{
			exchange("GET", "/login", "", body),
		})
		if e := verdicts(entries)[VerdictSensitiveWithCaptcha]; e.Hits != 1 {
			t.Errorf("%q => %+v, want with-captcha", body, entries)
		}
	}
	// Unterminated markup must not panic or hang.
	for _, body := range []string{
		`<html><!-- never closed <div class="g-recaptcha">`,
		`<html><div class="g-recaptcha`,
		`<html><script>grecaptcha.render("x"`,
		`<html><form action="/login"`,
		`<`,
	} {
		_ = Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
	}
}
