package captchaguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 47 (2026-12-17): widget/password markup
// inside template, noscript or plaintext is inert;
// abrupt comment closes do not swallow the real page;
// non-ASCII bytes must not shift the tag scanner.
func TestWave47InertContextsAndScannerOffsets(t *testing.T) {
	inertMarker := []string{
		`<html><template><div class="g-recaptcha"></div></template><form></form></html>`,
		`<html><noscript><div class="g-recaptcha"></div></noscript><form></form></html>`,
		`<html><plaintext><div class="g-recaptcha"></div>`,
	}
	for _, body := range inertMarker {
		entries := Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
		if e := verdicts(entries)[VerdictSensitiveNoCaptcha]; e.Hits != 1 {
			t.Errorf("inert marker %q: entries=%+v, want loud", body, entries)
		}
	}
	for _, body := range []string{
		`<html><template><input type="password"></template></html>`,
		`<html><noscript><input type="password"></noscript></html>`,
		`<html><plaintext><input type="password">`,
	} {
		if entries := Analyze([]models.Exchange{
			exchange("GET", "/welcome", "", body),
		}); len(entries) != 0 {
			t.Errorf("inert password %q: entries=%+v, want none", body, entries)
		}
	}
	for name, body := range map[string]string{
		"abrupt comment": `<!--><html><form></form></html>`,
		"bang comment":   `<!-- note --!><html><form></form></html>`,
		"kelvin sign":    "\u212a<html><form></form></html>",
		"invalid utf8":   "\xff\xfe<html><form></form></html>",
	} {
		entries := Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
		if e := verdicts(entries)[VerdictSensitiveNoCaptcha]; e.Hits != 1 {
			t.Errorf("%s: entries=%+v, want loud", name, entries)
		}
	}
}

// Render calls count only in executable script: not in
// comments, strings, JSON script blocks, or the ignored
// inline body of a src script. Bracket spelling counts.
func TestWave47RenderCallExecutableOnly(t *testing.T) {
	inert := []string{
		`<html><script>// grecaptcha.render("box")</script><form></form></html>`,
		`<html><script>var s = "grecaptcha.render('box')";</script><form></form></html>`,
		`<html><script type="application/json">{"x":"grecaptcha.render(\"box\")"}</script><form></form></html>`,
		`<html><script src="https://cdn.example.test/x.js">grecaptcha.render("box")</script><form></form></html>`,
		`<html><template><script>grecaptcha.render("box")</script></template><form></form></html>`,
	}
	for _, body := range inert {
		entries := Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
		if e := verdicts(entries)[VerdictSensitiveNoCaptcha]; e.Hits != 1 {
			t.Errorf("inert render %q: entries=%+v, want loud", body, entries)
		}
	}
	live := []string{
		`<html><script>grecaptcha['render']("box")</script></html>`,
		`<html><script>window.turnstile.execute("box")</script></html>`,
		`<html><script src="https://www.google.com/recaptcha/api.js"></script></html>`,
		`<html><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></html>`,
	}
	for _, body := range live {
		entries := Analyze([]models.Exchange{exchange("GET", "/login", "", body)})
		if e := verdicts(entries)[VerdictSensitiveWithCaptcha]; e.Hits != 1 {
			t.Errorf("live marker %q: entries=%+v, want with-captcha", body, entries)
		}
	}
	// A provider word in a proxied host's path still
	// counts (existing pin preserved).
	entries := Analyze([]models.Exchange{
		exchange("GET", "/login", "", `<html><script src="https://challenges.example.test/turnstile.js"></script></html>`),
	})
	if e := verdicts(entries)[VerdictSensitiveWithCaptcha]; e.Hits != 1 {
		t.Fatalf("proxied provider src: entries=%+v, want with-captcha", entries)
	}
}

// Identity/method padding aggregates, empty identity is
// not listed, templates carry no controls and
// percent-encoded hosts still route as sensitive.
func TestWave47PaddingTemplateAndPercentHost(t *testing.T) {
	mk := func(label, method, raw string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: method,
			URL: raw, Status: 200, ResponseBody: `<html><form></form></html>`}
	}
	entries := Analyze([]models.Exchange{
		mk("alice\nFAKE", " get ", "https://app.example.test/login"),
		mk("alice\u200b", "GET", "https://app.example.test/login"),
		mk("", "G\u00a0ET", "https://%61pp.example.test/login"),
		mk("alice", "GET", "https://app.example.test/log%0ain"),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "\n") ||
			strings.ContainsAny(e.Template, "\n\r") ||
			strings.ContainsAny(e.Method, " \u00a0") {
			t.Fatalf("injection survived: %+v detail=%q", e, e.Detail())
		}
		for _, id := range e.Identities {
			if id == "" || strings.Contains(id, "FAKE") {
				t.Fatalf("identity not normalised: %+v", e)
			}
		}
	}
	loud := verdicts(entries)[VerdictSensitiveNoCaptcha]
	if loud.Hits < 3 || !reflect.DeepEqual(loud.Identities, []string{"alice"}) {
		t.Fatalf("padding split aggregation: %+v", entries)
	}
}

// Token replay across semicolon separators and padded
// values; a token pair quoted inside a JSON string value
// was never submitted as a field.
func TestWave47TokenReplaySpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("POST", "/login", "user=alice;g-recaptcha-response=FAKE-TOKEN-SEMI", `{"ok":true}`),
		exchange("POST", "/login", "g-recaptcha-response=+FAKE-TOKEN-SEMI+", `{"ok":true}`),
	})
	if e := verdicts(entries)[VerdictTokenReplayedShape]; e.Hits != 2 {
		t.Fatalf("semicolon/padded replay: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		exchange("POST", "/login", `{"note":"\"g-recaptcha-response\":\"FAKE-TOKEN-QUOTED\""}`, `{"ok":true}`),
		exchange("POST", "/login", "g-recaptcha-response=FAKE-TOKEN-QUOTED", `{"ok":true}`),
	})
	if _, ok := verdicts(entries)[VerdictTokenReplayedShape]; ok {
		t.Fatalf("quoted JSON pair counted as submission: %+v", entries)
	}
}

// Sensitive path spellings browsers route (backslash,
// tab-stripped) count; lookalikes stay inert; huge and
// malformed bodies stay bounded and deterministic.
func TestWave47SensitiveSpellingsDeterminism(t *testing.T) {
	for _, raw := range []string{
		`https://app.example.test\login`,
		"https://app.example.test/lo\tgin",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: raw, ResponseBody: `<html><form></form></html>`},
		})
		if e := verdicts(entries)[VerdictSensitiveNoCaptcha]; e.Hits != 1 {
			t.Errorf("url %q: entries=%+v, want loud", raw, entries)
		}
	}
	input := []models.Exchange{
		exchange("GET", "/login", "", "<html>"+strings.Repeat("<p>x</p>", 50000)+"</html>"),
		exchange("GET", "/login", "", `<html><div class="g-recaptcha`),
		exchange("GET", "/welcome", "", ""),
	}
	first := Analyze(input)
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reordering changed result:\n%+v\n%+v", got, first)
	}
}
