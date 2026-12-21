package captchaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave15 AM hardening: the same sensitive path on two
// origins is two pieces of evidence, not one merged
// entry; spellings of one origin still aggregate.
func TestWave15CrossOriginNotMerged(t *testing.T) {
	mk := func(rawURL, identity string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: "GET",
			URL: rawURL, Status: 200,
			ResponseBody: `<html><form></form></html>`}
	}
	entries := Analyze([]models.Exchange{
		mk("https://a.example.test/login", "alice"),
		mk("https://b.example.test/login", "bob"),
		mk("http://a.example.test/login", "carol"),
	})
	if len(entries) != 3 {
		t.Fatalf("cross-origin merged: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Fatalf("cross-origin entry = %+v", e)
		}
	}
	entries = Analyze([]models.Exchange{
		mk("https://app.example.test/login", "alice"),
		mk("https://%61pp.example.test.:0443/login", "alice"),
		mk("https://user:FAKEPASS@app.example.test/login", "alice"),
		mk(`https://app.example.test\login`, "alice"),
	})
	if len(entries) != 1 || entries[0].Hits != 4 {
		t.Fatalf("origin spellings split: %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "FAKEPASS") {
		t.Fatalf("detail leaks userinfo: %q", entries[0].Detail())
	}
}

// Replay Hits counts recorded requests, even when one
// request carries two distinct replayed tokens.
func TestWave15ReplayHitsCountRequests(t *testing.T) {
	body := "g-recaptcha-response=FAKE-TOKEN-W15-AAAA" +
		"&h-captcha-response=FAKE-TOKEN-W15-BBBB"
	entries := Analyze([]models.Exchange{
		exchange("POST", "/login", body, `{"ok":true}`),
		exchange("POST", "/login", body, `{"ok":true}`),
	})
	e, ok := verdicts(entries)[VerdictTokenReplayedShape]
	if !ok || e.Hits != 2 || len(e.Fields) != 2 {
		t.Fatalf("replay entry = %+v, want hits=2 fields=2", entries)
	}
}

// A token value nested in JSON is not overwritten by a
// second spelling of the field elsewhere in the body:
// both values were submitted in the recording.
func TestWave15JSONNestedTokenValuesKept(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("POST", "/login",
			`{"a":{"g-recaptcha-response":"FAKE-TOKEN-W15-NEST"},`+
				`"g-recaptcha-response":"FAKE-TOKEN-W15-TOP1"}`,
			`{"ok":true}`),
		exchange("POST", "/login",
			"g-recaptcha-response=FAKE-TOKEN-W15-NEST", `{"ok":true}`),
	})
	if e, ok := verdicts(entries)[VerdictTokenReplayedShape]; !ok || e.Hits != 2 {
		t.Fatalf("nested token value lost: %+v", entries)
	}
}

// A provider word in a query/fragment, a non-loading
// scheme, a data-block script src, or a sandboxed
// (scriptless) iframe is not a captcha marker. A real
// provider path (relative/proxied included) still is.
func TestWave15ProviderSrcInertShapes(t *testing.T) {
	inert := []string{
		`<html><script src="https://cdn.example.test/x.js#recaptcha"></script><form></form></html>`,
		`<html><script src="https://cdn.example.test/x.js?note=turnstile"></script><form></form></html>`,
		`<html><script src="data:text/javascript,recaptcha"></script><form></form></html>`,
		`<html><iframe src="about:blank#hcaptcha"></iframe><form></form></html>`,
		`<html><script type="application/json" src="https://www.google.com/recaptcha/api.js"></script><form></form></html>`,
		`<html><iframe sandbox src="https://challenges.cloudflare.com/turnstile/v0/api.js"></iframe><form></form></html>`,
	}
	for _, body := range inert {
		entries := Analyze([]models.Exchange{
			exchange("GET", "/login", "", body)})
		if e := verdicts(entries)[VerdictSensitiveNoCaptcha]; e.Hits != 1 {
			t.Errorf("inert provider src %q: %+v, want loud", body, entries)
		}
	}
	live := []string{
		`<html><script src="/recaptcha/api.js"></script></html>`,
		`<html><iframe sandbox="allow-scripts" src="https://challenges.cloudflare.com/turnstile/v0/api.js"></iframe></html>`,
	}
	for _, body := range live {
		entries := Analyze([]models.Exchange{
			exchange("GET", "/login", "", body)})
		if e := verdicts(entries)[VerdictSensitiveWithCaptcha]; e.Hits != 1 {
			t.Errorf("live provider src %q: %+v, want with-captcha", body, entries)
		}
	}
}

// Optional-chaining render/execute calls are real calls.
func TestWave15OptionalChainingRenderCall(t *testing.T) {
	for _, body := range []string{
		`<html><script>grecaptcha?.render("box")</script></html>`,
		`<html><script>turnstile?.execute("box")</script></html>`,
		`<html><script>grecaptcha.enterprise?.render("box")</script></html>`,
	} {
		entries := Analyze([]models.Exchange{
			exchange("GET", "/login", "", body)})
		if e := verdicts(entries)[VerdictSensitiveWithCaptcha]; e.Hits != 1 {
			t.Errorf("optional-chaining render %q: %+v", body, entries)
		}
	}
}

// A hand-built identity cannot smuggle a value past
// Detail by wearing a {redacted}~ prefix.
func TestWave15DetailRedactedPrefixCannotSmuggle(t *testing.T) {
	e := Entry{Template: "/login", Method: "GET",
		Verdict: VerdictSensitiveNoCaptcha, Loud: true,
		Identities: []string{"{redacted}~FAKELEAKVALUE15"},
		Hits:       1, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "FAKELEAKVALUE15") {
		t.Fatalf("hand-built Detail leaks: %q", e.Detail())
	}
}
