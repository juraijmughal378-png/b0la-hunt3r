package serviceworker

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b follow-up gaps: a page URL spelled
// the way a browser reads it — "https:app.example.test/x"
// (special scheme, authority implied) or with a tab inside
// the scheme ("htt\tps://…", tabs are stripped by the URL
// parser) — was dropped or misjudged instead of being read
// as the https page it is. Frame qualifiers reaching the
// same register() were also missed.
func TestReview20261228bBrowserSpelledPageAndQualifiers(t *testing.T) {
	mk := func(rawURL, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: rawURL, ResponseBody: body}
	}
	same := `navigator.serviceWorker.register('/sw.js')`
	for _, pageURL := range []string{
		"https:app.example.test/dashboard",
		"https:/app.example.test/dashboard",
		"https:\\\\app.example.test\\dashboard",
		"htt\tps://app.example.test/dashboard",
		"https\t://app.example.test/dashboard",
		"\thttps://app.example.test/dashboard",
	} {
		got := Analyze([]models.Exchange{mk(pageURL, same)})
		if len(got) != 1 || got[0].Verdict != VerdictSameOriginScript ||
			got[0].Loud || got[0].Template != "/dashboard" {
			t.Errorf("browser-spelled page %q: %+v, want quiet same-origin /dashboard",
				pageURL, got)
		}
	}
	// The browser spelling is the same origin as the plain
	// spelling for aggregation.
	got := Analyze([]models.Exchange{
		mk("https:app.example.test/dashboard", same),
		mk("htt\tps://app.example.test/dashboard", same),
		mk("https://app.example.test/dashboard", same),
	})
	if len(got) != 1 || got[0].Hits != 3 {
		t.Errorf("browser spellings split: %+v, want 1 entry / 3 hits", got)
	}
	// Positive controls: cross-origin and http scripts on a
	// browser-spelled page stay loud.
	got = Analyze([]models.Exchange{mk("https:app.example.test/dashboard",
		`navigator.serviceWorker.register('https://evil.example.test/sw.js')`)})
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginScript || !got[0].Loud {
		t.Errorf("cross-origin control: %+v", got)
	}
	got = Analyze([]models.Exchange{mk("htt\tp://app.example.test/dashboard",
		`navigator.serviceWorker.register('http://app.example.test/sw.js')`)})
	foundHTTP := false
	for _, e := range got {
		if e.Verdict == VerdictHTTPScript && e.Loud {
			foundHTTP = true
		}
	}
	if !foundHTTP {
		t.Errorf("http control: %+v", got)
	}
	// Frame qualifiers reach the same register().
	for _, code := range []string{
		`frames.navigator.serviceWorker.register('/sw.js')`,
		`frames[0].navigator.serviceWorker.register('/sw.js')`,
		`opener.navigator.serviceWorker.register('/sw.js')`,
		`window[0].navigator.serviceWorker.register('/sw.js')`,
		`window.top.navigator.serviceWorker.register('/sw.js')`,
		`top[0][1].navigator.serviceWorker.register('/sw.js')`,
		`const sw = frames[0].navigator.serviceWorker; sw.register('/sw.js')`,
		`const nav = opener.navigator; nav.serviceWorker.register('/sw.js')`,
	} {
		got := Analyze([]models.Exchange{mk(
			"https://app.example.test/dashboard", code)})
		if len(got) != 1 || got[0].Verdict != VerdictSameOriginScript ||
			got[0].Hits != 1 {
			t.Errorf("frame qualifier %q: %+v, want one same-origin", code, got)
		}
	}
	// Positive control + lookalikes.
	got = Analyze([]models.Exchange{mk(
		"https://app.example.test/dashboard", same)})
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginScript {
		t.Fatalf("positive control: %+v", got)
	}
	for _, code := range []string{
		`foo.frames[0].navigator.serviceWorker.register('/sw.js')`,
		`myframes.navigator.serviceWorker.register('/sw.js')`,
		`foo[0].navigator.serviceWorker.register('/sw.js')`,
		`foo.opener.navigator.serviceWorker.register('/sw.js')`,
	} {
		got := Analyze([]models.Exchange{mk(
			"https://app.example.test/dashboard", code)})
		if len(got) != 0 {
			t.Errorf("lookalike %q: %+v, want none", code, got)
		}
	}
}

// Review 2026-12-28b second pass: a qualifier bound
// locally (const window/frames/top = {...}) is not the
// global or frame object, so a register() qualified by it
// — direct or through an alias taken from it — is a
// lookalike and must stay quiet, the same shadowed-
// qualifier rule vibrateguard already applies. A parameter
// of that name (the IIFE-passed global) stays live, and
// shadowing one name does not mute the others.
func TestReview20261228bShadowedQualifierQuiet(t *testing.T) {
	mk := func(body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/dashboard",
			ResponseBody: body}
	}
	quiet := []string{
		`const window={navigator:{serviceWorker:{register(){}}}};window.navigator.serviceWorker.register('/sw.js')`,
		`let self={navigator:{serviceWorker:{register(){}}}};self.navigator.serviceWorker.register('/sw.js')`,
		`const frames={navigator:{serviceWorker:{register(){}}}};frames[0].navigator.serviceWorker.register('/sw.js')`,
		`top={navigator:{serviceWorker:{register(){}}}};top.navigator.serviceWorker.register('/sw.js')`,
		`const opener={navigator:{serviceWorker:{register(){}}}};const sw=opener.navigator.serviceWorker;sw.register('/sw.js')`,
		`const window={navigator:{serviceWorker:{register(){}}}};const nav=window.navigator;nav.serviceWorker.register('/sw.js')`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{mk(body)}); len(got) != 0 {
			t.Errorf("shadowed qualifier flagged %q: %+v", body, got)
		}
	}
	live := []string{
		`window.navigator.serviceWorker.register('/sw.js')`,
		`const window={navigator:{serviceWorker:{register(){}}}};navigator.serviceWorker.register('/sw.js')`,
		`const window={navigator:{serviceWorker:{register(){}}}};frames[0].navigator.serviceWorker.register('/sw.js')`,
		`(function(window){window.navigator.serviceWorker.register('/sw.js')})(window)`,
		`const sw=navigator.serviceWorker;sw.register('/sw.js')`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{mk(body)})
		if len(got) != 1 || got[0].Verdict != VerdictSameOriginScript ||
			got[0].Loud || got[0].Hits != 1 {
			t.Errorf("live spelling missed %q: %+v", body, got)
		}
	}
	// Loud control: an unshadowed cross-origin register
	// stays loud.
	got := Analyze([]models.Exchange{mk(
		`frames[0].navigator.serviceWorker.register('https://evil.example.test/sw.js')`)})
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginScript || !got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
}
