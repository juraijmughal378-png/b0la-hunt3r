package historyguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 57: only executable JS counts. Calls quoted in
// comments, strings, prose, template/textarea content,
// non-JS script blocks and src scripts with inline bodies
// are inert; a real call beside them still counts.
func TestWave57InertContextsQuiet(t *testing.T) {
	loud := `history.pushState({}, "", "https://evil.example.test/")`
	bodies := []string{
		`<script>// ` + loud + "\n/* " + loud + ` */</script>`,
		`<script>const s = "` + loud + `";</script>`,
		`<p>docs: ` + loud + `</p>`,
		`<template><script>` + loud + `</script></template>`,
		`<textarea>` + loud + `</textarea>`,
		`<script type="application/json">{"x":"` + loud + `"}</script>`,
		`<script src="/app.js">` + loud + `</script>`,
		`<script>const r = /` + loud + `/;</script>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`<script>const s="history.pushState";`+loud+`</script>`),
	})
	if e, ok := verdicts(entries)[VerdictCrossOriginURL]; !ok || !e.Loud {
		t.Fatalf("entries = %+v, want loud cross-origin", entries)
	}
}

// Wave 57: qualified/bracket/optional/escape/alias
// spellings count; lookalike receivers stay quiet.
func TestWave57ReceiverSpellings(t *testing.T) {
	counts := []string{
		`<script>window['history']['pushState']({}, "", "https://evil.example.test/")</script>`,
		`<script>self.history?.pushState?.({}, "", "https://evil.example.test/")</script>`,
		`<script>globalThis.history.pushState({}, "", "https://evil.example.test/")</script>`,
		`<script>history['push'+'State']({}, "", "https://evil.example.test/")</script>`,
		`<script>hist\u006fry.pushState({}, "", "https://evil.example.test/")</script>`,
		`<script>const h = history; h.pushState({}, "", "https://evil.example.test/")</script>`,
		`<button onclick="history.pushState({}, '', 'https://evil.example.test/')">x</button>`,
	}
	for _, body := range counts {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if _, ok := verdicts(entries)[VerdictCrossOriginURL]; !ok {
			t.Fatalf("body %q entries = %+v, want cross-origin", body, entries)
		}
	}
	quiet := []string{
		`<script>foo.history.pushState({}, "", "https://evil.example.test/")</script>`,
		`<script>$history.pushState({}, "", "https://evil.example.test/")</script>`,
		`<script>myhistory.pushState({}, "", "https://evil.example.test/")</script>`,
		`<script>history.pushState2({}, "", "https://evil.example.test/")</script>`,
		`<script>const history = fake; history.pushState({}, "", "https://evil.example.test/")</script>`,
		`<script>const h = history; h = fake; h.pushState({}, "", "https://evil.example.test/")</script>`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`<script>const history = fake; window.history.pushState({}, "", "https://evil.example.test/")</script>`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginURL]; !ok {
		t.Fatalf("entries = %+v, want cross-origin", entries)
	}
}

// Wave 57: literal escapes/concatenation and WHATWG
// scheme spellings judge like a browser; loopback and
// trailing-dot spellings of the page origin stay quiet.
func TestWave57URLSpellings(t *testing.T) {
	cases := []struct {
		pageURL, body, verdict string
		loud                   bool
	}{
		{"https://app.example.test/x",
			`<script>history.pushState({}, "", "\x6aavascript:alert(1)")</script>`,
			VerdictJavascriptURL, true},
		{"https://app.example.test/x",
			`<script>history.pushState({}, "", "javascript" + ":alert(1)")</script>`,
			VerdictJavascriptURL, true},
		{"https://app.example.test/x",
			`<script>history.pushState({}, "", "http:evil.example.test/x")</script>`,
			VerdictCrossOriginURL, true},
		{"https://app.example.test/x",
			`<script>history.pushState({}, "", "https:app.example.test/x")</script>`,
			VerdictSameOriginURL, false},
		{"https://app.example.test/x",
			`<script>history.pushState({}, "", "https://app.example.test./x")</script>`,
			VerdictSameOriginURL, false},
		{"http://127.0.0.1/x",
			`<script>history.pushState({}, "", "http://127.1/x")</script>`,
			VerdictSameOriginURL, false},
		{"http://localhost/x",
			`<script>history.pushState({}, "", "http://2130706433/x")</script>`,
			VerdictSameOriginURL, false},
		{"https://app.example.test/x",
			"<script>history.pushState({}, \"\", \"java\\tscript:alert(1)\")</script>",
			VerdictJavascriptURL, true},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		e, ok := verdicts(entries)[tc.verdict]
		if !ok || e.Loud != tc.loud {
			t.Fatalf("%s %q entries = %+v, want %s loud=%v",
				tc.pageURL, tc.body, entries, tc.verdict, tc.loud)
		}
	}
}

// Wave 57: state keys — computed/nested count, lookalike
// words do not, values never leak.
func TestWave57StateKeys(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`<script>history.pushState({['access_token']: "canary-value", nested: {password: "canary2"}}, "", "/next")</script>`),
	})
	e, ok := verdicts(entries)[VerdictSensitiveStateKey]
	if !ok || e.Hits != 2 {
		t.Fatalf("entries = %+v, want 2 sensitive-key hits", entries)
	}
	if strings.Contains(e.Detail(), "canary") {
		t.Fatalf("detail leaks value: %s", e.Detail())
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`<script>history.pushState({secretary: 1, tokenizer: 2, passwordless: true, author: 3}, "", "/next")</script>`),
	})
	if _, ok := verdicts(entries)[VerdictSensitiveStateKey]; ok {
		t.Fatalf("entries = %+v, want no sensitive-key", entries)
	}
}

// Wave 57: identity/method padding aggregates, no Detail
// injection, empty identity unlisted, template controls
// stripped, determinism.
func TestWave57PaddingDeterminismSecrets(t *testing.T) {
	body := `<script>history.pushState({}, "", "https://evil.example.test/?t=canary")</script>`
	mk := func(label, method string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: method,
			Status: 200, URL: "https://app.example.test/a%0aFAKE",
			ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get "), mk("alice\nFAKE", "G ET"), mk("", "GET"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v, want one group of 3", entries)
	}
	e := entries[0]
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identities = %v", e.Identities)
	}
	if strings.Contains(e.Detail(), "\n") ||
		strings.Contains(e.Detail(), "canary") ||
		strings.Contains(e.Template, "\n") {
		t.Fatalf("injection/leak: %q %q", e.Template, e.Detail())
	}
	again := Analyze([]models.Exchange{
		mk("", "GET"), mk("alice\nFAKE", "G ET"), mk(" alice ", " get "),
	})
	if len(again) != 1 || again[0].Detail() != e.Detail() {
		t.Fatalf("nondeterministic: %+v vs %+v", again, entries)
	}
}
