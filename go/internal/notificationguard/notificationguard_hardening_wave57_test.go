package notificationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 57: only executable JS counts on the loud http
// shape: strings, prose, template/textarea, non-JS and
// src-script inline bodies are inert.
func TestWave57InertContextsQuiet(t *testing.T) {
	call := `Notification.requestPermission()`
	bodies := []string{
		`<script>const s = "` + call + `";</script>`,
		`<p>docs: ` + call + `</p>`,
		`<template><script>` + call + `</script></template>`,
		`<textarea>` + call + `</textarea>`,
		`<script type="application/json">{"x":"` + call + `"}</script>`,
		`<script src="/app.js">` + call + `</script>`,
		`<script>const r = /Notification\.requestPermission\(\)/;</script>`,
		`<script>/* x */ const t = 'new Notification("canary")';</script>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			page("http://app.example.test/x", body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/x",
			`<script>const s="Notification";`+call+`</script>`),
	})
	if e, ok := verdicts(entries)[VerdictInsecureContext]; !ok || !e.Loud {
		t.Fatalf("entries = %+v, want loud insecure", entries)
	}
}

// Wave 57: alias/destructure/escape spellings count;
// shadowed and lookalike receivers stay quiet.
func TestWave57ReceiverSpellings(t *testing.T) {
	counts := []string{
		`<script>const N = Notification; N.requestPermission()</script>`,
		`<script>const {requestPermission} = Notification; requestPermission()</script>`,
		`<script>Notific\u0061tion.requestPermission()</script>`,
		`<script>window['Notification']['request'+'Permission']()</script>`,
		`<script>const reg = await navigator.serviceWorker.ready; reg.showNotification("x")</script>`,
		`<button onclick="Notification.requestPermission()">x</button>`,
	}
	for _, body := range counts {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if len(entries) == 0 {
			t.Fatalf("body %q entries = none, want a hit", body)
		}
	}
	quiet := []string{
		`<script>const Notification = fake; Notification.requestPermission()</script>`,
		`<script>const Notification = fake; new Notification("x")</script>`,
		`<script>foo.Notification.requestPermission()</script>`,
		`<script>$Notification.requestPermission()</script>`,
		`<script>const N = Notification; N = fake; N.requestPermission()</script>`,
		`<script>Notification.requestPermission2()</script>`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{
			page("http://app.example.test/x", body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`<script>const Notification = fake; window.Notification.requestPermission()</script>`),
	})
	if _, ok := verdicts(entries)[VerdictRequestPermission]; !ok {
		t.Fatalf("entries = %+v, want request-permission", entries)
	}
}

// Wave 57: loopback spellings are secure contexts;
// lookalike suffix hosts stay loud.
func TestWave57LoopbackSpellings(t *testing.T) {
	for _, raw := range []string{
		"http://[::ffff:127.0.0.1]/x",
		"http://0177.0.0.1/x",
		"http://%6cocalhost/x",
		"http://dev.localhost./x",
	} {
		entries := Analyze([]models.Exchange{
			page(raw, `<script>Notification.requestPermission()</script>`),
		})
		if _, loud := verdicts(entries)[VerdictInsecureContext]; loud {
			t.Fatalf("%s entries = %+v, want quiet", raw, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("http://127.0.0.1.evil.example.test/x",
			`<script>Notification.requestPermission()</script>`),
	})
	if _, ok := verdicts(entries)[VerdictInsecureContext]; !ok {
		t.Fatalf("entries = %+v, want loud", entries)
	}
}

// Wave 57: identity/method padding aggregates, empty
// identity unlisted, no injection, titles never leak.
func TestWave57PaddingDeterminismSecrets(t *testing.T) {
	body := `<script>new Notification("canary-title")</script>`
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

// Wave 57: huge inert body stays bounded and quiet; a
// call past the scan bound is not invented.
func TestWave57HugeInertBody(t *testing.T) {
	body := "<script>const s = \"" +
		strings.Repeat("Notification.requestPermission();", 20000) +
		"\";</script>"
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/x", body),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
}
