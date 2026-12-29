package serviceworker

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane G: optional-chain and bracket spellings
// inside a frame-qualifier chain reach the same navigator
// as the plain dot spelling (window?.top.navigator,
// frames?.[0].navigator, window['top'].navigator), direct
// and through an alias taken from the chain. The plain
// member optional chain (window?.navigator) already
// worked; the qualifier chain itself did not, so a loud
// cross-origin registration spelled this way was missed.
func TestServiceWorker20261229OptionalChainFrameQualifiers(t *testing.T) {
	const pageURL = "https://app.example.test/dashboard"
	live := []string{
		`window?.top.navigator.serviceWorker.register('/sw.js')`,
		`window?.frames[0].navigator.serviceWorker.register('/sw.js')`,
		`frames?.[0].navigator.serviceWorker.register('/sw.js')`,
		`parent?.frames?.[0]?.navigator?.serviceWorker?.register?.('/sw.js')`,
		`window['top'].navigator.serviceWorker.register('/sw.js')`,
		`window?.['frames'][0].navigator.serviceWorker.register('/sw.js')`,
		`globalThis["window"].navigator.serviceWorker.register('/sw.js')`,
		`const sw=window?.top.navigator.serviceWorker;sw.register('/sw.js')`,
		`const nav=opener?.frames[0].navigator;nav.serviceWorker.register('/sw.js')`,
		// A local top does not shadow the top property of
		// window: only the head of the chain is a variable.
		`const top={navigator:{serviceWorker:{register(){}}}};window?.top.navigator.serviceWorker.register('/sw.js')`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{page(pageURL, body)})
		if len(got) != 1 || got[0].Verdict != VerdictSameOriginScript ||
			got[0].Loud || got[0].Hits != 1 {
			t.Errorf("qualifier chain %q: %+v, want one quiet same-origin", body, got)
		}
	}
	// Loud controls: the same spellings carrying a
	// cross-origin or http script stay loud.
	got := Analyze([]models.Exchange{page(pageURL,
		`window?.top.navigator.serviceWorker.register('https://evil.example.test/sw.js')`)})
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginScript || !got[0].Loud {
		t.Errorf("cross-origin control: %+v", got)
	}
	got = Analyze([]models.Exchange{page(pageURL,
		`frames?.[0].navigator.serviceWorker.register('http://app.example.test/sw.js')`)})
	foundHTTP := false
	for _, e := range got {
		if e.Verdict == VerdictHTTPScript && e.Loud {
			foundHTTP = true
		}
	}
	if !foundHTTP {
		t.Errorf("http control: %+v", got)
	}
	// Positive controls: plain spellings still inventory.
	for _, body := range []string{
		`navigator.serviceWorker.register('/sw.js')`,
		`window.top.navigator.serviceWorker.register('/sw.js')`,
		`window?.navigator.serviceWorker.register('/sw.js')`,
	} {
		got := Analyze([]models.Exchange{page(pageURL, body)})
		if len(got) != 1 || got[0].Verdict != VerdictSameOriginScript || got[0].Loud {
			t.Errorf("positive control %q: %+v", body, got)
		}
	}
	// Lookalikes stay quiet: a qualifier chain hanging off
	// some other object, a non-qualifier link, and a
	// locally bound head qualifier are not the platform API.
	for _, body := range []string{
		`foo?.top.navigator.serviceWorker.register('/sw.js')`,
		`foo.window?.top.navigator.serviceWorker.register('/sw.js')`,
		`foo['window'].navigator.serviceWorker.register('/sw.js')`,
		`window?.foo.navigator.serviceWorker.register('/sw.js')`,
		`const window={navigator:{serviceWorker:{register(){}}}};window?.top.navigator.serviceWorker.register('/sw.js')`,
		`const frames={navigator:{serviceWorker:{register(){}}}};frames?.[0].navigator.serviceWorker.register('/sw.js')`,
	} {
		if got := Analyze([]models.Exchange{page(pageURL, body)}); len(got) != 0 {
			t.Errorf("lookalike %q: %+v, want none", body, got)
		}
	}
}
