package serviceworker

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29b: an alias chain through the global object
// itself (const a = window; const b = a;
// b.navigator.serviceWorker.register(...)) reaches the
// same navigator as window.navigator, as does a
// destructured window. Neither was recognised, so a
// loud http registration spelled this way was missed.
func TestServiceworker20261229bGlobalAliasChain(t *testing.T) {
	loud := []string{
		`<script>const a=window;const b=a;b.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		`<script>const a=globalThis;a?.navigator?.serviceWorker?.register?.('http://app.example.test/sw.js')</script>`,
		`<script>let a;a=self;const b=a;b['navig'+'ator'].serviceWorker.register('http://app.example.test/sw.js')</script>`,
		`<script>const {window:a}=globalThis;const b=a;b.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		`<script>const a=window;a={};a=globalThis;a.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		// Positive control: the plain spelling.
		`<script>window.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/page", body)})
		e, ok := verdicts(entries)[VerdictHTTPScript]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one loud http script", body, entries)
		}
	}
	for _, body := range []string{
		`<script>const a={};const b=a;b.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		`<script>const a=window;a={};a.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		`<script>b.navigator.serviceWorker.register('http://app.example.test/sw.js');const a=window;const b=a;</script>`,
		`<script>const window={};const a=window;a.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
		`<script>const a=window;o.a.navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/page", body)})
		if len(entries) != 0 {
			t.Errorf("body %s entries = %+v, want none", body, entries)
		}
	}
}
