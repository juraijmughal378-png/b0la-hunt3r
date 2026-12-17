package pushguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const wave29Call = `reg.pushManager.subscribe()`

// Wave 29: raw-text/RCDATA/template content is inert
// text — a <script> spelled inside it does not run and
// must not inventory. Real code after it still does.
func TestWave29InertContentNotScanned(t *testing.T) {
	for _, body := range []string{
		`<template><button onclick="` + wave29Call + `">x</button></template>`,
		`<template><template>` + wave29Call + `</template></template>`,
		`<textarea><script>` + wave29Call + `</script></textarea>`,
		`<title><script>` + wave29Call + `</script></title><p>x</p>`,
		`<style>/*<script>` + wave29Call + `</script>*/</style>`,
		`<noscript><script>` + wave29Call + `</script></noscript>`,
		`<xmp><script>` + wave29Call + `</script></xmp>`,
		`<plaintext><script>` + wave29Call + `</script>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("inert body %q = %+v, want none", body, got)
		}
	}
	// A stray close tag must not swallow following code,
	// and code after inert content is still scanned.
	for _, body := range []string{
		`</textarea><script>` + wave29Call + `</script>`,
		`<textarea>text</textarea><script>` + wave29Call + `</script>`,
		`<template><p>x</p></template><script>` + wave29Call + `</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictSubscribe {
			t.Errorf("body %q = %+v, want subscribe", body, got)
		}
	}
}

// The inert element's own event handler is real code.
func TestWave29OwnHandlerOnInertElementCounts(t *testing.T) {
	body := `<textarea onclick="` + wave29Call + `">text</textarea>`
	got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	if len(got) != 1 || got[0].Verdict != VerdictSubscribe {
		t.Errorf("own handler = %+v, want subscribe", got)
	}
}

// Loopback spellings browsers treat as secure contexts
// stay quiet over http; lookalikes and userinfo
// confusion stay loud.
func TestWave29LoopbackSpellings(t *testing.T) {
	body := `<script>` + wave29Call + `</script>`
	for _, u := range []string{
		"http://127.0.0.1/x", "http://127.5.0.9/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://0177.0.0.1/x", "http://localhost./x",
		"http://app.localhost/x", "http://[::1]/x",
		"http://example.com@127.0.0.1/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || got[0].Verdict != VerdictSubscribe || got[0].Loud {
			t.Errorf("%q = %+v, want quiet subscribe", u, got)
		}
	}
	for _, u := range []string{
		"http://localhost.evil.example.test/x",
		"http://127.0.0.1@evil.example.test/x",
		"http://0.0.0.0/x", "http://128.0.0.1/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || got[0].Verdict != VerdictInsecureContext || !got[0].Loud {
			t.Errorf("%q = %+v, want loud insecure", u, got)
		}
	}
}

func TestWave29AliasAndSpellingShapes(t *testing.T) {
	for _, body := range []string{
		`<script>const {pushManager: pm} = reg; pm.subscribe()</script>`,
		`<script>reg['pushManager']['subscribe']()</script>`,
		`<script>reg?.pushManager?.subscribe()</script>`,
		"<script>reg.push\\u004danager.subscribe()</script>",
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictSubscribe {
			t.Errorf("body %q = %+v, want subscribe", body, got)
		}
	}
	for _, body := range []string{
		`<script>reg.pushManagers.subscribe()</script>`,
		`<script>reg.pushManager.subscribeX()</script>`,
		`<script>const pm = other; pm.subscribe()</script>`,
		`<script>// reg.pushManager.subscribe()</script>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("lookalike %q = %+v, want none", body, got)
		}
	}
}

func TestWave29NoValueLeakBoundariesDeterminism(t *testing.T) {
	body := `<script>reg.pushManager.subscribe({applicationServerKey:"SECRET29KEY", userVisibleOnly:true})</script>`
	exchange := ex("https://app.example.test/x", body)
	first, second := Analyze([]models.Exchange{exchange}), Analyze([]models.Exchange{exchange})
	if !reflect.DeepEqual(first, second) {
		t.Fatal("Analyze is not deterministic")
	}
	if len(first) != 1 || strings.Contains(first[0].Detail(), "SECRET29KEY") ||
		strings.Contains(strings.Join(first[0].Shapes, ","), "SECRET29") {
		t.Errorf("value leaked: %+v", first)
	}
	for status, want := range map[int]int{199: 0, 200: 1, 299: 1, 300: 0} {
		e := ex("https://app.example.test/x", body)
		e.Status = status
		if got := Analyze([]models.Exchange{e}); len(got) != want {
			t.Errorf("status %d: %d entries, want %d", status, len(got), want)
		}
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil exchanges = %+v", got)
	}
}
