package idleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w22Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w22HTTPS = "https://app.example.test/x"

func TestWave22NonExecutableInert(t *testing.T) {
	inert := []string{
		"<script>// new IdleDetector()\n</script>",
		`<script>/* IdleDetector.requestPermission() */</script>`,
		`<script>const s = "new IdleDetector()";</script>`,
		"<script>const s = `new IdleDetector()`;</script>",
		`<script>const r = /new IdleDetector()/;</script>`,
		`<p>new IdleDetector()</p>`,
		`<script type="application/json">{"x":"new IdleDetector()"}</script>`,
		`<script src="x.js">new IdleDetector()</script>`,
		`<script type="text/plain">new IdleDetector()</script>`,
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w22Verdicts("<script>const s = `${new IdleDetector()}`;</script>", w22HTTPS); got[VerdictDetector] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w22Verdicts(`<button onclick="new IdleDetector()">x</button>`, w22HTTPS); got[VerdictDetector] != 1 {
		t.Errorf("inline handler: %v", got)
	}
	if got := w22Verdicts(`new IdleDetector()`, w22HTTPS); got[VerdictDetector] != 1 {
		t.Errorf("bare JS body: %v", got)
	}
}

func TestWave22QualifiedAndMissingShapes(t *testing.T) {
	detector := []string{
		`<script>new window.IdleDetector()</script>`,
		`<script>new globalThis['IdleDetector']()</script>`,
		`<script>new (self.IdleDetector)</script>`,
		`<script>new IdleDetector</script>`,
		`<script>Reflect.construct(IdleDetector, [])</script>`,
		`<script>new /*c*/ IdleDetector()</script>`,
		"<script>new\u00a0IdleDetector()</script>",
		`<script>new Idle\u0044etector()</script>`,
		`<script>if ('IdleDetector' in window) {}</script>`,
		`<script>if (typeof IdleDetector !== 'undefined') {}</script>`,
		`<script>const D = window.IdleDetector; new D()</script>`,
	}
	for _, body := range detector {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictDetector] != 1 {
			t.Errorf("detector shape %q: %v", body, got)
		}
	}
	perm := []string{
		`<script>window.IdleDetector.requestPermission()</script>`,
		`<script>IdleDetector?.requestPermission?.()</script>`,
		`<script>window['IdleDetector']['requestPermission']()</script>`,
	}
	for _, body := range perm {
		got := w22Verdicts(body, w22HTTPS)
		if got[VerdictPermission] != 1 || got[VerdictDetector] != 0 {
			t.Errorf("permission shape %q: %v", body, got)
		}
	}
	start := []string{
		`<script>const d = new IdleDetector(); d.start({threshold:60000})</script>`,
		`<script>const d = new window.IdleDetector(); await d.start()</script>`,
		`<script>(new IdleDetector()).start()</script>`,
	}
	for _, body := range start {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictStart] != 1 {
			t.Errorf("start shape %q: %v", body, got)
		}
	}
}

func TestWave22LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>new foo.IdleDetector()</script>`,
		`<script>new myIdleDetector()</script>`,
		`<script>new IdleDetector2()</script>`,
		`<script>IdleDetector;</script>`,
		`<script>class IdleDetector {}</script>`,
		`<script>const o = {IdleDetector: 1};</script>`,
		`<script>foo.IdleDetector.requestPermission()</script>`,
		`<script>detector.start()</script>`,
		`<script>const d = new Something(); d.start()</script>`,
		"<script>new IdleDetector\uff11()</script>",
		"<script>new Idle\u200dDetector()</script>",
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave22LoopbackAndInsecure(t *testing.T) {
	body := `<script>new IdleDetector()</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w22Verdicts(body, u)
		if got[VerdictDetector] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	for _, u := range []string{"http://app.example.test/x", "http://127.1.2.999/x"} {
		if got := w22Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("insecure %s: %v", u, got)
		}
	}
}

func TestWave22HugeBoundaryAggregation(t *testing.T) {
	huge := `<script>` + strings.Repeat("x();", 40000) + `new IdleDetector()</script>`
	if got := w22Verdicts(huge, w22HTTPS); got[VerdictDetector] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `new IdleDetector()</script>`
	if got := w22Verdicts(beyond, w22HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w22HTTPS, ResponseBody: `<script>new IdleDetector()</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>new IdleDetector()</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>new IdleDetector()</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
