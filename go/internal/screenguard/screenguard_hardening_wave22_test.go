package screenguard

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
		"<script>// el.requestFullscreen()\n</script>",
		`<script>/* document.exitFullscreen() */</script>`,
		`<script>const s = "el.requestFullscreen()";</script>`,
		"<script>const s = `document.exitFullscreen()`;</script>",
		`<script>const r = /requestFullscreen/;</script>`,
		`<p>el.requestFullscreen()</p>`,
		`<script type="application/json">{"x":"el.requestFullscreen()"}</script>`,
		`<script src="x.js">el.requestFullscreen()</script>`,
		`<script>document.addEventListener('fullscreenchange2', f)</script>`,
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w22Verdicts("<script>const s = `${el.requestFullscreen()}`;</script>", w22HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w22Verdicts(`<button onclick="this.requestFullscreen()">x</button>`, w22HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave22QualifiedAndMissingShapes(t *testing.T) {
	req := []string{
		`<script>document.documentElement.requestFullscreen()</script>`,
		`<script>el['requestFullscreen']()</script>`,
		`<script>el.requestFullscreen?.()</script>`,
		`<script>el.webkitRequestFullscreen()</script>`,
		`<script>el.webkitRequestFullScreen()</script>`,
		`<script>el.mozRequestFullScreen()</script>`,
		`<script>el.msRequestFullscreen()</script>`,
		`<script>el.request\u0046ullscreen()</script>`,
	}
	for _, body := range req {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictRequest] != 1 {
			t.Errorf("request shape %q: %v", body, got)
		}
	}
	exit := []string{
		`<script>window.document.exitFullscreen()</script>`,
		`<script>document['exitFullscreen']()</script>`,
		`<script>document.webkitExitFullscreen()</script>`,
		`<script>document.mozCancelFullScreen()</script>`,
		`<script>document.msExitFullscreen()</script>`,
	}
	for _, body := range exit {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictExit] != 1 {
			t.Errorf("exit shape %q: %v", body, got)
		}
	}
	change := []string{
		`<script>document.addEventListener('fullscreenchange', f)</script>`,
		`<script>document.addEventListener('fullscreen' + 'change', f)</script>`,
		`<script>document.onfullscreenchange = f</script>`,
		`<script>document.addEventListener('webkitfullscreenchange', f)</script>`,
	}
	for _, body := range change {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictChangeEvent] != 1 {
			t.Errorf("change shape %q: %v", body, got)
		}
	}
}

func TestWave22LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>requestFullscreen()</script>`,
		`<script>el.requestFullscreen</script>`,
		`<script>el.requestFullscreen2()</script>`,
		`<script>exitFullscreen()</script>`,
		`<script>el.exitFullscreen()</script>`,
		`<script>foo.document.exitFullscreen()</script>`,
		`<script>document.exitFullscreen</script>`,
		`<script>el.addEventListener('fullscreenchange', f)</script>`,
		`<script>document.onfullscreenchange == f</script>`,
		`<script>foo.onfullscreenchange = f</script>`,
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave22LoopbackAndInsecure(t *testing.T) {
	body := `<script>el.requestFullscreen()</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w22Verdicts(body, u)
		if got[VerdictRequest] != 1 || got[VerdictInsecureContext] != 0 {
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
	huge := `<script>` + strings.Repeat("x();", 40000) + `el.requestFullscreen()</script>`
	if got := w22Verdicts(huge, w22HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `el.requestFullscreen()</script>`
	if got := w22Verdicts(beyond, w22HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w22HTTPS, ResponseBody: `<script>el.requestFullscreen()</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>el.requestFullscreen()</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>el.requestFullscreen()</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
