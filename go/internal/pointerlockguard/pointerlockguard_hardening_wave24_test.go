package pointerlockguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w24Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w24HTTPS = "https://app.example.test/x"

func TestWave24NonExecutableInert(t *testing.T) {
	inert := []string{
		"<script>// el.requestPointerLock()\n</script>",
		"<script>/* el.requestPointerLock() */</script>",
		"<script>const s = \"el.requestPointerLock()\";</script>",
		"<script>const s = `el.requestPointerLock()`;</script>",
		"<p>el.requestPointerLock()</p>",
		"<script type=\"application/json\">{\"x\":\"el.requestPointerLock()\"}</script>",
		"<script src=\"x.js\">el.requestPointerLock()</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w24Verdicts("<script>const s = `${el.requestPointerLock()}`;</script>", w24HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w24Verdicts("<button onclick=\"el.requestPointerLock()\">x</button>", w24HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave24QualifiedAndMissingShapes(t *testing.T) {
	for _, body := range []string{
		"<script>el.requestPointerLock({unadjustedMovement: true})</script>",
		"<script>canvas?.requestPointerLock?.()</script>",
		"<script>el['requestPointerLock']()</script>",
		"<script>el.webkitRequestPointerLock()</script>",
		"<script>el.mozRequestPointerLock()</script>",
		"<script>el.requestPointerL\\u006fck()</script>",
		"<script>document.body.requestPointerLock()</script>",
		"<script>el\u00a0.\u00a0requestPointerLock()</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictRequest] != 1 {
			t.Errorf("VerdictRequest shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>document.exitPointerLock()</script>",
		"<script>window.document.exitPointerLock()</script>",
		"<script>document['exitPointerLock']()</script>",
		"<script>document.webkitExitPointerLock()</script>",
		"<script>document.mozExitPointerLock()</script>",
		"<script>self.document?.exitPointerLock?.()</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictExit] != 1 {
			t.Errorf("VerdictExit shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>document.addEventListener('pointerlockchange', f)</script>",
		"<script>document.addEventListener('pointerlock'+'error', f)</script>",
		"<script>document.onpointerlockchange = f</script>",
		"<script>window.document.onpointerlockerror = f</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictChangeEvent] != 1 {
			t.Errorf("VerdictChangeEvent shape %q: %v", body, got)
		}
	}
}

func TestWave24LookalikesInert(t *testing.T) {
	inert := []string{
		"<script>requestPointerLock()</script>",
		"<script>el.requestPointerLock2()</script>",
		"<script>el.requestPointerLock</script>",
		"<script>exitPointerLock()</script>",
		"<script>el.exitPointerLock()</script>",
		"<script>foo.document.exitPointerLock()</script>",
		"<script>document.exitPointerLock2()</script>",
		"<script>el.addEventListener('pointerlockchange', f)</script>",
		"<script>document.addEventListener('pointerlockchange'+x, f)</script>",
		"<script>document.onpointerlockchange == f</script>",
		"<script>el\uff0erequestPointerLock()</script>",
		"<script>el.requestPointerLock\u200d()</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave24LoopbackAndInsecure(t *testing.T) {
	body := "<script>el.requestPointerLock()</script>"
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w24Verdicts(body, u)
		if got[VerdictRequest] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	for _, u := range []string{"http://app.example.test/x", "http://127.1.2.999/x"} {
		if got := w24Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("insecure %s: %v", u, got)
		}
	}
}

func TestWave24HugeBoundaryAggregation(t *testing.T) {
	huge := `<script>` + strings.Repeat("x();", 40000) + "el.requestPointerLock()</script>"
	if got := w24Verdicts(huge, w24HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + "el.requestPointerLock()</script>"
	if got := w24Verdicts(beyond, w24HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w24HTTPS, ResponseBody: "<script>el.requestPointerLock()</script>"}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: "<script>el.requestPointerLock()</script>"},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: "<script>el.requestPointerLock()</script>"},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
