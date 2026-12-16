package midiguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w23Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w23HTTPS = "https://app.example.test/x"

func TestWave23NonExecutableInert(t *testing.T) {
	inert := []string{
		"<script>// navigator.requestMIDIAccess()\n</script>",
		`<script>/* navigator.requestMIDIAccess() */</script>`,
		`<script>const s = "navigator.requestMIDIAccess()";</script>`,
		"<script>const s = `navigator.requestMIDIAccess()`;</script>",
		`<p>navigator.requestMIDIAccess()</p>`,
		`<script type="application/json">{"x":"navigator.requestMIDIAccess()"}</script>`,
		`<script src="x.js">navigator.requestMIDIAccess()</script>`,
	}
	for _, body := range inert {
		if got := w23Verdicts(body, w23HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w23Verdicts("<script>const s = `${navigator.requestMIDIAccess()}`;</script>", w23HTTPS); got[VerdictRequestAccess] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w23Verdicts(`<button onclick="navigator.requestMIDIAccess()">x</button>`, w23HTTPS); got[VerdictRequestAccess] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave23QualifiedAndMissingShapes(t *testing.T) {
	req := []string{
		`<script>window.navigator.requestMIDIAccess()</script>`,
		`<script>globalThis.navigator['requestMIDIAccess']()</script>`,
		`<script>navigator?.requestMIDIAccess?.()</script>`,
		`<script>navigator /*c*/ . requestMIDIAccess()</script>`,
		`<script>navigator.requestMIDI\u0041ccess()</script>`,
		"<script>navigator\u00a0.\u00a0requestMIDIAccess()</script>",
		`<script>'requestMIDIAccess' in navigator</script>`,
	}
	for _, body := range req {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictRequestAccess] != 1 {
			t.Errorf("req shape %q: %v", body, got)
		}
	}
	sysex := []string{
		`<script>navigator.requestMIDIAccess({sysex:true})</script>`,
		`<script>navigator.requestMIDIAccess({ 'sysex' : true })</script>`,
		`<script>navigator.requestMIDIAccess({s\u0079sex:true})</script>`,
		`<script>navigator.requestMIDIAccess({sysex:!0})</script>`,
	}
	for _, body := range sysex {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictSysex] != 1 {
			t.Errorf("sysex shape %q: %v", body, got)
		}
	}
	state := []string{
		`<script>const midi = await navigator.requestMIDIAccess(); midi.onstatechange = f</script>`,
		`<script>const midi = await navigator.requestMIDIAccess(); midi.addEventListener('statechange', f)</script>`,
	}
	for _, body := range state {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictStateChange] != 1 {
			t.Errorf("state shape %q: %v", body, got)
		}
	}
	// sysex only counts inside the request call, and
	// only when actually true.
	for _, body := range []string{
		`<script>navigator.requestMIDIAccess({sysex:false})</script>`,
		`<script>navigator.requestMIDIAccess({sysex2:true})</script>`,
	} {
		got := w23Verdicts(body, w23HTTPS)
		if got[VerdictSysex] != 0 || got[VerdictRequestAccess] != 1 {
			t.Errorf("sysex-negative %q: %v", body, got)
		}
	}
}

func TestWave23LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>foo.navigator.requestMIDIAccess()</script>`,
		`<script>mynavigator.requestMIDIAccess()</script>`,
		`<script>navigator.requestMIDIAccess2()</script>`,
		`<script>navigator.requestMIDIAccess</script>`,
		`<script>const o = {sysex:true};</script>`,
		`<script>foo({sysex:true})</script>`,
		`<script>midi.onstatechange = f</script>`,
		`<script>el.addEventListener('statechange', f)</script>`,
		"<script>navigator\uff0erequestMIDIAccess()</script>",
	}
	for _, body := range inert {
		if got := w23Verdicts(body, w23HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave23LoopbackAndInsecure(t *testing.T) {
	body := `<script>navigator.requestMIDIAccess()</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w23Verdicts(body, u)
		if got[VerdictRequestAccess] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	for _, u := range []string{"http://app.example.test/x", "http://127.1.2.999/x"} {
		if got := w23Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("insecure %s: %v", u, got)
		}
	}
}

func TestWave23HugeBoundaryAggregation(t *testing.T) {
	huge := `<script>` + strings.Repeat("x();", 40000) + `navigator.requestMIDIAccess()</script>`
	if got := w23Verdicts(huge, w23HTTPS); got[VerdictRequestAccess] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `navigator.requestMIDIAccess()</script>`
	if got := w23Verdicts(beyond, w23HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w23HTTPS, ResponseBody: `<script>navigator.requestMIDIAccess()</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>navigator.requestMIDIAccess()</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>navigator.requestMIDIAccess()</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
