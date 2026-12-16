package mediarecorderguard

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
		"<script>// new MediaRecorder(stream)\n</script>",
		`<script>/* new MediaRecorder(stream) */</script>`,
		`<script>const s = "new MediaRecorder(stream)";</script>`,
		"<script>const s = `new MediaRecorder(stream)`;</script>",
		`<p>new MediaRecorder(stream)</p>`,
		`<script type="application/json">{"x":"new MediaRecorder(stream)"}</script>`,
		`<script src="x.js">new MediaRecorder(stream)</script>`,
	}
	for _, body := range inert {
		if got := w23Verdicts(body, w23HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w23Verdicts("<script>const s = `${new MediaRecorder(stream)}`;</script>", w23HTTPS); got[VerdictRecorder] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w23Verdicts(`<button onclick="new MediaRecorder(stream)">x</button>`, w23HTTPS); got[VerdictRecorder] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave23QualifiedAndMissingShapes(t *testing.T) {
	rec := []string{
		`<script>new window.MediaRecorder(stream)</script>`,
		`<script>new globalThis['MediaRecorder'](stream)</script>`,
		`<script>new (window.MediaRecorder)(stream)</script>`,
		`<script>new MediaRecorder</script>`,
		`<script>Reflect.construct(MediaRecorder, [stream])</script>`,
		`<script>new MediaRec\u006frder(stream)</script>`,
		"<script>new\u00a0MediaRecorder(stream)</script>",
		`<script>const MR = window.MediaRecorder; new MR(stream)</script>`,
		`<script>'MediaRecorder' in window</script>`,
		`<script>typeof MediaRecorder !== 'undefined'</script>`,
	}
	for _, body := range rec {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictRecorder] != 1 {
			t.Errorf("rec shape %q: %v", body, got)
		}
	}
	supported := []string{
		`<script>MediaRecorder.isTypeSupported('audio/webm')</script>`,
		`<script>window.MediaRecorder.isTypeSupported('audio/webm')</script>`,
	}
	for _, body := range supported {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictIsTypeSupported] != 1 {
			t.Errorf("supported shape %q: %v", body, got)
		}
	}
}

func TestWave23LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>new foo.MediaRecorder(stream)</script>`,
		`<script>new MyMediaRecorder(stream)</script>`,
		`<script>new MediaRecorder2(stream)</script>`,
		`<script>MediaRecorder(stream)</script>`,
		`<script>MediaRecorder</script>`,
		`<script>class MediaRecorder {}</script>`,
		`<script>const o = {MediaRecorder: 1};</script>`,
		`<script>foo.isTypeSupported('audio/webm')</script>`,
		`<script>MediaRecorder.isTypeSupported2('x')</script>`,
		"<script>new MediaRecorder\u200d(stream)</script>",
	}
	for _, body := range inert {
		if got := w23Verdicts(body, w23HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave23LoopbackAndInsecure(t *testing.T) {
	body := `<script>new MediaRecorder(stream)</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w23Verdicts(body, u)
		if got[VerdictRecorder] != 1 || got[VerdictInsecureContext] != 0 {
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
	huge := `<script>` + strings.Repeat("x();", 40000) + `new MediaRecorder(stream)</script>`
	if got := w23Verdicts(huge, w23HTTPS); got[VerdictRecorder] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `new MediaRecorder(stream)</script>`
	if got := w23Verdicts(beyond, w23HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w23HTTPS, ResponseBody: `<script>new MediaRecorder(stream)</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>new MediaRecorder(stream)</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>new MediaRecorder(stream)</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
