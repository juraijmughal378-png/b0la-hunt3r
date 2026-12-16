package webnnguard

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
		"<script>// navigator.ml.createContext()\n</script>",
		`<script>/* navigator.ml.createContext() */</script>`,
		`<script>const s = "navigator.ml.createContext()";</script>`,
		"<script>const s = `navigator.ml.createContext()`;</script>",
		`<p>navigator.ml.createContext()</p>`,
		`<script type="application/json">{"x":"navigator.ml.createContext()"}</script>`,
		`<script src="x.js">navigator.ml.createContext()</script>`,
	}
	for _, body := range inert {
		if got := w23Verdicts(body, w23HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w23Verdicts("<script>const s = `${navigator.ml.createContext()}`;</script>", w23HTTPS); got[VerdictCreateContext] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w23Verdicts(`<button onclick="navigator.ml.createContext()">x</button>`, w23HTTPS); got[VerdictCreateContext] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave23QualifiedAndMissingShapes(t *testing.T) {
	ctx := []string{
		`<script>window.navigator.ml.createContext()</script>`,
		`<script>globalThis.navigator['ml']['createContext']()</script>`,
		`<script>navigator?.ml?.createContext?.()</script>`,
		`<script>navigator /*c*/ . ml . createContext()</script>`,
		`<script>navigator.ml.createCon\u0074ext()</script>`,
		`<script>const ml = navigator.ml; ml.createContext()</script>`,
		`<script>const {ml} = navigator; ml.createContext()</script>`,
		`<script>const {ml: m} = window.navigator; m.createContext()</script>`,
	}
	for _, body := range ctx {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictCreateContext] != 1 {
			t.Errorf("ctx shape %q: %v", body, got)
		}
	}
	builder := []string{
		`<script>new MLGraphBuilder(ctx)</script>`,
		`<script>new window.MLGraphBuilder(ctx)</script>`,
		`<script>new globalThis['MLGraphBuilder'](ctx)</script>`,
		`<script>Reflect.construct(MLGraphBuilder, [ctx])</script>`,
		`<script>'MLGraphBuilder' in window</script>`,
		`<script>typeof MLGraphBuilder !== 'undefined'</script>`,
	}
	for _, body := range builder {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictGraphBuilder] != 1 {
			t.Errorf("builder shape %q: %v", body, got)
		}
	}
	tensor := []string{
		`<script>const ctx = await navigator.ml.createContext(); ctx.createTensor({})</script>`,
	}
	for _, body := range tensor {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictCreateTensor] != 1 {
			t.Errorf("tensor shape %q: %v", body, got)
		}
	}
}

func TestWave23LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>foo.navigator.ml.createContext()</script>`,
		`<script>mynavigator.ml.createContext()</script>`,
		`<script>navigator.ml2.createContext()</script>`,
		`<script>navigator.ml.createContext2()</script>`,
		`<script>navigator.ml.createContext</script>`,
		`<script>ml.createContext()</script>`,
		`<script>const ml = foo.ml; ml.createContext()</script>`,
		`<script>MLGraphBuilder</script>`,
		`<script>class MLGraphBuilder {}</script>`,
		`<script>const o = {MLGraphBuilder: 1};</script>`,
		`<script>new foo.MLGraphBuilder(ctx)</script>`,
		`<script>new MLGraphBuilder2(ctx)</script>`,
		`<script>ctx.createTensor({})</script>`,
		"<script>navigator\uff0eml.createContext()</script>",
	}
	for _, body := range inert {
		if got := w23Verdicts(body, w23HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave23LoopbackAndInsecure(t *testing.T) {
	body := `<script>navigator.ml.createContext()</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w23Verdicts(body, u)
		if got[VerdictCreateContext] != 1 || got[VerdictInsecureContext] != 0 {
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
	huge := `<script>` + strings.Repeat("x();", 40000) + `navigator.ml.createContext()</script>`
	if got := w23Verdicts(huge, w23HTTPS); got[VerdictCreateContext] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `navigator.ml.createContext()</script>`
	if got := w23Verdicts(beyond, w23HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w23HTTPS, ResponseBody: `<script>navigator.ml.createContext()</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>navigator.ml.createContext()</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>navigator.ml.createContext()</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
