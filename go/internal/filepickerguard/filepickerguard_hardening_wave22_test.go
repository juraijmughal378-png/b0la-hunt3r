package filepickerguard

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
		"<script>// showSaveFilePicker()\n</script>",
		`<script>/* h.createWritable() */</script>`,
		`<script>const s = "showOpenFilePicker()";</script>`,
		"<script>const s = `showDirectoryPicker()`;</script>",
		`<script>const r = /showSaveFilePicker/;</script>`,
		`<p>showSaveFilePicker()</p>`,
		`<script type="application/json">{"x":"showSaveFilePicker()"}</script>`,
		`<script src="x.js">showSaveFilePicker()</script>`,
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w22Verdicts("<script>const s = `${showSaveFilePicker()}`;</script>", w22HTTPS); got[VerdictSavePicker] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w22Verdicts(`<button onclick="showOpenFilePicker()">x</button>`, w22HTTPS); got[VerdictOpenPicker] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave22QualifiedAndMissingShapes(t *testing.T) {
	save := []string{
		`<script>window.showSaveFilePicker()</script>`,
		`<script>globalThis['showSaveFilePicker']()</script>`,
		`<script>window.showSaveFilePicker?.()</script>`,
		`<script>showSave\u0046ilePicker()</script>`,
		"<script>showSaveFilePicker\u00a0()</script>",
		`<script>if ('showSaveFilePicker' in window) {}</script>`,
		`<script>if ('show' + 'SaveFilePicker' in globalThis) {}</script>`,
	}
	for _, body := range save {
		if got := w22Verdicts(body, w22HTTPS); got[VerdictSavePicker] != 1 {
			t.Errorf("save shape %q: %v", body, got)
		}
	}
	if got := w22Verdicts(`<script>self.showDirectoryPicker()</script>`, w22HTTPS); got[VerdictDirectoryPicker] != 1 {
		t.Errorf("directory qualified: %v", got)
	}
	if got := w22Verdicts(`<script>(await showSaveFilePicker()).createWritable()</script>`, w22HTTPS); got[VerdictCreateWritable] != 1 || got[VerdictSavePicker] != 1 {
		t.Errorf("chained createWritable: %v", got)
	}
	if got := w22Verdicts(`<script>item.getAsFileSystemHandle()</script>`, w22HTTPS); got[VerdictFileSystemHandle] != 1 {
		t.Errorf("getAsFileSystemHandle: %v", got)
	}
}

func TestWave22LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>foo.showSaveFilePicker()</script>`,
		`<script>myshowSaveFilePicker()</script>`,
		`<script>showSaveFilePicker2()</script>`,
		`<script>showSaveFilePicker</script>`,
		`<script>window.showSaveFilePicker</script>`,
		`<script>createWritable()</script>`,
		`<script>h.createWritable2()</script>`,
		`<script>h.createWritable</script>`,
		`<script>item.getAsFileSystemHandle2()</script>`,
		`<script>if ('showSaveFilePicker2' in window) {}</script>`,
	}
	for _, body := range inert {
		if got := w22Verdicts(body, w22HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave22LoopbackAndInsecure(t *testing.T) {
	body := `<script>showSaveFilePicker()</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w22Verdicts(body, u)
		if got[VerdictSavePicker] != 1 || got[VerdictInsecureContext] != 0 {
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
	huge := `<script>` + strings.Repeat("x();", 40000) + `showSaveFilePicker()</script>`
	if got := w22Verdicts(huge, w22HTTPS); got[VerdictSavePicker] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `showSaveFilePicker()</script>`
	if got := w22Verdicts(beyond, w22HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w22HTTPS, ResponseBody: `<script>showSaveFilePicker()</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>showSaveFilePicker()</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>showSaveFilePicker()</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
