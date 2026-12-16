package geolocationguard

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
		"<script>// navigator.geolocation.getCurrentPosition(f)\n</script>",
		"<script>/* navigator.geolocation.getCurrentPosition(f) */</script>",
		"<script>const s = \"navigator.geolocation.getCurrentPosition(f)\";</script>",
		"<script>const s = `navigator.geolocation.getCurrentPosition(f)`;</script>",
		"<p>navigator.geolocation.getCurrentPosition(f)</p>",
		"<script type=\"application/json\">{\"x\":\"navigator.geolocation.getCurrentPosition(f)\"}</script>",
		"<script src=\"x.js\">navigator.geolocation.getCurrentPosition(f)</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w24Verdicts("<script>const s = `${navigator.geolocation.getCurrentPosition(f)}`;</script>", w24HTTPS); got[VerdictGetPosition] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w24Verdicts("<button onclick=\"navigator.geolocation.getCurrentPosition(f)\">x</button>", w24HTTPS); got[VerdictGetPosition] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave24QualifiedAndMissingShapes(t *testing.T) {
	for _, body := range []string{
		"<script>window.navigator.geolocation.getCurrentPosition(f)</script>",
		"<script>globalThis.navigator['geolocation']['getCurrentPosition'](f)</script>",
		"<script>navigator?.geolocation?.getCurrentPosition?.(f)</script>",
		"<script>navigator /*c*/ . geolocation . getCurrentPosition(f)</script>",
		"<script>navigator\u00a0.\u00a0geolocation.getCurrentPosition(f)</script>",
		"<script>navigator.geoloc\\u0061tion.getCurrentPosition(f)</script>",
		"<script>const geo = navigator.geolocation; geo.getCurrentPosition(f)</script>",
		"<script>const {geolocation} = navigator; geolocation.getCurrentPosition(f)</script>",
		"<script>const {geolocation: geo} = window.navigator; geo.getCurrentPosition(f)</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictGetPosition] != 1 {
			t.Errorf("VerdictGetPosition shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>self.navigator.geolocation.watchPosition(f)</script>",
		"<script>const geo = navigator.geolocation; geo.watchPosition(f)</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictWatchPosition] != 1 {
			t.Errorf("VerdictWatchPosition shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>navigator.geolocation.clearWatch(id)</script>",
		"<script>const geo = navigator.geolocation; geo.clearWatch(id)</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictClearWatch] != 1 {
			t.Errorf("VerdictClearWatch shape %q: %v", body, got)
		}
	}
}

func TestWave24LookalikesInert(t *testing.T) {
	inert := []string{
		"<script>foo.navigator.geolocation.getCurrentPosition(f)</script>",
		"<script>mynavigator.geolocation.getCurrentPosition(f)</script>",
		"<script>navigator.geolocation2.getCurrentPosition(f)</script>",
		"<script>navigator.geolocation.getCurrentPosition2(f)</script>",
		"<script>navigator.geolocation.getCurrentPosition</script>",
		"<script>geo.getCurrentPosition(f)</script>",
		"<script>const geo = foo.geolocation; geo.getCurrentPosition(f)</script>",
		"<script>getCurrentPosition(f)</script>",
		"<script>navigator.geolocation.clearWatch</script>",
		"<script>navigator\uff0egeolocation.getCurrentPosition(f)</script>",
		"<script>navigator.geolocation.getCurrentPosition\u200d(f)</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave24LoopbackAndInsecure(t *testing.T) {
	body := "<script>navigator.geolocation.getCurrentPosition(f)</script>"
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w24Verdicts(body, u)
		if got[VerdictGetPosition] != 1 || got[VerdictInsecureContext] != 0 {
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
	huge := `<script>` + strings.Repeat("x();", 40000) + "navigator.geolocation.getCurrentPosition(f)</script>"
	if got := w24Verdicts(huge, w24HTTPS); got[VerdictGetPosition] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + "navigator.geolocation.getCurrentPosition(f)</script>"
	if got := w24Verdicts(beyond, w24HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w24HTTPS, ResponseBody: "<script>navigator.geolocation.getCurrentPosition(f)</script>"}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: "<script>navigator.geolocation.getCurrentPosition(f)</script>"},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: "<script>navigator.geolocation.getCurrentPosition(f)</script>"},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
