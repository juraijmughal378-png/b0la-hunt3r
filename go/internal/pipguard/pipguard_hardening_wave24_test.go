package pipguard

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
		"<script>// v.requestPictureInPicture()\n</script>",
		"<script>/* v.requestPictureInPicture() */</script>",
		"<script>const s = \"v.requestPictureInPicture()\";</script>",
		"<script>const s = `v.requestPictureInPicture()`;</script>",
		"<p>v.requestPictureInPicture()</p>",
		"<script type=\"application/json\">{\"x\":\"v.requestPictureInPicture()\"}</script>",
		"<script src=\"x.js\">v.requestPictureInPicture()</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w24Verdicts("<script>const s = `${v.requestPictureInPicture()}`;</script>", w24HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w24Verdicts("<button onclick=\"v.requestPictureInPicture()\">x</button>", w24HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave24QualifiedAndMissingShapes(t *testing.T) {
	for _, body := range []string{
		"<script>v.requestPictureInPicture()</script>",
		"<script>video?.requestPictureInPicture?.()</script>",
		"<script>v['requestPictureInPicture']()</script>",
		"<script>document.querySelector('video').requestPictureInPicture()</script>",
		"<script>v\u00a0.\u00a0requestPictureInPicture()</script>",
		"<script>v.requestPictureInPictur\\u0065()</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictRequest] != 1 {
			t.Errorf("VerdictRequest shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>document.exitPictureInPicture()</script>",
		"<script>window.document.exitPictureInPicture()</script>",
		"<script>document['exitPictureInPicture']()</script>",
		"<script>self.document?.exitPictureInPicture?.()</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictExit] != 1 {
			t.Errorf("VerdictExit shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>v.addEventListener('enterpictureinpicture', f)</script>",
		"<script>v.addEventListener('leave'+'pictureinpicture', f)</script>",
		"<script>v.onenterpictureinpicture = f</script>",
		"<script>video.onleavepictureinpicture = f</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictChangeEvent] != 1 {
			t.Errorf("VerdictChangeEvent shape %q: %v", body, got)
		}
	}
}

func TestWave24LookalikesInert(t *testing.T) {
	inert := []string{
		"<script>requestPictureInPicture()</script>",
		"<script>v.requestPictureInPicture2()</script>",
		"<script>v.requestPictureInPicture</script>",
		"<script>exitPictureInPicture()</script>",
		"<script>v.exitPictureInPicture()</script>",
		"<script>foo.document.exitPictureInPicture()</script>",
		"<script>document.exitPictureInPicture2()</script>",
		"<script>addEventListener('enterpictureinpicture', f)</script>",
		"<script>v.addEventListener('enterpictureinpicture'+x, f)</script>",
		"<script>v.onenterpictureinpicture == f</script>",
		"<script>v\uff0erequestPictureInPicture()</script>",
		"<script>v.requestPictureInPicture\u200d()</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave24LoopbackAndInsecure(t *testing.T) {
	body := "<script>v.requestPictureInPicture()</script>"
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
	huge := `<script>` + strings.Repeat("x();", 40000) + "v.requestPictureInPicture()</script>"
	if got := w24Verdicts(huge, w24HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + "v.requestPictureInPicture()</script>"
	if got := w24Verdicts(beyond, w24HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w24HTTPS, ResponseBody: "<script>v.requestPictureInPicture()</script>"}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: "<script>v.requestPictureInPicture()</script>"},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: "<script>v.requestPictureInPicture()</script>"},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
