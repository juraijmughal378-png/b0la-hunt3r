package wakelockguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w25Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w25HTTPS = "https://app.example.test/x"
const w25Call = "navigator.wakeLock.request('screen')"

func TestWave25NonExecutableInert(t *testing.T) {
	inert := []string{
		"<script>// " + w25Call + "\n</script>",
		"<script>/* " + w25Call + " */</script>",
		"<script>const s = \"" + w25Call + "\";</script>",
		"<script>const s = `" + w25Call + "`;</script>",
		"<p>" + w25Call + "</p>",
		"<script type=\"application/json\">{\"x\":\"" + w25Call + "\"}</script>",
		"<script src=\"x.js\">" + w25Call + "</script>",
	}
	for _, body := range inert {
		if got := w25Verdicts(body, w25HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w25Verdicts("<script>const s = `${"+w25Call+"}`;</script>", w25HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w25Verdicts("<button onclick=\""+w25Call+"\">x</button>", w25HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave25QualifiedShapes(t *testing.T) {
	for _, code := range []string{"window.navigator.wakeLock.request('screen')",
		"navigator['wakeLock'].request('screen')",
		"navigator?.wakeLock?.request?.('screen')",
		"navigator /*c*/ . wakeLock . request('screen')",
		"navigator . wakeLock.request('screen')",
		"navigator.wake\\u004cock.request('screen')",
		"'wakeLock' in navigator",
		"'request' in navigator.wakeLock"} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[VerdictRequest] != 1 {
			t.Errorf("VerdictRequest shape %q: %v", code, got)
		}
	}
	for _, code := range []string{"typeof WakeLockSentinel",
		"window.WakeLockSentinel",
		"'WakeLockSentinel' in window",
		"x instanceof WakeLockSentinel",
		"typeof window['WakeLockSentinel']"} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[VerdictSentinel] != 1 {
			t.Errorf("VerdictSentinel shape %q: %v", code, got)
		}
	}
}

func TestWave25LookalikesInert(t *testing.T) {
	for _, code := range []string{"foo.navigator.wakeLock.request('screen')",
		"mynavigator.wakeLock.request('screen')",
		"navigator.wakeLock.request2('screen')",
		"navigator.wakeLock",
		"wakeLock.request('screen')",
		"class WakeLockSentinel {}",
		"const o={WakeLockSentinel:1}",
		"WakeLockSentinel",
		"foo.WakeLockSentinel",
		"navigator.WakeLock.request('screen')",
		"'wakeLock' in foo"} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", code, got)
		}
	}
}

func TestWave25LoopbackAndInsecure(t *testing.T) {
	body := "<script>" + w25Call + "</script>"
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w25Verdicts(body, u)
		if got[VerdictRequest] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("loopback %s: %v", u, got)
		}
	}
	for _, u := range []string{"http://app.example.test/x", "http://127.1.2.999/x", "http://localhost.evil.test/x"} {
		if got := w25Verdicts(body, u); got[VerdictInsecureContext] != 1 {
			t.Errorf("insecure %s: %v", u, got)
		}
	}
}

func TestWave25SecretAggregationDeterminism(t *testing.T) {
	const secret = "s3cr3t-value-9f8e7d6c"
	body := "<script>" + w25Call + ";/*" + secret + "*/</script>"
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200,
			URL:          "https://user:" + secret + "@app.example.test/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigpart123?token=" + secret + "#" + secret,
			ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 299,
			URL:          "https://app.example.test/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigpart123",
			ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Template, secret) || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/secret: %+v", got)
	}
	// Determinism: reversed input, same rendered output.
	rev := Analyze([]models.Exchange{
		ex("http://app.example.test/b", body), ex(w25HTTPS, body),
	})
	fwd := Analyze([]models.Exchange{
		ex(w25HTTPS, body), ex("http://app.example.test/b", body),
	})
	if fmt.Sprintf("%+v", rev) != fmt.Sprintf("%+v", fwd) || len(fwd) != 2 || !fwd[0].Loud {
		t.Errorf("determinism: %v vs %v", fwd, rev)
	}
	// Empty/malformed/boundary inputs stay quiet.
	for _, exg := range []models.Exchange{
		{}, {IdentityLabel: "a", Method: "GET", Status: 200, URL: "", ResponseBody: body},
		{IdentityLabel: "a", Method: "GET", Status: 199, URL: w25HTTPS, ResponseBody: body},
		{IdentityLabel: "a", Method: "GET", Status: 300, URL: w25HTTPS, ResponseBody: body},
		{IdentityLabel: "a", Method: "GET", Status: 200, URL: w25HTTPS, ResponseBody: ""},
	} {
		if got := Analyze([]models.Exchange{exg}); len(got) != 0 {
			t.Errorf("boundary flagged %+v: %v", exg, got)
		}
	}
	beyond := "<script>" + strings.Repeat(" ", maxBodyScan) + w25Call + "</script>"
	if got := w25Verdicts(beyond, w25HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
}
