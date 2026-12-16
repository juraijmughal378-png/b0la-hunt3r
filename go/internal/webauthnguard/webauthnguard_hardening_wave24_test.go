package webauthnguard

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
		"<script>// navigator.credentials.create({publicKey:{}})\n</script>",
		"<script>/* navigator.credentials.create({publicKey:{}}) */</script>",
		"<script>const s = \"navigator.credentials.create({publicKey:{}})\";</script>",
		"<script>const s = `navigator.credentials.create({publicKey:{}})`;</script>",
		"<p>navigator.credentials.create({publicKey:{}})</p>",
		"<script type=\"application/json\">{\"x\":\"navigator.credentials.create({publicKey:{}})\"}</script>",
		"<script src=\"x.js\">navigator.credentials.create({publicKey:{}})</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w24Verdicts("<script>const s = `${navigator.credentials.create({publicKey:{}})}`;</script>", w24HTTPS); got[VerdictCreate] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w24Verdicts("<button onclick=\"navigator.credentials.create({publicKey:{}})\">x</button>", w24HTTPS); got[VerdictCreate] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave24QualifiedAndMissingShapes(t *testing.T) {
	for _, body := range []string{
		"<script>window.navigator.credentials.create({publicKey:{}})</script>",
		"<script>globalThis.navigator['credentials']['create']({publicKey:{}})</script>",
		"<script>navigator?.credentials?.create?.({publicKey:{}})</script>",
		"<script>navigator /*c*/ . credentials . create({publicKey:{}})</script>",
		"<script>navigator\u00a0.\u00a0credentials.create({publicKey:{}})</script>",
		"<script>navigator.credenti\\u0061ls.create({publicKey:{}})</script>",
		"<script>const creds = navigator.credentials; creds.create({publicKey:{}})</script>",
		"<script>const {credentials} = navigator; credentials.create({publicKey:{}})</script>",
		"<script>const {credentials: creds} = window.navigator; creds.create({publicKey:{}})</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictCreate] != 1 {
			t.Errorf("VerdictCreate shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()</script>",
		"<script>window.PublicKeyCredential.isConditionalMediationAvailable()</script>",
		"<script>'PublicKeyCredential' in window</script>",
		"<script>typeof PublicKeyCredential</script>",
		"<script>x instanceof PublicKeyCredential</script>",
		"<script>globalThis.PublicKeyCredential</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictPublicKeyCredential] != 1 {
			t.Errorf("VerdictPublicKeyCredential shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		"<script>PublicKeyCredential.getClientCapabilities()</script>",
		"<script>window.PublicKeyCredential.getClientCapabilities()</script>",
	} {
		if got := w24Verdicts(body, w24HTTPS); got[VerdictGetClientCapabilities] != 1 {
			t.Errorf("VerdictGetClientCapabilities shape %q: %v", body, got)
		}
	}
}

func TestWave24LookalikesInert(t *testing.T) {
	inert := []string{
		"<script>foo.navigator.credentials.create({publicKey:{}})</script>",
		"<script>mynavigator.credentials.create({publicKey:{}})</script>",
		"<script>navigator.credentials2.create({publicKey:{}})</script>",
		"<script>navigator.credentials.create2({publicKey:{}})</script>",
		"<script>navigator.credentials.create</script>",
		"<script>creds.create({publicKey:{}})</script>",
		"<script>const creds = foo.credentials; creds.create({publicKey:{}})</script>",
		"<script>class PublicKeyCredential {}</script>",
		"<script>const o = {PublicKeyCredential: 1}</script>",
		"<script>PublicKeyCredential</script>",
		"<script>foo.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()</script>",
		"<script>PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable2()</script>",
		"<script>navigator\uff0ecredentials.create({publicKey:{}})</script>",
		"<script>navigator.credentials.create\u200d({publicKey:{}})</script>",
	}
	for _, body := range inert {
		if got := w24Verdicts(body, w24HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave24LoopbackAndInsecure(t *testing.T) {
	body := "<script>navigator.credentials.create({publicKey:{}})</script>"
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w24Verdicts(body, u)
		if got[VerdictCreate] != 1 || got[VerdictInsecureContext] != 0 {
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
	huge := `<script>` + strings.Repeat("x();", 40000) + "navigator.credentials.create({publicKey:{}})</script>"
	if got := w24Verdicts(huge, w24HTTPS); got[VerdictCreate] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + "navigator.credentials.create({publicKey:{}})</script>"
	if got := w24Verdicts(beyond, w24HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w24HTTPS, ResponseBody: "<script>navigator.credentials.create({publicKey:{}})</script>"}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: "<script>navigator.credentials.create({publicKey:{}})</script>"},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: "<script>navigator.credentials.create({publicKey:{}})</script>"},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
