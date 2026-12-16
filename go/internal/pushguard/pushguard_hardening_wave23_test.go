package pushguard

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
		"<script>// reg.pushManager.subscribe({})\n</script>",
		`<script>/* reg.pushManager.subscribe({}) */</script>`,
		`<script>const s = "reg.pushManager.subscribe({})";</script>`,
		"<script>const s = `reg.pushManager.subscribe({})`;</script>",
		`<p>reg.pushManager.subscribe({})</p>`,
		`<script type="application/json">{"x":"reg.pushManager.subscribe({})"}</script>`,
		`<script src="x.js">reg.pushManager.subscribe({})</script>`,
	}
	for _, body := range inert {
		if got := w23Verdicts(body, w23HTTPS); len(got) != 0 {
			t.Errorf("non-executable flagged %q: %v", body, got)
		}
	}
	if got := w23Verdicts("<script>const s = `${reg.pushManager.subscribe({})}`;</script>", w23HTTPS); got[VerdictSubscribe] != 1 {
		t.Errorf("template interpolation: %v", got)
	}
	if got := w23Verdicts(`<button onclick="reg.pushManager.subscribe({})">x</button>`, w23HTTPS); got[VerdictSubscribe] != 1 {
		t.Errorf("inline handler: %v", got)
	}
}

func TestWave23QualifiedAndMissingShapes(t *testing.T) {
	sub := []string{
		`<script>registration.pushManager.subscribe({})</script>`,
		`<script>reg['pushManager']['subscribe']({})</script>`,
		`<script>reg?.pushManager?.subscribe?.({})</script>`,
		`<script>reg /*c*/ . pushManager . subscribe({})</script>`,
		`<script>reg.pushMan\u0061ger.subscribe({})</script>`,
		"<script>reg\u00a0.\u00a0pushManager.subscribe({})</script>",
		`<script>const pm = reg.pushManager; pm.subscribe({})</script>`,
		`<script>const {pushManager} = reg; pushManager.subscribe({})</script>`,
		`<script>const {pushManager: pm} = registration; pm.subscribe({})</script>`,
		`<script>self.registration.pushManager.subscribe({})</script>`,
	}
	for _, body := range sub {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictSubscribe] != 1 {
			t.Errorf("sub shape %q: %v", body, got)
		}
	}
	getsub := []string{
		`<script>const pm = reg.pushManager; pm.getSubscription()</script>`,
	}
	for _, body := range getsub {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictGetSubscription] != 1 {
			t.Errorf("getsub shape %q: %v", body, got)
		}
	}
	perm := []string{
		`<script>reg.pushManager.permissionState({})</script>`,
		`<script>const pm = reg.pushManager; pm.permissionState({})</script>`,
	}
	for _, body := range perm {
		if got := w23Verdicts(body, w23HTTPS); got[VerdictPermissionState] != 1 {
			t.Errorf("perm shape %q: %v", body, got)
		}
	}
}

func TestWave23LookalikesInert(t *testing.T) {
	inert := []string{
		`<script>reg.pushManager2.subscribe({})</script>`,
		`<script>reg.pushManager.subscribe2({})</script>`,
		`<script>reg.pushManager.subscribe</script>`,
		`<script>reg.pushManager</script>`,
		`<script>pm.subscribe({})</script>`,
		`<script>const pm = reg.otherManager; pm.subscribe({})</script>`,
		`<script>foo.permissionState({})</script>`,
		`<script>reg.pushManager.permissionState2({})</script>`,
		"<script>reg\uff0epushManager.subscribe({})</script>",
	}
	for _, body := range inert {
		if got := w23Verdicts(body, w23HTTPS); len(got) != 0 {
			t.Errorf("lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave23LoopbackAndInsecure(t *testing.T) {
	body := `<script>reg.pushManager.subscribe({})</script>`
	quiet := []string{
		"http://localhost./x", "http://app.localhost./x",
		"http://127.0.0.2/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := w23Verdicts(body, u)
		if got[VerdictSubscribe] != 1 || got[VerdictInsecureContext] != 0 {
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
	huge := `<script>` + strings.Repeat("x();", 40000) + `reg.pushManager.subscribe({})</script>`
	if got := w23Verdicts(huge, w23HTTPS); got[VerdictSubscribe] != 1 {
		t.Errorf("huge body: %v", got)
	}
	beyond := `<script>` + strings.Repeat(" ", maxBodyScan) + `reg.pushManager.subscribe({})</script>`
	if got := w23Verdicts(beyond, w23HTTPS); len(got) != 0 {
		t.Errorf("beyond scan cap flagged: %v", got)
	}
	for _, status := range []int{199, 300} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: w23HTTPS, ResponseBody: `<script>reg.pushManager.subscribe({})</script>`}})
		if len(got) != 0 {
			t.Errorf("status %d scanned", status)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get ", Status: 200, URL: "https://app.example.test/a%01b", ResponseBody: `<script>reg.pushManager.subscribe({})</script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 299, URL: "https://app.example.test/ab", ResponseBody: `<script>reg.pushManager.subscribe({})</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" || strings.Contains(got[0].Detail(), "\n") {
		t.Errorf("aggregation/normalisation: %+v", got)
	}
}
