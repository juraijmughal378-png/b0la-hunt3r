package protocolhandlerguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 26 (2026-12-17): adversarial FP/TP,
// boundary, unicode and secret-leak shapes. Only
// executable code may flag; quoted, commented, prose
// and non-JS-script shapes must stay inert, while
// global-qualified, bracket, optional-chain,
// escape-spelled and unicode-whitespace spellings of
// the real API must still inventory. Only a literal safelisted scheme on the real navigator call is loud.

func wave26Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave26FalsePositives(t *testing.T) {
	bodies := []string{
		"<script>// navigator.registerProtocolHandler('web+demo','https://x.test/h')\n</script>",
		"<script>/* navigator.unregisterProtocolHandler('web+demo','https://x.test/h') */</script>",
		"<script>const s=\"navigator.registerProtocolHandler('web+demo','https://x.test/h')\";</script>",
		"<p>navigator.registerProtocolHandler() explained</p>",
		"<script type=\"application/json\">{\"x\":\"navigator.registerProtocolHandler()\"}</script>",
		"<script src=\"/x.js\">navigator.registerProtocolHandler('web+demo','https://x.test/h')</script>",
		"<script>mynavigator.registerProtocolHandler('web+demo','https://x.test/h')</script>",
		"<script>foo.navigator.registerProtocolHandler('web+demo','https://x.test/h')</script>",
		"<script>navigator.registerProtocolHandler2('web+demo','https://x.test/h')</script>",
		"<script>navigator.myregisterProtocolHandler('web+demo','https://x.test/h')</script>",
		"<script>registerProtocolHandler('web+demo','https://x.test/h')</script>",
		"<script>navigator.registerProtocolHandler</script>",
		"<script>navigator.register\u200dProtocolHandler('web+demo','https://x.test/h')</script>",
	}
	for _, body := range bodies {
		if got := wave26Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave26Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave26TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{"<script>navigator.registerProtocolHandler('web+demo','https://x.test/h?u=%s')</script>", "protocolhandlerguard_register"},
		{"<script>window.navigator.registerProtocolHandler('web+demo','https://x.test/h?u=%s')</script>", "protocolhandlerguard_register"},
		{"<script>navigator['registerProtocolHandler']('web+demo','https://x.test/h?u=%s')</script>", "protocolhandlerguard_register"},
		{"<script>navigator?.registerProtocolHandler?.('web+demo','https://x.test/h?u=%s')</script>", "protocolhandlerguard_register"},
		{"<script>navigator.unregisterProtocolHandler('web+demo','https://x.test/h?u=%s')</script>", "protocolhandlerguard_unregister"},
		{"<button onclick=\"navigator.registerProtocolHandler('web+demo','https://x.test/h?u=%s')\">x</button>", "protocolhandlerguard_register"},
		{"navigator.registerProtocolHandler('web+demo','https://x.test/h?u=%s')", "protocolhandlerguard_register"},
	}
	for _, c := range cases {
		got := wave26Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave26LoopbackAndInsecure(t *testing.T) {
	body := "<script>navigator.registerProtocolHandler('web+demo','https://x.test/h?u=%s')</script>"
	loud := []string{
		"http://app.example.test/x", "HTTP://app.example.test/x",
		"http://128.0.0.1/x", "http://0.0.0.0/x",
		"http://localhost.evil.test/x", "http://evil-localhost.test/x",
		"http://127.0.0.1.evil.test/x", "http://[::2]/x",
		"http://127.1.2.999/x",
	}
	for _, u := range loud {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 || !got[0].Loud {
			t.Errorf("want loud for %s: %+v", u, got)
		}
	}
	quiet := []string{
		"https://app.example.test/x", "http://localhost/x",
		"http://localhost./x", "http://sub.localhost/x",
		"http://sub.localhost./x", "http://127.0.0.1/x",
		"http://127.5.6.7/x", "http://127.1/x",
		"http://0x7f000001/x", "http://2130706433/x",
		"http://0177.0.0.1/x", "http://[::1]/x",
		"http://[0:0:0:0:0:0:0:1]/x", "http://%31%32%37.0.0.1/x",
	}
	for _, u := range quiet {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 {
			t.Errorf("want quiet entry for %s", u)
		}
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback/https marked loud for %s: %+v", u, e)
			}
		}
	}
}

// The loud built-in-scheme verdict requires the real
// navigator.registerProtocolHandler with a literal WHATWG
// safelisted scheme: concatenation, escapes, template
// literals and scheme case count; web+ custom schemes,
// non-safelisted schemes browsers refuse, unregistering,
// variable schemes and lookalike receivers do not.
func TestWave26BuiltinScheme(t *testing.T) {
	loud := []string{
		"<script>navigator.registerProtocolHandler('mailto','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('MAILTO','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('mail'+'to','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler(`magnet`,'https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('matrix','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('smsto','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('webcal','https://x.test/h?u=%s')</script>",
		"<script>window.navigator.registerProtocolHandler('tel','https://x.test/h?u=%s')</script>",
		"<script>navigator['registerProtocolHandler']('bitcoin','https://x.test/h?u=%s')</script>",
		"<script>navigator?.registerProtocolHandler?.('geo','https://x.test/h?u=%s')</script>",
	}
	for _, body := range loud {
		got := wave26Verdicts(body, "https://app.example.test/x")
		if got["protocolhandlerguard_builtin_scheme"] == 0 {
			t.Errorf("builtin scheme not loud %q: %v", body, got)
		}
		if got["protocolhandlerguard_register"] == 0 {
			t.Errorf("register shape missing %q: %v", body, got)
		}
	}
	quiet := []string{
		"<script>navigator.registerProtocolHandler('web+demo','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('web+mailto','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('telnet','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('rtsp','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('custom','https://x.test/h?u=%s')</script>",
		"<script>navigator.unregisterProtocolHandler('mailto','https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler(scheme,'https://x.test/h?u=%s')</script>",
		"<script>navigator.registerProtocolHandler('mail'+suffix,'https://x.test/h?u=%s')</script>",
		"<script>foo.registerProtocolHandler('mailto','https://x.test/h?u=%s')</script>",
		"<script>registerProtocolHandler('mailto','https://x.test/h?u=%s')</script>",
		"<script>const s=\"navigator.registerProtocolHandler('mailto','https://x.test/h')\";</script>",
	}
	for _, body := range quiet {
		got := wave26Verdicts(body, "https://app.example.test/x")
		if got["protocolhandlerguard_builtin_scheme"] != 0 {
			t.Errorf("scheme wrongly loud %q: %v", body, got)
		}
	}
	// Scheme and handler URL values never reach the signal.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		"<script>navigator.registerProtocolHandler('mailto','https://x.test/h?key=SECRETKEYVALUE99&u=%s')</script>")})
	for _, e := range got {
		if strings.Contains(e.Detail(), "SECRET") || strings.Contains(e.Detail(), "mailto") {
			t.Errorf("handler values leaked: %s", e.Detail())
		}
	}
}

func TestWave26AggregationSecretsDeterminism(t *testing.T) {
	body := "<script>navigator.registerProtocolHandler('web+demo','https://x.test/h?key=SECRETKEYVALUE99&u=%s')</script>"
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200, URL: "https://app.example.test/items/123?token=SECRETTOKENVALUE1", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 201, URL: "https://app.example.test/items/456", ResponseBody: body},
		{IdentityLabel: "bob\nFAKE", Method: "GET", Status: 200, URL: "https://app.example.test/items/789", ResponseBody: body},
	})
	if len(got) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range got {
		if strings.Contains(e.Detail(), "SECRET") || strings.Contains(e.Template, "SECRET") {
			t.Errorf("secret leaked: %+v / %s", e, e.Detail())
		}
		if strings.Contains(e.Detail(), "\nFAKE") {
			t.Errorf("detail carries injected line: %q", e.Detail())
		}
		if e.Method != "GET" || e.Template != "/items/{id}" {
			t.Errorf("aggregation not normalised: %+v", e)
		}
	}
	// Duplicate hits in one body aggregate on one entry.
	dup := Analyze([]models.Exchange{ex("https://app.example.test/x", body+body)})
	total := 0
	for _, e := range dup {
		total += e.Hits
	}
	single := 0
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		single += e.Hits
	}
	if total != 2*single {
		t.Errorf("duplicate hits: doubled body %d, single %d", total, single)
	}
	// Deterministic under input reordering, sorted output.
	a := Analyze([]models.Exchange{ex("https://app.example.test/b", body), ex("https://app.example.test/a", body)})
	b := Analyze([]models.Exchange{ex("https://app.example.test/a", body), ex("https://app.example.test/b", body)})
	if len(a) != len(b) {
		t.Fatalf("reorder changed count: %+v vs %+v", a, b)
	}
	for i := range a {
		if a[i].Template != b[i].Template || a[i].Verdict != b[i].Verdict || a[i].Hits != b[i].Hits {
			t.Errorf("reorder changed output: %+v vs %+v", a, b)
		}
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil exchanges: %+v", got)
	}
	for _, status := range []int{0, 199, 300, 404, 500} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("status %d scanned: %+v", status, got)
		}
	}
	// A shape past the scan bound is not scanned.
	past := strings.Repeat("a", maxBodyScan) + body
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", past)}); len(got) != 0 {
		t.Errorf("shape past scan bound flagged: %+v", got)
	}
}
