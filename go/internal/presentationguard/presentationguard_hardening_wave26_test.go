package presentationguard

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
// the real API must still inventory. Only a literal non-loopback http receiver is loud.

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
		"<script>// new PresentationRequest(['https://x.test/r'])\n</script>",
		"<script>/* navigator.presentation.defaultRequest */</script>",
		"<script>const s=\"new PresentationRequest()\";</script>",
		"<script>const s=`navigator.presentation.defaultRequest`;</script>",
		"<p>new PresentationRequest() explained</p>",
		"<script type=\"application/json\">{\"x\":\"new PresentationRequest()\"}</script>",
		"<script src=\"/x.js\">new PresentationRequest()</script>",
		"<script>new PresentationRequest2()</script>",
		"<script>new MyPresentationRequest()</script>",
		"<script>new foo.PresentationRequest()</script>",
		"<script>PresentationRequest()</script>",
		"<script>mynavigator.presentation.defaultRequest</script>",
		"<script>foo.navigator.presentation.defaultRequest</script>",
		"<script>navigator.presentation2.defaultRequest</script>",
		"<script>navigator.presentation.defaultRequest2</script>",
		"<script>presentation.defaultRequest</script>",
		"<script>new Presentation\u200dRequest()</script>",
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
		{"<script>new PresentationRequest(['https://x.test/r'])</script>", "presentationguard_request"},
		{"<script>new window.PresentationRequest(['https://x.test/r'])</script>", "presentationguard_request"},
		{"<script>new globalThis['PresentationRequest'](['https://x.test/r'])</script>", "presentationguard_request"},
		{"<script>new Presentation\\u0052equest(['https://x.test/r'])</script>", "presentationguard_request"},
		{"<script>Reflect.construct(PresentationRequest,[['https://x.test/r']])</script>", "presentationguard_request"},
		{"<button onclick=\"new PresentationRequest(['https://x.test/r'])\">x</button>", "presentationguard_request"},
		{"new PresentationRequest(['https://x.test/r'])", "presentationguard_request"},
		{"<script>navigator.presentation.defaultRequest</script>", "presentationguard_default_request"},
		{"<script>window.navigator.presentation.defaultRequest.start()</script>", "presentationguard_default_request"},
		{"<script>navigator['presentation']['defaultRequest']</script>", "presentationguard_default_request"},
		{"<script>navigator?.presentation?.defaultRequest</script>", "presentationguard_default_request"},
		{"<script>const p=navigator.presentation;p.defaultRequest</script>", "presentationguard_default_request"},
		{"<script>const {presentation}=navigator;presentation.defaultRequest</script>", "presentationguard_default_request"},
	}
	for _, c := range cases {
		got := wave26Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave26LoopbackAndInsecure(t *testing.T) {
	body := "<script>new PresentationRequest(['https://x.test/r'])</script>"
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

// The loud http-receiver verdict judges literal receiver
// URLs the way a browser would: any array element, string
// concatenation, template literals, escapes, scheme case
// and tab/newline smuggling count; loopback receivers,
// https receivers, variable receivers and lookalike
// constructors do not.
func TestWave26HTTPReceiver(t *testing.T) {
	loud := []string{
		"<script>new PresentationRequest(['http://cast.example.test/r'])</script>",
		"<script>new PresentationRequest('http://cast.example.test/r')</script>",
		"<script>new PresentationRequest(['https://a.example.test/r','http://b.example.test/r'])</script>",
		"<script>new PresentationRequest(['ht'+'tp://cast.example.test/r'])</script>",
		"<script>new PresentationRequest([`http://cast.example.test/r`])</script>",
		"<script>new PresentationRequest(['HTTP://cast.example.test/r'])</script>",
		"<script>new PresentationRequest(['ht\\ttp://cast.example.test/r'])</script>",
		"<script>new PresentationRequest([' http://cast.example.test/r'])</script>",
		"<script>new PresentationRequest(['http://'+host+'/r'])</script>",
		"<script>new window.PresentationRequest(['http://cast.example.test/r'])</script>",
		"<script>Reflect.construct(PresentationRequest,[['http://cast.example.test/r']])</script>",
		"<script>new PresentationRequest(['http://user:pass@cast.example.test/r'])</script>",
	}
	for _, body := range loud {
		got := wave26Verdicts(body, "https://app.example.test/x")
		if got["presentationguard_http_receiver"] == 0 {
			t.Errorf("http receiver not loud %q: %v", body, got)
		}
	}
	quiet := []string{
		"<script>new PresentationRequest(['https://cast.example.test/r'])</script>",
		"<script>new PresentationRequest(['http://localhost:8000/r'])</script>",
		"<script>new PresentationRequest(['http://127.0.0.1/r'])</script>",
		"<script>new PresentationRequest(['http://[::1]/r'])</script>",
		"<script>new PresentationRequest(['http://localhost'+path])</script>",
		"<script>new PresentationRequest([receiverURL])</script>",
		"<script>new PresentationRequest(['http:'])</script>",
		"<script>new PresentationRequest(['https://a.example.test/http://b.example.test'])</script>",
		"<script>new foo.PresentationRequest(['http://cast.example.test/r'])</script>",
		"<script>const s=\"new PresentationRequest(['http://cast.example.test/r'])\";</script>",
	}
	for _, body := range quiet {
		got := wave26Verdicts(body, "https://app.example.test/x")
		if got["presentationguard_http_receiver"] != 0 {
			t.Errorf("receiver wrongly loud %q: %v", body, got)
		}
	}
	// The receiver URL itself never reaches the signal.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		"<script>new PresentationRequest(['http://cast.example.test/r?key=SECRETKEYVALUE99'])</script>")})
	for _, e := range got {
		if strings.Contains(e.Detail(), "SECRET") || strings.Contains(e.Detail(), "cast.example") {
			t.Errorf("receiver leaked: %s", e.Detail())
		}
	}
}

func TestWave26AggregationSecretsDeterminism(t *testing.T) {
	body := "<script>new PresentationRequest(['https://x.test/r?key=SECRETKEYVALUE99'])</script>"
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
