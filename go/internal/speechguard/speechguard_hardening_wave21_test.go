package speechguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 21 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input shapes. Only
// executable code may flag; quoted, commented, prose
// and non-JS-script shapes must stay inert, while
// global-qualified, bracket, optional-chain,
// escape-spelled and unicode-whitespace spellings of
// the real API must still inventory.

func wave21Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave21FalsePositives(t *testing.T) {
	bodies := []string{
		"<script>// new SpeechRecognition()\\n</script>",
		"<script>/* speechSynthesis.speak(u) */</script>",
		"<script>const s=\"new SpeechRecognition()\";</script>",
		"<script>const s=`speechSynthesis.speak(u)`;</script>",
		"<p>new SpeechRecognition() listens</p>",
		"<script type=\"application/json\">{\"x\":\"new SpeechRecognition()\"}</script>",
		"<script src=\"/x.js\">new SpeechRecognition()</script>",
		"<script>const re=/SpeechRecognition\\(/;</script>",
		"<script>new foo.SpeechRecognition()</script>",
		"<script>new foo.webkitSpeechRecognition()</script>",
		"<script>new mySpeechRecognition()</script>",
		"<script>new SpeechRecognition2()</script>",
		"<script>const C=SpeechRecognition;</script>",
		"<script>foo.speechSynthesis.speak(u)</script>",
		"<script>speechSynthesis.speak2(u)</script>",
		"<script>const f=speechSynthesis.speak;</script>",
		"<script>myspeechSynthesis.speak(u)</script>",
		"<script>speechSynthesis.spe\u200dak(u)</script>",
		"<script>new \uff33peechRecognition()</script>",
	}
	for _, body := range bodies {
		if got := wave21Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave21Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave21TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{"<script>new SpeechRecognition()</script>", "speechguard_recognition"},
		{"<script>new webkitSpeechRecognition()</script>", "speechguard_recognition"},
		{"<script>new window.webkitSpeechRecognition()</script>", "speechguard_recognition"},
		{"<script>new globalThis.SpeechRecognition()</script>", "speechguard_recognition"},
		{"<script>new window['SpeechRecognition']()</script>", "speechguard_recognition"},
		{"<script>new SpeechRecognition</script>", "speechguard_recognition"},
		{"<script>new /*c*/ SpeechRecognitio\\u006e()</script>", "speechguard_recognition"},
		{"<script>new\u00a0SpeechRecognition()</script>", "speechguard_recognition"},
		{"<script>speechSynthesis.speak(u)</script>", "speechguard_synthesis"},
		{"<script>window.speechSynthesis.speak(u)</script>", "speechguard_synthesis"},
		{"<script>speechSynthesis['speak'](u)</script>", "speechguard_synthesis"},
		{"<script>speechSynthesis?.speak?.(u)</script>", "speechguard_synthesis"},
		{"<script>speechSynthesi\\u0073.speak(u)</script>", "speechguard_synthesis"},
		{"<button onclick=\"new SpeechRecognition()\">x</button>", "speechguard_recognition"},
		{"<script type=\"module\">speechSynthesis.speak(u)</script>", "speechguard_synthesis"},
		{"new SpeechRecognition()", "speechguard_recognition"},
		{"<script>const s=`${speechSynthesis.speak(u)}`;</script>", "speechguard_synthesis"},
	}
	for _, c := range cases {
		got := wave21Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave21LoopbackAndInsecure(t *testing.T) {
	body := "<script>new SpeechRecognition()</script>"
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
		"http://[::1]/x", "http://[0:0:0:0:0:0:0:1]/x",
		"http://%31%32%37.0.0.1/x",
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

func TestWave21BoundariesHugeUnicode(t *testing.T) {
	body := "<script>new SpeechRecognition()</script>"
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil exchanges: %+v", got)
	}
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("status %d scanned: %+v", status, got)
		}
	}
	for _, status := range []int{200, 201, 204, 299} {
		got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: status, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) == 0 {
			t.Errorf("status %d not scanned", status)
		}
	}
	reps := strings.Repeat(body, 2000)
	total := 0
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", reps)}) {
		total += e.Hits
	}
	if total != 2000 {
		t.Errorf("2000 repetitions counted %d", total)
	}
	past := strings.Repeat("a", maxBodyScan) + body
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", past)}); len(got) != 0 {
		t.Errorf("shape past scan bound flagged: %+v", got)
	}
	atBound := strings.Repeat("a", maxBodyScan-len(body)) + body
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", atBound)}); len(got) == 0 {
		t.Errorf("shape ending at scan bound missed")
	}
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", "\xff\xfe"+body)}); len(got) == 0 {
		t.Errorf("invalid UTF-8 prefix hid shape")
	}
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", "\ufeff"+body)}); len(got) == 0 {
		t.Errorf("BOM hid shape")
	}
}

func TestWave21AggregationNormalisation(t *testing.T) {
	body := "<script>new SpeechRecognition()</script>"
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200, URL: "https://app.example.test/items/123", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 201, URL: "https://app.example.test/items/456", ResponseBody: body},
		{IdentityLabel: "bob\nFAKE", Method: "GET", Status: 200, URL: "https://app.example.test/items/789", ResponseBody: body},
	})
	if len(got) != 1 {
		t.Fatalf("want one aggregated entry: %+v", got)
	}
	e := got[0]
	if e.Hits != 3 || e.Method != "GET" || e.Template != "/items/{id}" {
		t.Errorf("aggregation: %+v", e)
	}
	if len(e.Identities) != 2 || e.Identities[0] != "alice" || strings.Contains(e.Identities[1], "\n") {
		t.Errorf("identities not normalised: %q", e.Identities)
	}
	if strings.Contains(e.Detail(), "\nFAKE") {
		t.Errorf("detail carries injected line: %q", e.Detail())
	}
	got = Analyze([]models.Exchange{ex("https://app.example.test/%0Afake/123", body)})
	for _, e := range got {
		if strings.ContainsAny(e.Template, "\n\r") || strings.Contains(e.Detail(), "\nfake") {
			t.Errorf("template carries control: %q", e.Template)
		}
	}
	a := Analyze([]models.Exchange{
		ex("https://app.example.test/b", body),
		ex("https://app.example.test/a", body),
	})
	b := Analyze([]models.Exchange{
		ex("https://app.example.test/a", body),
		ex("https://app.example.test/b", body),
	})
	if len(a) != len(b) {
		t.Fatalf("reorder changed count: %+v vs %+v", a, b)
	}
	for i := range a {
		if a[i].Template != b[i].Template || a[i].Verdict != b[i].Verdict || a[i].Hits != b[i].Hits {
			t.Errorf("reorder changed output: %+v vs %+v", a, b)
		}
	}
}
