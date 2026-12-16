package nfcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 18 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input shapes. Only
// executable code may flag; quoted, commented, prose
// and non-JS-script shapes must stay inert, while
// global-qualified, bracket, optional-chain,
// escape-spelled and unicode-whitespace spellings of
// the real API must still inventory.

func wave18Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave18FalsePositives(t *testing.T) {
	bodies := []string{
		"<script>// new NDEFReader()\n</script>",
		"<script>/* ndef.scan() */</script>",
		"<script>const s=\"new NDEFReader()\";</script>",
		"<script>const s=`ndef.write(x)`;</script>",
		"<p>new NDEFReader() then ndef.scan()</p>",
		"<script type=\"application/json\">{\"x\":\"new NDEFReader()\"}</script>",
		"<script src=\"/x.js\">new NDEFReader()</script>",
		"<script>const re=/new NDEFReader()/;</script>",
		"<script>new NDEFReader2()</script>",
		"<script>new MyNDEFReader()</script>",
		"<script>new foo.NDEFReader()</script>",
		"<script>r.scan(); scanner.scan(); document.scan();</script>",
		"<script>foo.write(x); stream.write(x);</script>",
		"<script>ＮＤＥＦReader; new ＮＤＥＦReader()</script>",
		"<script>NDEFReader()</script>",
	}
	for _, body := range bodies {
		if got := wave18Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave18Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave18TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{"<script>new NDEFReader()</script>", "nfcguard_reader"},
		{"<script>new window.NDEFReader()</script>", "nfcguard_reader"},
		{"<script>new globalThis['NDEFReader']()</script>", "nfcguard_reader"},
		{"<script>const r=new NDEFReader;</script>", "nfcguard_reader"},
		{"<script>new NDEFReader()</script>", "nfcguard_reader"},
		{"<script>new /*c*/ NDEFReader()</script>", "nfcguard_reader"},
		{"<script>new NDEF\\u0052eader()</script>", "nfcguard_reader"},
		{"<script>Reflect.construct(NDEFReader,[])</script>", "nfcguard_reader"},
		{"<button onclick=\"new NDEFReader()\">x</button>", "nfcguard_reader"},
		{"<script type=\"module\">new NDEFReader()</script>", "nfcguard_reader"},
		{"new NDEFReader()", "nfcguard_reader"},
		{"<script>ndef.scan()</script>", "nfcguard_scan"},
		{"<script>ndefReader.scan({signal})</script>", "nfcguard_scan"},
		{"<script>const r=new NDEFReader(); r.scan()</script>", "nfcguard_scan"},
		{"<script>this.ndef.scan()</script>", "nfcguard_scan"},
		{"<script>new NDEFReader().scan()</script>", "nfcguard_scan"},
		{"<script>ndef?.scan?.()</script>", "nfcguard_scan"},
		{"<script>ndef['scan']()</script>", "nfcguard_scan"},
		{"<script>ndef.write({records:[]})</script>", "nfcguard_write"},
		{"<script>const tag=new NDEFReader(); tag.write(x)</script>", "nfcguard_write"},
		{"<script>new NDEFReader().write(x)</script>", "nfcguard_write"},
		{"<script>const s=`${new NDEFReader()}`;</script>", "nfcguard_reader"},
		{"<script>new ((NDEFReader))()</script>", "nfcguard_reader"},
	}
	for _, c := range cases {
		got := wave18Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave18LoopbackAndInsecure(t *testing.T) {
	body := "<script>new NDEFReader()</script>"
	loud := []string{
		"http://app.example.test/x",
		"HTTP://app.example.test/x",
		"http://128.0.0.1/x",
		"http://0.0.0.0/x",
		"http://localhost.evil.test/x",
		"http://evil-localhost.test/x",
		"http://127.0.0.1.evil.test/x",
		"http://[::2]/x",
		"http://127.1.2.999/x",
	}
	for _, u := range loud {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 || !got[0].Loud {
			t.Errorf("want loud for %s: %+v", u, got)
		}
	}
	quiet := []string{
		"https://app.example.test/x",
		"http://localhost/x",
		"http://localhost./x",
		"http://sub.localhost/x",
		"http://sub.localhost./x",
		"http://127.0.0.1/x",
		"http://127.5.6.7/x",
		"http://127.1/x",
		"http://0x7f000001/x",
		"http://2130706433/x",
		"http://[::1]/x",
		"http://[0:0:0:0:0:0:0:1]/x",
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

func TestWave18BoundariesHugeUnicode(t *testing.T) {
	body := "<script>new NDEFReader()</script>"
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
	// Huge: repetitions inside the scan bound count
	// exactly; a shape past the bound is not scanned,
	// and one ending exactly at the bound is.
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
	// Invalid UTF-8 and a BOM must not hide real code.
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", "\xff\xfe"+body)}); len(got) == 0 {
		t.Errorf("invalid UTF-8 prefix hid shape")
	}
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", "\ufeff"+body)}); len(got) == 0 {
		t.Errorf("BOM hid shape")
	}
}

func TestWave18AggregationNormalisation(t *testing.T) {
	body := "<script>new NDEFReader()</script>"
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
	// A control character in a path segment must not
	// reach the template (and so the detail) verbatim.
	got = Analyze([]models.Exchange{ex("https://app.example.test/%0Afake/123", body)})
	for _, e := range got {
		if strings.ContainsAny(e.Template, "\n\r") || strings.Contains(e.Detail(), "\nfake") {
			t.Errorf("template carries control: %q", e.Template)
		}
	}
	// Deterministic under input reordering.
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
