package indexeddbguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 19 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input shapes. Only
// executable code may flag; quoted, commented, prose
// and non-JS-script shapes must stay inert, while
// global-qualified, bracket, optional-chain,
// escape-spelled and unicode-whitespace spellings of
// the real API must still inventory.

func wave19Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave19FalsePositives(t *testing.T) {
	bodies := []string{
		"<script>// indexedDB.open('db')\\n</script>",
		"<script>/* indexedDB.deleteDatabase('db') */</script>",
		"<script>const s=\"indexedDB.open('db')\";</script>",
		"<script>const s=`indexedDB.open('db')`;</script>",
		"<p>indexedDB.open('db') stores records</p>",
		"<script type=\"application/json\">{\"x\":\"indexedDB.open()\"}</script>",
		"<script src=\"/x.js\">indexedDB.open(\"db\")</script>",
		"<script>const re=/indexedDB\\.open\\(/;</script>",
		"<script>foo.indexedDB.open('db')</script>",
		"<script>myindexedDB.open('db')</script>",
		"<script>indexedDB2.open('db')</script>",
		"<script>indexedDB.open2('db')</script>",
		"<script>const f=indexedDB.open;</script>",
		"<script>INDEXEDDB.OPEN('db')</script>",
		"<script>\uff49ndexedDB.open('db')</script>",
		"<script>indexed\u200dDB.open('db')</script>",
	}
	for _, body := range bodies {
		if got := wave19Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave19Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave19TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{"<script>indexedDB.open('db')</script>", "indexeddbguard_open"},
		{"<script>window.indexedDB.open('db')</script>", "indexeddbguard_open"},
		{"<script>self.indexedDB.open('db')</script>", "indexeddbguard_open"},
		{"<script>globalThis.indexedDB.open('db')</script>", "indexeddbguard_open"},
		{"<script>indexedDB['open']('db')</script>", "indexeddbguard_open"},
		{"<script>window['indexedDB'].open('db')</script>", "indexeddbguard_open"},
		{"<script>indexedDB?.open?.('db')</script>", "indexeddbguard_open"},
		{"<script>indexedDB /*c*/ . /*c*/ open('db')</script>", "indexeddbguard_open"},
		{"<script>indexedDB.o\\u0070en('db')</script>", "indexeddbguard_open"},
		{"<script>index\\u0065dDB.open('db')</script>", "indexeddbguard_open"},
		{"<script>window.webkitIndexedDB.open('db')</script>", "indexeddbguard_open"},
		{"<button onclick=\"indexedDB.open('db')\">x</button>", "indexeddbguard_open"},
		{"<script type=\"module\">indexedDB.open(\"db\")</script>", "indexeddbguard_open"},
		{"indexedDB.open('db')", "indexeddbguard_open"},
		{"<script>const s=`${indexedDB.open('db')}`;</script>", "indexeddbguard_open"},
		{"<script>indexedDB.deleteDatabase('db')</script>", "indexeddbguard_delete"},
		{"<script>window.indexedDB?.deleteDatabase?.('db')</script>", "indexeddbguard_delete"},
		{"<script>indexedDB.databases()</script>", "indexeddbguard_databases"},
		{"<script>window.indexedDB.databases()</script>", "indexeddbguard_databases"},
	}
	for _, c := range cases {
		got := wave19Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
}

func TestWave19LoopbackAndInsecure(t *testing.T) {
	body := "<script>indexedDB.open('db')</script>"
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

func TestWave19BoundariesHugeUnicode(t *testing.T) {
	body := "<script>indexedDB.open('db')</script>"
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

func TestWave19AggregationNormalisation(t *testing.T) {
	body := "<script>indexedDB.open('db')</script>"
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
