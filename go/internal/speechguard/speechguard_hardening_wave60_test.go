package speechguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 60 (2026-12-17): unknown/close-tag on*
// attributes, CDATA, HTML-like JS comments and
// regex-after-keyword shapes stay inert; shadowed globals
// and stale aliases stay quiet while alias, destructure,
// bracket-concat, top/parent, javascript:-URL and srcdoc
// spellings count; padding never splits aggregation or
// injects Detail lines; nested templates stay linear.

func wave60Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave60InertAndShadowedQuiet(t *testing.T) {
	bodies := []string{
		`<div onbanana="new SpeechRecognition()"></div>`,
		`</div onclick="new SpeechRecognition()">`,
		`<div ononline="new SpeechRecognition()"></div>`,
		`<svg><![CDATA[<script>new SpeechRecognition()</script>]]></svg>`,
		"<script><!-- new SpeechRecognition()\n</script>",
		"<script>function f(){return /new SpeechRecognition()/}</script>",
		`<script>let SpeechRecognition=Fake; new SpeechRecognition()</script>`,
		`<script>function f(SpeechRecognition){new SpeechRecognition()}</script>`,
		`<script>const speechSynthesis={speak(){}}; speechSynthesis.speak(u)</script>`,
		`<script>function f(speechSynthesis){speechSynthesis.speak(u)}</script>`,
		`<script>const {SpeechRecognition}=foo; new SpeechRecognition()</script>`,
		`<script>const {speechSynthesis}=foo; speechSynthesis.speak(u)</script>`,
		`<script>let window={SpeechRecognition:Fake}; new window.SpeechRecognition()</script>`,
		`<script>let Reflect=fake; Reflect.construct(SpeechRecognition,[])</script>`,
		`<script>new SR(); const SR=window.SpeechRecognition;</script>`,
		`<script>let SR=window.SpeechRecognition; SR=Fake; new SR()</script>`,
		`<script>const SR=foo.SpeechRecognition; new SR()</script>`,
		`<script>let s=speechSynthesis; s=other; s.speak(u)</script>`,
		`<script>s.speak(u); const s=speechSynthesis;</script>`,
		`<iframe sandbox srcdoc="<script>new SpeechRecognition()</script>"></iframe>`,
		`<div href="javascript:new SpeechRecognition()"></div>`,
		`<img src="javascript:new SpeechRecognition()">`,
	}
	for _, body := range bodies {
		if got := wave60Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave60Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave60SpellingsCount(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>const SR=window.SpeechRecognition||window.webkitSpeechRecognition; new SR()</script>`, VerdictRecognition},
		{`<script>const SR=SpeechRecognition; const R2=SR; new R2()</script>`, VerdictRecognition},
		{`<script>const SR=webkitSpeechRecognition; Reflect.construct(SR,[])</script>`, VerdictRecognition},
		{`<script>const s=window.speechSynthesis; s.speak(u)</script>`, VerdictSynthesis},
		{`<script>const {webkitSpeechRecognition:SR}=window; new SR()</script>`, VerdictRecognition},
		{`<script>const {speechSynthesis:s}=globalThis; s.speak(u)</script>`, VerdictSynthesis},
		{`<script>new window['Speech'+'Recognition']()</script>`, VerdictRecognition},
		{`<script>speechSynthesis['spe'+'ak'](u)</script>`, VerdictSynthesis},
		{`<script>new top.SpeechRecognition()</script>`, VerdictRecognition},
		{`<script>parent.speechSynthesis.speak(u)</script>`, VerdictSynthesis},
		{`<script>new window.window.SpeechRecognition()</script>`, VerdictRecognition},
		{`<a href="javascript:new SpeechRecognition()">x</a>`, VerdictRecognition},
		{"<a href=\"java\tscript:speechSynthesis.speak(u)\">x</a>", VerdictSynthesis},
		{`<form action="javascript:new SpeechRecognition()"></form>`, VerdictRecognition},
		{`<iframe srcdoc="<script>new SpeechRecognition()</script>"></iframe>`, VerdictRecognition},
		{`<iframe sandbox="allow-scripts" srcdoc="<script>speechSynthesis.speak(u)</script>"></iframe>`, VerdictSynthesis},
		{`<body ononline="new SpeechRecognition()">x</body>`, VerdictRecognition},
		{`<script>let SpeechRecognition=Fake; new window.SpeechRecognition()</script>`, VerdictRecognition},
		{`<script>speechSynthesis.speak.bind(speechSynthesis)(u)</script>`, VerdictSynthesis},
		{"<script>new \\u{53}peechRecognition()</script>", VerdictRecognition},
	}
	for _, c := range cases {
		if got := wave60Verdicts(c.body, "https://app.example.test/x"); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	// Global-derived same-name declarations count once,
	// not zero (shadow) and not twice (direct + alias).
	for _, body := range []string{
		`<script>const SpeechRecognition=window.SpeechRecognition; new SpeechRecognition()</script>`,
		`<script>const {SpeechRecognition}=window; new SpeechRecognition()</script>`,
		`<script>const speechSynthesis=window.speechSynthesis; speechSynthesis.speak(u)</script>`,
		`<script>const SR=window.SpeechRecognition||window.webkitSpeechRecognition; new SR()</script>`,
	} {
		total := 0
		for _, hits := range wave60Verdicts(body, "https://app.example.test/x") {
			total += hits
		}
		if total != 1 {
			t.Errorf("hits = %d, want exactly 1 for %q", total, body)
		}
	}
}

func TestWave60LoopbackAndInsecure(t *testing.T) {
	body := `<script>const SR=SpeechRecognition; new SR()</script>`
	for _, u := range []string{
		"http://[::ffff:127.0.0.1]/x",
		"http://[0:0:0:0:0:ffff:7f00:1]/x",
		"http://dev.localhost./x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 {
			t.Errorf("want quiet entry for %s", u)
		}
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback marked loud for %s: %+v", u, e)
			}
		}
	}
	for _, u := range []string{
		"http://[::ffff:808:808]/x",
		"http://app.example.test/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || !got[0].Loud || got[0].Verdict != VerdictInsecureContext {
			t.Errorf("want loud insecure for %s: %+v", u, got)
		}
	}
	// javascript:/srcdoc shapes on plain http are loud too.
	for _, b := range []string{
		`<a href="javascript:new SpeechRecognition()">x</a>`,
		`<iframe srcdoc="<script>speechSynthesis.speak(u)</script>"></iframe>`,
	} {
		got := Analyze([]models.Exchange{ex("http://app.example.test/x", b)})
		if len(got) != 1 || !got[0].Loud {
			t.Errorf("want loud for %q: %+v", b, got)
		}
	}
}

func TestWave60AggregationSecretsDeterminism(t *testing.T) {
	body := `<script>new SpeechRecognition()</script>`
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice\u2066", Method: "G\u2066ET", Status: 200, URL: "https://app.example.test/items/123", ResponseBody: body},
		{IdentityLabel: "\u061calice", Method: "get", Status: 201, URL: "https://app.example.test/items/456", ResponseBody: body},
		{IdentityLabel: "", Method: "GET", Status: 200, URL: "https://app.example.test/items/789", ResponseBody: body},
		{IdentityLabel: "\u200b", Method: "GET", Status: 200, URL: "https://app.example.test/items/101", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 4 || got[0].Method != "GET" ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("padding split aggregation: %+v", got)
	}
	// Line-separator in a path segment must not reach
	// the template or inject a Detail line.
	got = Analyze([]models.Exchange{ex(
		"https://app.example.test/a%E2%80%A8FAKE/123", body)})
	for _, e := range got {
		if strings.ContainsAny(e.Template, "\u2028\u2029") ||
			strings.ContainsAny(e.Detail(), "\u2028\u2029\n") {
			t.Errorf("template/detail carries line separator: %q %q", e.Template, e.Detail())
		}
	}
	secret := "s3cr3t-utterance-xyz"
	got = Analyze([]models.Exchange{ex(
		"https://app.example.test/reset/0123456789abcdef0123456789abcdef?token="+secret,
		`<script>speechSynthesis.speak(new SpeechSynthesisUtterance("`+secret+`"))</script>`)})
	if len(got) == 0 {
		t.Fatal("secret-bearing page not scanned")
	}
	for _, e := range got {
		if strings.Contains(e.Template, secret) || strings.Contains(e.Detail(), secret) {
			t.Errorf("secret leaked: %q %q", e.Template, e.Detail())
		}
	}
	// Deterministic under reordering and repetition,
	// including several handlers on one tag.
	mk := func(label, url string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET", Status: 200,
			URL: url, ResponseBody: `<button onclick="new SpeechRecognition()" onmouseover="speechSynthesis.speak(u)">x</button>`}
	}
	a := Analyze([]models.Exchange{mk("alice", "https://app.example.test/b"), mk("bob", "https://app.example.test/a")})
	b := Analyze([]models.Exchange{mk("bob", "https://app.example.test/a"), mk("alice", "https://app.example.test/b")})
	if len(a) != len(b) {
		t.Fatalf("reorder changed count: %+v vs %+v", a, b)
	}
	for i := range a {
		if a[i].Detail() != b[i].Detail() {
			t.Errorf("reorder changed output: %q vs %q", a[i].Detail(), b[i].Detail())
		}
	}
	for i := 0; i < 20; i++ {
		again := Analyze([]models.Exchange{mk("alice", "https://app.example.test/b"), mk("bob", "https://app.example.test/a")})
		for j := range a {
			if again[j].Detail() != a[j].Detail() {
				t.Fatalf("run %d nondeterministic: %q vs %q", i, again[j].Detail(), a[j].Detail())
			}
		}
	}
}

func TestWave60HugeNestedMalformed(t *testing.T) {
	for _, body := range []string{
		"", "<script>`${", "<script>/*", "<script>/",
		"<script>const s='", "<a href=\"javascript:\">",
		"<iframe srcdoc=\"<script>\">",
	} {
		if got := wave60Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("malformed %q flagged: %v", body, got)
		}
	}
	// Huge nested templates without any speech shape:
	// the keyword prefilter must skip the lex entirely.
	deep := "<script>const s=" + strings.Repeat("`${", 40000) +
		"x" + strings.Repeat("}`", 40000) + ";</script>"
	if got := wave60Verdicts(deep, "https://app.example.test/x"); len(got) != 0 {
		t.Errorf("deep inert template flagged: %v", got)
	}
	// A real call deep inside nested templates still
	// counts exactly once (iterative lexing, no
	// recursion or quadratic rescanning).
	deepCall := "<script>const s=" + strings.Repeat("`${", 2000) +
		"speechSynthesis.speak(u)" + strings.Repeat("}`", 2000) + ";</script>"
	if got := wave60Verdicts(deepCall, "https://app.example.test/x"); got[VerdictSynthesis] != 1 {
		t.Errorf("deep nested call hits = %v, want 1 synthesis", got)
	}
	// Huge quoted shape stays inert.
	quoted := "<script>const s=\"" +
		strings.Repeat("new SpeechRecognition();", 10000) + "\";</script>"
	if got := wave60Verdicts(quoted, "http://app.example.test/x"); len(got) != 0 {
		t.Errorf("huge quoted shape flagged: %v", got)
	}
}
