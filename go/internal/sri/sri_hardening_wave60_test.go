package sri

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave60Page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body}
}

const wave60Cross = `<script src="https://cdn.example.net/x.js"></script>`

// Wave 60: markup a browser does not load must stay quiet —
// noscript/plaintext content (scripting on), a fake raw-text
// close (</scriptx> closes nothing), an unterminated tag at
// EOF, a nomodule script, an iframe whose srcdoc wins over
// src, an img whose srcset wins over src, and HTML-named
// elements inside svg/math foreign content (an svg <script>
// loads via href, never src). Lookalikes stay quiet too.
func TestWave60InertMarkupQuiet(t *testing.T) {
	bodies := []string{
		`<noscript>` + wave60Cross + `</noscript>`,
		`<plaintext>` + wave60Cross,
		`<title>` + wave60Cross + `</title>`,
		`<script>var s = "</scriptx>` + wave60Cross + `";</script>`,
		`<div title="<script src='https://cdn.example.net/x.js'>"></div>`,
		`<script nomodule src="https://cdn.example.net/x.js"></script>`,
		`<iframe srcdoc="<p>hi</p>" src="http://frame.example.net/x"></iframe>`,
		`<img src="http://img.example.net/a.png" srcset="https://img.example.net/b.png 1x">`,
		`<svg><script src="https://cdn.example.net/x.js"></script></svg>`,
		`<math><script src="https://cdn.example.net/x.js"></script></math>`,
		`<scriptx src="https://cdn.example.net/x.js"></scriptx>`,
		`<link rel="stylesheetx" href="https://cdn.example.net/a.css">`,
		`<script src="https://cdn.example.net/x.js"`, // EOF inside the tag: never emitted
	}
	for _, body := range bodies {
		if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
			t.Errorf("inert markup flagged %q: %+v", body, got)
		}
	}
}

// Spellings a browser does load must count: abrupt and
// incorrectly-closed comments end where the browser ends
// them, a <base> only retargets subresources after it, a
// solidus before an attribute is recovered from, entity and
// case spellings of rel/integrity count, an svg script/image
// loads via (xlink:)href, an empty srcset falls back to src,
// and HTML inside svg <foreignObject> is HTML again.
func TestWave60LoadedSpellingsCount(t *testing.T) {
	loud := []string{
		`<!-->` + wave60Cross,
		`<!--->` + wave60Cross,
		`<!-- note --!>` + wave60Cross,
		`<script/src="https://cdn.example.net/x.js"></script>`,
		"<script\fsrc=\"https://cdn.example.net/x.js\"></script>",
		`<svg><script href="https://cdn.example.net/x.js"></script></svg>`,
		`<svg><script xlink:href="https://cdn.example.net/x.js"></script></svg>`,
		`<svg><foreignObject>` + wave60Cross + `</foreignObject></svg>`,
	}
	for _, body := range loud {
		got := Analyze([]models.Exchange{page(body)})
		if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity || !got[0].Loud {
			t.Errorf("loaded spelling missed %q: %+v", body, got)
		}
	}
	body := `<script src="x.js"></script><base href="https://cdn.example.net/">`
	if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
		t.Errorf("base retargeted an earlier script: %+v", got)
	}
	body += `<script src="y.js"></script>`
	got := Analyze([]models.Exchange{page(body)})
	if len(got) != 1 || got[0].Hits != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
		t.Errorf("post-base script = %+v, want one loud hit", got)
	}
	got = Analyze([]models.Exchange{page(
		`<link rel="STYLE&#83;HEET" href="https://cdn.example.net/a.css">`)})
	if len(got) != 1 || got[0].Verdict != VerdictStyleNoIntegrity {
		t.Errorf("entity rel = %+v, want style verdict", got)
	}
	got = Analyze([]models.Exchange{page(
		`<script src="https://cdn.example.net/x.js" integrity="SHA384-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v?opt"></script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictIntegrityObserved {
		t.Errorf("case/option integrity = %+v, want observed", got)
	}
	for _, body := range []string{
		`<svg><image href="http://img.example.net/p.png"></image></svg>`,
		`<img src="http://img.example.net/a.png" srcset="">`,
	} {
		got := Analyze([]models.Exchange{page(body)})
		if len(got) != 1 || got[0].Verdict != VerdictMixedPassive {
			t.Errorf("%q = %+v, want mixed passive", body, got)
		}
	}
}

// WHATWG IPv4 spellings (127.1, octal, hex, single-number)
// are the same host a browser loads from: same-origin
// spellings stay quiet, a cross-origin one records as the
// dotted quad, an IPv4-like host a browser rejects loads
// nothing, and http loopback is potentially trustworthy —
// never mixed content. A punycode spelling of the page host
// is the page host.
func TestWave60LoopbackAndHostSpellings(t *testing.T) {
	same := []struct{ page, src string }{
		{"https://127.0.0.1/page", "https://127.1/x.js"},
		{"https://127.0.0.1/page", "https://0177.0.0.1/x.js"},
		{"https://127.0.0.1/page", "https://2130706433/x.js"},
		{"https://127.0.0.1/page", "https://0x7f000001/x.js"},
		{"https://2130706433/page", "https://127.0.0.1/x.js"},
		{"https://93.184.216.34/page", "https://0x5db8d822/x.js"},
		{"https://münchen.de/page", "https://xn--mnchen-3ya.de/x.js"},
	}
	for _, tc := range same {
		body := `<script src="` + tc.src + `"></script>`
		if got := Analyze([]models.Exchange{wave60Page(tc.page, body)}); len(got) != 0 {
			t.Errorf("page %q src %q = %+v, want same-origin silence", tc.page, tc.src, got)
		}
	}
	got := Analyze([]models.Exchange{wave60Page("https://example.com/page",
		`<script src="https://0x5db8d822/x.js"></script>`)})
	if len(got) != 1 || len(got[0].Hosts) != 1 || got[0].Hosts[0] != "93.184.216.34" {
		t.Errorf("aton host recording = %+v, want dotted quad", got)
	}
	for _, src := range []string{
		"https://999.1.1.1/x.js", "https://1.2.3.4.5/x.js",
		"https://0x100000000/x.js", "https://example.123/x.js",
	} {
		body := `<script src="` + src + `"></script>`
		if got := Analyze([]models.Exchange{wave60Page("https://example.com/page", body)}); len(got) != 0 {
			t.Errorf("browser-rejected host %q flagged: %+v", src, got)
		}
	}
	for _, src := range []string{
		"http://127.1/p.png", "http://[::1]/p.png",
		"http://dev.localhost/p.png", "http://0177.0.0.1/p.png",
	} {
		body := `<img src="` + src + `">`
		if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
			t.Errorf("loopback img %q = %+v, want silence", src, got)
		}
	}
	got = Analyze([]models.Exchange{page(
		`<script src="http://localhost:8080/x.js"></script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
		t.Errorf("loopback script = %+v, want cross-origin SRI only, no mixed", got)
	}
	got = Analyze([]models.Exchange{page(
		`<img src="http://localhost.evil.example.net/p.png">`)})
	if len(got) != 1 || got[0].Verdict != VerdictMixedPassive {
		t.Errorf("loopback lookalike = %+v, want mixed passive", got)
	}
}

// Identity/method padding (spaces, newlines, NBSP, zero
// width) aggregates to one entry and cannot inject a Detail
// line; neither can a %0A page path. Userinfo, query secrets
// and the integrity digest itself never reach the report,
// and an empty identity is not an identity.
func TestWave60PaddingSecretsAggregation(t *testing.T) {
	mk := func(id, method string) models.Exchange {
		ex := page(wave60Cross)
		ex.IdentityLabel, ex.Method = id, method
		return ex
	}
	got := Analyze([]models.Exchange{
		mk(" alice ", "G ET"), mk("alice\nFAKE-LINE", "get"),
		mk("alice\u200b", "GE\u200bT"), mk("\u00a0alice\u00a0", "G\u00a0ET"),
		mk("", "GET"),
	})
	if len(got) != 1 || got[0].Hits != 5 || got[0].Method != "GET" ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("padding split the entry: %+v", got)
	}
	if d := got[0].Detail(); strings.Contains(d, "\n") || strings.Contains(d, "FAKE") {
		t.Fatalf("detail injection: %q", d)
	}
	ex := wave60Page("https://app.example.test/a%0AFAKE-LINE", wave60Cross)
	got = Analyze([]models.Exchange{ex})
	// Wave 7B superseded the original wave-60 %0A-preserving
	// pin: models.FoldPathSegment now folds any segment
	// carrying a control character (here the decoded %0A)
	// to {redacted}, so neither the newline nor the forged
	// line text reaches the template or Detail at all.
	if len(got) != 1 || got[0].Template != "/{redacted}" ||
		strings.Contains(got[0].Detail(), "\n") ||
		strings.Contains(got[0].Detail(), "FAKE") {
		t.Fatalf("template newline survived: %+v", got)
	}
	secret := "SECRET60-VALUE"
	body := `<base href="https://cdn.example.net/?token=` + secret + `">` +
		`<script src="https://user:` + secret + `@cdn.example.net/x.js?token=` + secret +
		`" integrity="` + validIntegrityAttr + `"></script>`
	got = Analyze([]models.Exchange{page(body)})
	if len(got) != 1 {
		t.Fatalf("entries = %+v", got)
	}
	digest := strings.TrimPrefix(validIntegrityAttr, "sha384-")
	if d := got[0].Detail(); strings.Contains(d, secret) || strings.Contains(d, digest) {
		t.Fatalf("secret/digest leaked: %q", d)
	}
}

// Empty/malformed/huge inputs stay bounded, linear and
// deterministic: deeply nested templates must not make the
// scan quadratic, and shuffled exchanges render identically.
func TestWave60StressDeterminism(t *testing.T) {
	for _, body := range []string{
		"", "<", "<script", "<!--", "<template", "\x00\xff<script src=>",
		"<script src='" + strings.Repeat("a", 100000),
	} {
		_ = Analyze([]models.Exchange{page(body)})
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil = %+v", got)
	}
	nested := strings.Repeat("<template>", 10000) +
		strings.Repeat("</template>", 10000) + wave60Cross
	got := Analyze([]models.Exchange{page(nested)})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
		t.Fatalf("post-template script = %+v", got)
	}
	many := page(strings.Repeat(`<img src="http://img.example.net/p.png">`, 3000) +
		strings.Repeat("<!-- x -->", 5000))
	if got := Analyze([]models.Exchange{many}); len(got) != 1 || got[0].Hits != 3000 {
		t.Fatalf("many hits = %+v", got)
	}
	a := wave60Page("https://app.example.test/a", wave60Cross)
	b := wave60Page("https://app.example.test/b",
		`<link rel="stylesheet" href="https://cdn.example.net/a.css">`)
	b.IdentityLabel, b.Status = "bob", 201
	first := Analyze([]models.Exchange{a, b, a})
	second := Analyze([]models.Exchange{b, a, a})
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("order changed output:\n%+v\n%+v", first, second)
	}
	ex := page(wave60Cross)
	ex.IdentityLabel = strings.Repeat("a", 5000)
	ex.Method = strings.Repeat("G", 5000)
	got = Analyze([]models.Exchange{ex})
	if len(got) != 1 || len(got[0].Identities[0]) > 128 || len(got[0].Method) > 32 {
		t.Fatalf("oversized labels echoed: %+v", got)
	}
}
