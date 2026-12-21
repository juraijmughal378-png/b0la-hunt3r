package screenguard

// Hardening wave16: hand-built Entry injection through
// Detail(), empty identity labels inventoried as a blank
// identity, unbounded template paths, fullwidth loopback
// spellings marked loud, .call/.apply/.bind and
// parenthesised fullscreen calls missed, and inert
// close-tag attributes / CDATA quoted markup flagged.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w16Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w16HTTPS = "https://app.example.test/x"

func TestWave16DetailScrubAndEmptyIdentity(t *testing.T) {
	e := Entry{
		Template: "/x\nFAKE LINE", Method: "GET\x1b[31m",
		Verdict:    VerdictRequest,
		Identities: []string{"alice,bob\nmallory", "  "},
		Hits:       1, Statuses: []int{200},
		Shapes: []string{"requestFullscreen\nFAKE"},
	}
	d := e.Detail()
	if strings.ContainsAny(d, "\n\r\x1b") || strings.Contains(d, "alice,bob") {
		t.Fatalf("detail injection: %q", d)
	}
	blank := ex(w16HTTPS, `<script>el.requestFullscreen()</script>`)
	blank.IdentityLabel = " \u00a0 "
	entries := Analyze([]models.Exchange{blank})
	if len(entries) != 1 || len(entries[0].Identities) != 0 {
		t.Fatalf("blank identity inventoried: %+v", entries)
	}
	// Padded/unicode-spaced spellings aggregate together.
	a := ex(w16HTTPS, `<script>el.requestFullscreen()</script>`)
	b := ex(w16HTTPS, `<script>el.requestFullscreen()</script>`)
	a.IdentityLabel, b.IdentityLabel = "alice\u00a0smith", " alice smith "
	a.Method, b.Method = "get", " GET\u200b"
	entries = Analyze([]models.Exchange{a, b})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 1 {
		t.Fatalf("aggregation split: %+v", entries)
	}
}

func TestWave16TemplateBoundedAndLoopbackFold(t *testing.T) {
	body := `<script>el.requestFullscreen()</script>`
	deep := "https://app.example.test/" + strings.Repeat("seg/", 60) + "login"
	entries := Analyze([]models.Exchange{ex(deep, body)})
	if len(entries) != 1 || len(entries[0].Template) > 160 ||
		!strings.HasSuffix(entries[0].Template, "/{id}") {
		t.Fatalf("deep template unbounded: %+v", entries)
	}
	long := "https://app.example.test/" + strings.Repeat("word-", 12) + "end/login"
	entries = Analyze([]models.Exchange{ex(long, body)})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "word-") {
		t.Fatalf("long segment verbatim: %+v", entries)
	}
	for _, u := range []string{
		"http://ｌocalhost/x", "http://app。localhost/x",
		"http://ａｐｐ.localhost./x",
	} {
		got := w16Verdicts(body, u)
		if got[VerdictRequest] != 1 || got[VerdictInsecureContext] != 0 {
			t.Errorf("fullwidth loopback %s marked loud: %v", u, got)
		}
	}
	// A fullwidth public host stays loud.
	if got := w16Verdicts(body, "http://ａｐｐ.example.test/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("fullwidth public host not loud: %v", got)
	}
}

func TestWave16IndirectAndParenCalls(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>el.requestFullscreen.call(el)</script>`, VerdictRequest},
		{`<script>el.requestFullscreen.apply(el)</script>`, VerdictRequest},
		{`<script>el.requestFullscreen.bind(el)()</script>`, VerdictRequest},
		{`<script>(el.requestFullscreen)()</script>`, VerdictRequest},
		{`<script>document.exitFullscreen.call(document)</script>`, VerdictExit},
		{`<script>(document.exitFullscreen)()</script>`, VerdictExit},
		{`<script>(document).exitFullscreen()</script>`, VerdictExit},
		{`<script>foo(document.exitFullscreen())</script>`, VerdictExit},
		{`<script>(window.document).exitFullscreen()</script>`, VerdictExit},
		{`<script>(document).onfullscreenchange = f</script>`, VerdictChangeEvent},
		{`<script>(document).addEventListener('fullscreenchange', f)</script>`, VerdictChangeEvent},
		{`<script>document.addEventListener.call(document,'fullscreenchange',f)</script>`, VerdictChangeEvent},
		{`<script>document.addEventListener.apply(document,['fullscreenchange',f])</script>`, VerdictChangeEvent},
		{`<script>const doc=document; doc.exitFullscreen.call(doc)</script>`, VerdictExit},
		{`<script>const doc=document; (doc).onfullscreenchange = f</script>`, VerdictChangeEvent},
		{`<script>const doc=document; doc.addEventListener.call(doc,'fullscreenchange',f)</script>`, VerdictChangeEvent},
	}
	for _, c := range cases {
		if got := w16Verdicts(c.body, w16HTTPS); got[c.verdict] != 1 {
			t.Errorf("indirect/paren shape %q: %v", c.body, got)
		}
	}
	inert := []string{
		`<script>el.requestFullscreen.caller()</script>`,
		`<script>el.requestFullscreen.bind</script>`,
		`<script>foo.document.exitFullscreen()</script>`,
		`<script>(foo.document).exitFullscreen()</script>`,
		`<script>const document=fake; (document).exitFullscreen()</script>`,
		`<script>document.addEventListener.call(document,'click',f)</script>`,
		`<script>const doc=document; doc=fake; doc.exitFullscreen.call(doc)</script>`,
	}
	for _, body := range inert {
		if got := w16Verdicts(body, w16HTTPS); len(got) != 0 {
			t.Errorf("inert/lookalike flagged %q: %v", body, got)
		}
	}
}

func TestWave16InertMarkupAndUnicodeOffset(t *testing.T) {
	inert := []string{
		`<div></div onclick="el.requestFullscreen()">`,
		`<svg><![CDATA[<script>el.requestFullscreen()</script>]]></svg>`,
	}
	for _, body := range inert {
		if got := w16Verdicts(body, w16HTTPS); len(got) != 0 {
			t.Errorf("inert markup flagged %q: %v", body, got)
		}
	}
	// İ lower-cases to a longer byte sequence; the tag
	// scan must stay aligned with the original body.
	live := "<p>İİİ</p><script>el.requestFullscreen()</script>"
	if got := w16Verdicts(live, w16HTTPS); got[VerdictRequest] != 1 {
		t.Errorf("unicode-offset script missed: %v", got)
	}
}
