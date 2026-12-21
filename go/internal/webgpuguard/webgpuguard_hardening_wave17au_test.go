package webgpuguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 17 AU: parity hardening with webcodecsguard
// and the newer JS guards — non-handler on* attributes,
// script-tag handlers, optional-chain bracket spellings,
// hex-escaped bracket names behind the keyword prefilter,
// WHATWG URL whitespace, unicode aggregation padding, and
// Annex B HTML-like JS comments.

func wave17AUHits(body, rawURL string) int {
	total := 0
	for _, e := range Analyze([]models.Exchange{ex(rawURL, body)}) {
		total += e.Hits
	}
	return total
}

func TestWave17AUHandlerAttributes(t *testing.T) {
	inert := []string{
		`<div once="navigator.gpu.requestAdapter()"></div>`,
		`<div online="navigator.gpu.requestAdapter()"></div>`,
		`<div>x</div onclick="navigator.gpu.requestAdapter()">`,
	}
	for _, body := range inert {
		if got := wave17AUHits(body, "https://app.example.test/x"); got != 0 {
			t.Errorf("inert attribute %q: hits=%d want 0", body, got)
		}
	}
	live := []string{
		`<div onclick="navigator.gpu.requestAdapter()">x</div>`,
		`<script src="/x.js" onerror="navigator.gpu.requestAdapter()"></script>`,
		`<script onerror="adapter.requestDevice()">navigator.gpu.requestAdapter()</script>`,
	}
	for _, body := range live {
		if got := wave17AUHits(body, "https://app.example.test/x"); got == 0 {
			t.Errorf("live handler missed %q", body)
		}
	}
}

func TestWave17AUOptionalBracketAndHexEscapes(t *testing.T) {
	live := []string{
		`<script>navigator?.['gpu']?.['requestAdapter']?.()</script>`,
		`<script>navigator.gpu?.["requestAdapter"]()</script>`,
		`<script>adapter?.['requestDevice']?.()</script>`,
		`<script>navigator['\x67\x70\x75']['\x72\x65\x71\x75\x65\x73\x74\x41\x64\x61\x70\x74\x65\x72']()</script>`,
		`<script>adapter['\x72\x65\x71\x75\x65\x73\x74\x44\x65\x76\x69\x63\x65']()</script>`,
	}
	for _, body := range live {
		if got := wave17AUHits(body, "https://app.example.test/x"); got != 1 {
			t.Errorf("spelling %q: hits=%d want 1", body, got)
		}
	}
	// Lookalikes stay inert through the same spellings.
	inert := []string{
		`<script>navigator?.['bluetooth']?.['requestDevice']?.()</script>`,
		`<script>navigator?.['gpu']?.['requestAdapter2']?.()</script>`,
	}
	for _, body := range inert {
		if got := wave17AUHits(body, "https://app.example.test/x"); got != 0 {
			t.Errorf("lookalike %q: hits=%d want 0", body, got)
		}
	}
}

func TestWave17AUWhatwgURLAndUnicodeAggregation(t *testing.T) {
	body := `<script>navigator.gpu.requestAdapter()</script>`
	for _, u := range []string{
		"ht\ttp://app.example.test/x",
		" http://app.example.test/x ",
		"\x01http://app.example.test/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || !got[0].Loud {
			t.Errorf("WHATWG http spelling %q: %+v want loud", u, got)
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice\u200b", Method: "G\u00a0ET", Status: 200,
			URL: "https://app.example.test/items/123", ResponseBody: body},
		{IdentityLabel: "\u00a0alice\ufeff", Method: "get", Status: 201,
			URL: "https://app.example.test/items/456", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("unicode padding split aggregation: %+v", got)
	}
}

func TestWave17AUHTMLLikeJSComments(t *testing.T) {
	inert := []string{
		"<script><!-- navigator.gpu.requestAdapter()\n</script>",
		"<script>let a=1;\n--> navigator.gpu.requestAdapter()\n</script>",
		"<script>let a=1;\n  \t--> adapter.requestDevice()\n</script>",
	}
	for _, body := range inert {
		if got := wave17AUHits(body, "https://app.example.test/x"); got != 0 {
			t.Errorf("HTML-like JS comment flagged %q: hits=%d want 0", body, got)
		}
	}
	live := []string{
		"<script><!-- note\nnavigator.gpu.requestAdapter()</script>",
		"<script><!-- note\radapter.requestDevice()</script>",
		"<script>let a=2; a-->0; navigator.gpu.requestAdapter()</script>",
		`<script>const s="<!--"; navigator.gpu.requestAdapter()</script>`,
		`<!--><script>navigator.gpu.requestAdapter()</script>`,
	}
	for _, body := range live {
		if got := wave17AUHits(body, "https://app.example.test/x"); got != 1 {
			t.Errorf("live %q: hits=%d want 1", body, got)
		}
	}
}

func TestWave17AULowerLengthDriftNoPanic(t *testing.T) {
	// Same length-drift panic class as webcodecsguard:
	// strings.ToLower must not index into the raw body.
	if got := wave17AUHits("<sCript>\xa7\x86\xf0\xc8\xd5</sCript",
		"https://app.example.test/x"); got != 0 {
		t.Errorf("invalid-utf8 body: hits=%d want 0", got)
	}
	if got := wave17AUHits("\u0130<script>navigator.gpu.requestAdapter()</script>",
		"https://app.example.test/x"); got != 1 {
		t.Errorf("expanding-rune prefix: hits=%d want 1", got)
	}
}
