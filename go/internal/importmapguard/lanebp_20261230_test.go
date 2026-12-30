package importmapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BP wave9 (2026-12-30): host folding and duplicate
// keys. Fullwidth, ideographic-dot and punycode/unicode
// spellings of the page host are the same origin a
// browser resolves (IDNA mapping), as are inet_aton IPv4
// spellings of the page address; duplicate JSON keys
// keep the last value, including a unicode-escaped
// duplicate and a duplicated "imports" section.
func TestLaneBP20261230HostFoldingAndDuplicateKeys(t *testing.T) {
	home := "https://app.example.test/home"
	for _, j := range []string{
		`{"imports":{"a":"https://ａpp.example.test/a.js"}}`,
		`{"imports":{"a":"https://app。example。test/a.js"}}`,
		`{"imports":{"a":"https://APP.example.test./a.js"}}`,
		`{"imports":{"a":"https://%61pp.example.test/a.js"}}`,
	} {
		body := `<script type="importmap">` + j + `</script>`
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictSameOriginTarget]; !ok || e.Loud {
			t.Errorf("folded same-origin host %q: %+v", j, entries)
		}
	}
	// Punycode page, unicode target (and the reverse).
	for _, c := range [][2]string{
		{"https://xn--bcher-kva.example.test/home",
			`{"imports":{"a":"https://bücher.example.test/a.js"}}`},
		{"https://bücher.example.test/home",
			`{"imports":{"a":"https://xn--bcher-kva.example.test/a.js"}}`},
		{"https://127.0.0.1/home",
			`{"imports":{"a":"https://0x7f000001/a.js"}}`},
		{"https://127.0.0.1/home",
			`{"imports":{"a":"https://0177.0.0.1/a.js"}}`},
	} {
		body := `<script type="importmap">` + c[1] + `</script>`
		entries := Analyze([]models.Exchange{page(c[0], body)})
		if e, ok := verdicts(entries)[VerdictSameOriginTarget]; !ok || e.Loud {
			t.Errorf("folded host %s %q: %+v", c[0], c[1], entries)
		}
	}
	// Duplicate keys: last wins, so a plaintext target
	// spelled last is loud and one overwritten by a
	// same-origin target is not.
	entries := Analyze([]models.Exchange{page(home,
		`<script type="importmap">{"imports":{"a":"/a.js","a":"http://evil.example.test/a.js"}}</script>`)})
	if e, ok := verdicts(entries)[VerdictHTTPTarget]; !ok || !e.Loud {
		t.Errorf("duplicate key last-wins http: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(home,
		`<script type="importmap">{"imports":{"a":"http://evil.example.test/a.js"},"imports":{"a":"/a.js"}}</script>`)})
	if e, ok := verdicts(entries)[VerdictSameOriginTarget]; !ok || e.Loud {
		t.Errorf("duplicate imports section last-wins: %+v", entries)
	}
	// Positive controls: a genuinely cross-origin https
	// target and a homoglyph host stay cross-origin.
	for _, j := range []string{
		`{"imports":{"a":"https://cdn.example.test/a.js"}}`,
		`{"imports":{"a":"https://аpp.example.test/a.js"}}`,
	} {
		body := `<script type="importmap">` + j + `</script>`
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok || e.Loud {
			t.Errorf("cross-origin control %q: %+v", j, entries)
		}
	}
}
