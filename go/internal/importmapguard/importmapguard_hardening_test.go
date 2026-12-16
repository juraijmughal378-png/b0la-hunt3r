package importmapguard

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

const hardPage = "https://app.example.test/app"

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// A commented-out import map never applies; a type lookalike
// inside a quoted title does not make a script an import
// map; a quoted > before type does not hide one; entity
// encoding in type decodes; the first duplicate type wins.
func TestHardeningCommentedAndAttrForms(t *testing.T) {
	inert := []string{
		`<!-- <script type="importmap">{"imports":{"a":"http://evil.example.test/a.js"}}</script> -->`,
		`<script title="x type=importmap y">{"imports":{"a":"http://evil.example.test/a.js"}}</script>`,
		`<script type="module" type="importmap">{"imports":{"a":"http://evil.example.test/a.js"}}</script>`,
	}
	for _, body := range inert {
		if entries := hardAnalyze(hardPage, body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
	loud := []string{
		`<script data-x=">" type="importmap">{"imports":{"a":"http://evil.example.test/a.js"}}</script>`,
		`<script type="import&#109;ap">{"imports":{"a":"http://evil.example.test/a.js"}}</script>`,
		`<script type="importmap" type="module">{"imports":{"a":"http://evil.example.test/a.js"}}</script>`,
		`<script/type="importmap">{"imports":{"a":"http://evil.example.test/a.js"}}</script>`,
	}
	for _, body := range loud {
		entries := hardAnalyze(hardPage, body)
		if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget || !entries[0].Loud {
			t.Fatalf("%q: entries = %+v, want loud http", body, entries)
		}
	}
}

// Targets resolve as browsers resolve them: backslash
// authorities, tabs inside the scheme and leading C0
// controls do not hide the origin; default ports (incl.
// leading zeros) and trailing dots are same-origin;
// userinfo does not make a foreign host same-origin.
func TestHardeningTargetURLResolution(t *testing.T) {
	cross := []string{
		`https:\\cdn.example.test\a.js`,
		`\\cdn.example.test\a.js`,
		"ht\ttps://cdn.example.test/a.js",
		"\u0001https://cdn.example.test/a.js",
		`https://app.example.test@cdn.example.test/a.js`,
	}
	for _, target := range cross {
		body := `<script type="importmap">{"imports":{"a":` +
			jsonString(target) + `}}</script>`
		entries := hardAnalyze(hardPage, body)
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginTarget {
			t.Fatalf("%q entries = %+v, want cross-origin", target, entries)
		}
	}
	same := []string{
		`https://app.example.test:0443/a.js`,
		`https://app.example.test./a.js`,
		`./a.js`, `../a.js`, `/a.js`,
	}
	for _, target := range same {
		body := `<script type="importmap">{"imports":{"a":` +
			jsonString(target) + `}}</script>`
		entries := hardAnalyze(hardPage, body)
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget {
			t.Fatalf("%q entries = %+v, want same-origin", target, entries)
		}
	}
	// Protocol-relative backslash target on an http page is
	// an http target.
	entries := hardAnalyze("http://app.example.test/app",
		`<script type="importmap">{"imports":{"a":"\\\\cdn.example.test\\a.js"}}</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget {
		t.Fatalf("http backslash entries = %+v", entries)
	}
}

// An import-map address must be URL-like: a bare specifier,
// fragment or query alone is malformed, not same-origin.
// An integrity key spelling the same resolved URL (default
// port, protocol-relative) covers the target.
func TestHardeningAddressGrammarAndIntegrity(t *testing.T) {
	for _, target := range []string{`mod.js`, `#frag`, `?q=1`, `a/b.js`} {
		body := `<script type="importmap">{"imports":{"a":"` + target + `"}}</script>`
		entries := hardAnalyze(hardPage, body)
		if len(entries) != 1 || entries[0].Verdict != VerdictMalformed {
			t.Fatalf("%q entries = %+v, want malformed", target, entries)
		}
	}
	covered := []string{
		`{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test:443/a.js":"sha384-x"}}`,
		`{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"//cdn.example.test/a.js":"sha384-x"}}`,
	}
	for _, jsonBody := range covered {
		entries := hardAnalyze(hardPage,
			`<script type="importmap">`+jsonBody+`</script>`)
		if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
			!strings.HasSuffix(entries[0].Shapes[0], ":integrity") {
			t.Fatalf("%s entries = %+v, want integrity shape", jsonBody, entries)
		}
	}
}

// Duplicate JSON keys keep the last value (JSON.parse
// semantics); huge maps aggregate exact hits; unicode
// specifiers are never recorded.
func TestHardeningDuplicateKeysAndHuge(t *testing.T) {
	entries := hardAnalyze(hardPage,
		`<script type="importmap">{"imports":{"a":"http://evil.example.test/a.js","a":"/a.js"}}</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget {
		t.Fatalf("duplicate key entries = %+v", entries)
	}
	var b strings.Builder
	b.WriteString(`<script type="importmap">{"imports":{`)
	for i := 0; i < 200; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"spéc-%d":"/m%d.js"`, i, i)
	}
	b.WriteString(`}}</script>`)
	entries = hardAnalyze(hardPage, b.String())
	if len(entries) != 1 || entries[0].Hits != 200 {
		t.Fatalf("huge entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "spéc") {
		t.Fatalf("detail leaks specifier: %s", entries[0].Detail())
	}
}

// Unterminated script/comment shapes terminate; a
// same-origin target needs no integrity shape.
func TestHardeningScriptEdges(t *testing.T) {
	for _, body := range []string{
		`<!-- unterminated <script type="importmap">{"imports":{"a":"http://evil.example.test/a.js"}}</script>`,
		`<script type="importmap">{"imports":{"a":"/a.js"}}`,
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"data:x":"sha384-y"}}</script>`,
	} {
		_ = hardAnalyze(hardPage, body)
	}
	entries := hardAnalyze(hardPage,
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test:8443/a.js"},"integrity":{"https://cdn.example.test:8443/a.js":"sha384-x"}}</script>`)
	if len(entries) != 1 || !strings.HasSuffix(entries[0].Shapes[0], ":integrity") {
		t.Fatalf("port integrity entries = %+v", entries)
	}
}
