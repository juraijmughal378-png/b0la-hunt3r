package importmapguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestHTTPTargetLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script type="importmap">{"imports":{"vue":"http://cdn.example.test/vue.js"}}</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget ||
		!entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "imports:http:cross-origin" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	// Specifiers, hosts and URLs never leak.
	for _, leak := range []string{"vue", "cdn.example.test", "http://"} {
		if strings.Contains(entries[0].Detail(), leak) ||
			strings.Contains(strings.Join(entries[0].Shapes, " "), leak) {
			t.Fatalf("leak %q in %+v", leak, entries[0])
		}
	}
}

func TestDataTargetLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script type="importmap">{"imports":{"inline":"data:text/javascript,export default 1"}}</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOpaqueTarget ||
		!entries[0].Loud || entries[0].Shapes[0] != "imports:data" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "export default") {
		t.Fatalf("detail leaks inline code: %s", entries[0].Detail())
	}
}

func TestCrossOriginHTTPSQuietIntegrityShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script type="importmap">{"imports":{`+
				`"a":"https://cdn.example.test/a.js",`+
				`"b":"https://cdn.example.test/b.js"},`+
				`"integrity":{"https://cdn.example.test/a.js":"sha384-AAAA"}}</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginTarget ||
		entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{
		"imports:https:cross-origin:integrity",
		"imports:https:cross-origin:no-integrity",
	}
	if strings.Join(entries[0].Shapes, ",") != strings.Join(want, ",") {
		t.Fatalf("shapes = %v, want %v", entries[0].Shapes, want)
	}
	if strings.Contains(entries[0].Detail(), "sha384") {
		t.Fatalf("detail leaks integrity hash: %s", entries[0].Detail())
	}
}

func TestSameOriginAndScopesQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script type="importmap">{"imports":{"a":"/js/a.js",`+
				`"b":"https://app.example.test/js/b.js"},`+
				`"scopes":{"/admin/":{"c":"./c.js"}}}</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget ||
		entries[0].Loud || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "imports:https:same-origin,imports:relative:same-origin,scopes:relative:same-origin"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v, want %s", entries[0].Shapes, want)
	}
}

func TestMalformedAndNonImportmapIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script type="importmap">{not json</script>`+
				`<script type="module">import "vue"</script>`+
				`<script>var x = "importmap";</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMalformed ||
		entries[0].Loud || entries[0].Shapes[0] != "importmap:malformed-json" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<script type="importmap">{"imports":{"a":"http://cdn.example.test/a.js"}}</script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/app", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/users/42/app", ResponseBody: body},
	})
	e := verdicts(entries)[VerdictHTTPTarget]
	if e.Hits != 2 || len(e.Identities) != 2 || e.Template != "/users/{id}/app" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictHTTPTarget, VerdictOpaqueTarget,
		VerdictCrossOriginTarget, VerdictSameOriginTarget,
		VerdictMalformed,
	} {
		entry := Entry{Template: "/app", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"imports:http:cross-origin"}}
		if d := entry.Detail(); !strings.Contains(d, "/app") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}
