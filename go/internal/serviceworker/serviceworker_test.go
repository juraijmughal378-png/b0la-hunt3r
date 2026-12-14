package serviceworker

import (
	"net/url"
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

func TestHTTPScriptLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<script>navigator.serviceWorker.register('http://app.example.test/sw.js?x=secret')</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPScript ||
		!entries[0].Loud || entries[0].Shapes[0] != "register:http:scope-default" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "secret") ||
		strings.Contains(entries[0].Detail(), "sw.js") {
		t.Fatalf("detail leaks script: %s", entries[0].Detail())
	}
	// http page registering http same-host: still loud —
	// the script channel itself is the problem.
	entries = Analyze([]models.Exchange{
		page("http://app.example.test/page",
			`navigator.serviceWorker.register('http://app.example.test/sw.js')`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPScript {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCrossOriginScriptLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`navigator.serviceWorker.register("https://evil.example.test/sw.js")`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginScript ||
		!entries[0].Loud || entries[0].Shapes[0] != "register:cross-origin:scope-default" {
		t.Fatalf("entries = %+v", entries)
	}
	// Cross-origin and http: both loud.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`navigator.serviceWorker.register('http://evil.example.test/sw.js')`),
	})
	by := verdicts(entries)
	if len(entries) != 2 || !by[VerdictHTTPScript].Loud ||
		!by[VerdictCrossOriginScript].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Protocol-relative cross-origin.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`navigator.serviceWorker.register('//evil.example.test/sw.js')`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginScript {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestBroadScopeQuietInventory(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app/page",
			`navigator.serviceWorker.register('/sw.js', {scope: '/'})`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictBroadScope]; !ok || e.Loud ||
		e.Shapes[0] != "register:same-origin:scope-root" {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictSameOriginScript]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Absolute root scope, and broad scope beside a loud call.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`navigator.serviceWorker.register('http://app.example.test/sw.js',{scope:'https://app.example.test/'})`),
	})
	by = verdicts(entries)
	if !by[VerdictHTTPScript].Loud || by[VerdictBroadScope].Loud ||
		len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// Narrow scope is not broad.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`navigator.serviceWorker.register('/app/sw.js', {scope: '/app/'})`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginScript ||
		entries[0].Shapes[0] != "register:same-origin:scope-path" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSameOriginHTTPSQuiet(t *testing.T) {
	cases := []struct{ name, url, body, shape string }{
		{"relative", "https://app.example.test/page",
			`navigator.serviceWorker.register('/sw.js')`,
			"register:same-origin:scope-default"},
		{"absolute same", "https://app.example.test/page",
			`navigator.serviceWorker.register('https://app.example.test/sw.js')`,
			"register:same-origin:scope-default"},
		{"template literal", "https://app.example.test/page",
			"navigator.serviceWorker.register(`/sw.js`)",
			"register:same-origin:scope-default"},
		{"window navigator", "https://app.example.test/page",
			`window.navigator.serviceWorker.register('/sw.js')`,
			"register:same-origin:scope-default"},
		{"spaces and newline", "https://app.example.test/page",
			"navigator.serviceWorker\n .register(\n '/sw.js' )",
			"register:same-origin:scope-default"},
		{"loopback http", "http://localhost:8080/page",
			`navigator.serviceWorker.register('http://localhost:8080/sw.js')`,
			"register:same-origin:scope-default"},
		{"127 http", "http://127.0.0.1/page",
			`navigator.serviceWorker.register('/sw.js')`,
			"register:same-origin:scope-default"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{page(tc.url, tc.body)})
			if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginScript ||
				entries[0].Loud || entries[0].Shapes[0] != tc.shape {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
}

func TestIgnoredShapes(t *testing.T) {
	cases := map[string]string{
		"variable arg":    `navigator.serviceWorker.register(swUrl)`,
		"template interp": "navigator.serviceWorker.register(`${base}/sw.js`)",
		"empty arg":       `navigator.serviceWorker.register('')`,
		"getRegistration": `navigator.serviceWorker.getRegistration()`,
		"ready only":      `navigator.serviceWorker.ready.then(()=>{})`,
		"data scheme":     `navigator.serviceWorker.register('data:text/javascript,hi')`,
		"concat":          `navigator.serviceWorker.register('/sw' + '.js')`,
	}
	for name, body := range cases {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		// Concat registers the literal prefix '/sw' as a
		// same-origin shape; everything else is ignored.
		if name == "concat" {
			if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginScript {
				t.Fatalf("%s: entries = %+v", name, entries)
			}
			continue
		}
		if len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestAggregationAndMultipleCalls(t *testing.T) {
	body := `navigator.serviceWorker.register('/sw.js',{scope:'/'});
		navigator.serviceWorker.register('/other.js')`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/page", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/users/99/page",
			ResponseBody: body},
	})
	by := verdicts(entries)
	e := by[VerdictSameOriginScript]
	if e.Hits != 4 || len(e.Identities) != 2 || e.Template != "/users/{id}/page" ||
		len(e.Shapes) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if by[VerdictBroadScope].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/users/42/page"); got != "/users/{id}/page" {
		t.Fatalf("templateOf = %q", got)
	}
}

func TestScopeShapeAndLoopbackDirect(t *testing.T) {
	pageURL := page("https://app.example.test/app/page", "")
	_ = pageURL
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`navigator.serviceWorker.register('/sw.js', {type: 'module'})`),
	})
	if len(entries) != 1 ||
		entries[0].Shapes[0] != "register:same-origin:scope-default" {
		t.Fatalf("entries = %+v", entries)
	}
	for host, want := range map[string]bool{
		"localhost": true, "dev.localhost": true,
		"127.0.0.1": true, "::1": true, "[::1]": true,
		"app.example.test": false, "localhost.evil.test": false,
	} {
		if got := isLoopback(host); got != want {
			t.Fatalf("isLoopback(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestClassifyDirect(t *testing.T) {
	pageURL, _ := url.Parse("https://app.example.test/page")
	cases := []struct {
		ref                  string
		cross, downgrade, ok bool
	}{
		{"/x", false, false, true},
		{"https://evil.example.test/x", true, false, true},
		{"http://app.example.test/x", false, true, true},
		{"javascript:alert(1)", false, false, false},
		{"https:///no-host", false, false, false},
		{"https://exa mple.test/", false, false, false},
	}
	for _, tc := range cases {
		_, cross, downgrade, ok := classify(pageURL, tc.ref)
		if cross != tc.cross || downgrade != tc.downgrade || ok != tc.ok {
			t.Fatalf("classify(%q) = cross %v downgrade %v ok %v",
				tc.ref, cross, downgrade, ok)
		}
	}
}
