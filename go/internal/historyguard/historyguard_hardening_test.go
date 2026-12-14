package historyguard

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Ordering contract, exercised hard: loud entries first,
// then method, then template. Many templates per method
// so both the method and template tie-breaks are genuinely
// compared, not stumbled over once.
func TestHardeningSortLoudMethodTemplate(t *testing.T) {
	paths := []string{"alpha", "bravo", "charlie", "delta",
		"echo", "foxtrot", "golf", "hotel"}
	const quiet = `<script>history.pushState({}, "", "/next")</script>`
	const loud = `<script>history.pushState({}, "", ` +
		`"https://evil.example.test/")</script>`
	var exchanges []models.Exchange
	// Insert in reverse path order so the sort has real
	// work to do regardless of map iteration order.
	for i := len(paths) - 1; i >= 0; i-- {
		rawURL := "https://app.example.test/" + paths[i]
		exchanges = append(exchanges,
			covExchange("alice", "POST", 200, rawURL, quiet),
			covExchange("alice", "GET", 200, rawURL, quiet),
			covExchange("alice", "POST", 200, rawURL, loud),
			covExchange("alice", "GET", 200, rawURL, loud),
		)
	}

	entries := Analyze(exchanges)
	if len(entries) != 4*len(paths) {
		t.Fatalf("got %d entries, want %d: %+v",
			len(entries), 4*len(paths), entries)
	}
	type want struct {
		method, template, verdict string
		loud                      bool
	}
	var wants []want
	for _, method := range []string{"GET", "POST"} {
		for _, p := range paths {
			wants = append(wants,
				want{method, "/" + p, VerdictCrossOriginURL, true})
		}
	}
	for _, method := range []string{"GET", "POST"} {
		for _, p := range paths {
			wants = append(wants,
				want{method, "/" + p, VerdictSameOriginURL, false})
		}
	}
	for i, e := range entries {
		w := wants[i]
		if e.Method != w.method || e.Template != w.template ||
			e.Verdict != w.verdict || e.Loud != w.loud {
			t.Fatalf("entries[%d] = %s %s %s loud=%v, want %s %s %s loud=%v",
				i, e.Method, e.Template, e.Verdict, e.Loud,
				w.method, w.template, w.verdict, w.loud)
		}
	}
}

// A protocol-relative literal with no host ("//", its
// backslash form, or an unparseable host) cannot be
// origin-judged: it reads as dynamic, never as a guessed
// same- or cross-origin verdict.
func TestHardeningProtocolRelativeHostless(t *testing.T) {
	pageURL, err := url.Parse("https://app.example.test/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	for _, literal := range []string{"//", `\\`, "//%zz", `\\%zz`} {
		verdict, loud, suffix := classifyURL(literal, pageURL)
		if verdict != VerdictDynamicURL || loud || suffix != "dynamic-url" {
			t.Fatalf("classifyURL(%q) = %s loud=%v %q, want dynamic quiet",
				literal, verdict, loud, suffix)
		}
	}

	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState(null, "", "//")</script>`),
		page("https://app.example.test/settings",
			`<script>history.replaceState(null, "", "//%zz")</script>`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictDynamicURL || e.Loud {
			t.Fatalf("entry = %+v, want quiet dynamic", e)
		}
	}
	shapes := map[string]bool{}
	for _, e := range entries {
		for _, s := range e.Shapes {
			shapes[s] = true
		}
	}
	if !shapes["pushState:dynamic-url"] || !shapes["replaceState:dynamic-url"] {
		t.Fatalf("shapes = %v", shapes)
	}
}

// Default ports: an http page pushing an absolute http
// URL on the same host is same-origin with no port, with
// the explicit :80, and cross-origin on any other port.
// Protocol-relative inherits the http scheme the same way.
func TestHardeningHTTPDefaultPort(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		verdict string
		loud    bool
		shape   string
	}{
		{"absolute no port",
			`<script>history.pushState({}, "", "http://app.example.test/next")</script>`,
			VerdictSameOriginURL, false, "pushState:same-origin:absolute"},
		{"absolute explicit 80",
			`<script>history.pushState({}, "", "http://app.example.test:80/next")</script>`,
			VerdictSameOriginURL, false, "pushState:same-origin:absolute"},
		{"absolute other port",
			`<script>history.pushState({}, "", "http://app.example.test:8080/next")</script>`,
			VerdictCrossOriginURL, true, "pushState:cross-origin:absolute"},
		{"protocol-relative no port",
			`<script>history.pushState({}, "", "//app.example.test/next")</script>`,
			VerdictSameOriginURL, false, "pushState:same-origin:protocol-relative"},
		{"protocol-relative explicit 80",
			`<script>history.pushState({}, "", "//app.example.test:80/next")</script>`,
			VerdictSameOriginURL, false, "pushState:same-origin:protocol-relative"},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			page("http://app.example.test/dashboard", tc.body),
		})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Loud != tc.loud {
			t.Fatalf("%s: entries = %+v", tc.name, entries)
		}
		if len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
			t.Fatalf("%s: shapes = %v, want %s", tc.name, entries[0].Shapes, tc.shape)
		}
	}

	for raw, want := range map[string]string{
		"http://app.example.test/":       "80",
		"https://app.example.test/":      "443",
		"http://app.example.test:8080/":  "8080",
		"https://app.example.test:8443/": "8443",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := effectivePort(u); got != want {
			t.Fatalf("effectivePort(%q) = %q, want %q", raw, got, want)
		}
	}
}

// Escaped quotes inside a state string must not end the
// string early for the argument splitter: commas after
// the escape stay inside the first argument and the URL
// argument is still found and judged.
func TestHardeningEscapedQuoteInState(t *testing.T) {
	parts := splitTopLevel(`{note:'it\'s,here'}, '', '/next'`)
	if len(parts) != 3 || strings.TrimSpace(parts[2]) != `'/next'` {
		t.Fatalf("splitTopLevel escaped quote = %q", parts)
	}
	// An escaped backslash before the closing quote: the
	// quote still closes the string.
	parts = splitTopLevel(`{path:'a\\'}, '', '/next'`)
	if len(parts) != 3 || strings.TrimSpace(parts[2]) != `'/next'` {
		t.Fatalf("splitTopLevel escaped backslash = %q", parts)
	}

	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState({note:'it\'s,here'}, '', '/next')</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginURL ||
		entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "pushState:same-origin:relative" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
}
