package jsonpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 40: reflection shapes a JS engine really
// executes (block/line comments, unicode-escaped
// identifiers) count; a semicolon after the name is not a
// call. Semicolon query separators and backslash sensitive
// paths judge as servers/browsers read them.

func TestWave40ReflectionCommentAndEscapeShapes(t *testing.T) {
	yes := []struct{ url, body string }{
		{"https://app.example.test/api/w?callback=cb1", `/*guard*/cb1({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", "// guard\ncb1({\"ok\":true})"},
		{"https://app.example.test/api/w?callback=cb1", `cb1/*x*/({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `\u0063b1({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `cb\u0031({"ok":true})`},
		{"https://app.example.test/api/w?callback=app.cb1", `app.\u0063b1({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `/*a*//*b*/;cb1({"ok":true})`},
	}
	for _, tc := range yes {
		entries := Analyze([]models.Exchange{
			exchange(tc.url, "text/plain", tc.body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected {
			t.Fatalf("body %q entries = %+v, want reflected", tc.body, entries)
		}
	}
	no := []string{
		`cb1;({"ok":true})`,         // statement, then a block: not a call
		`cb1 /*unterminated ({}`,    // comment swallows the paren
		`/*unterminated cb1({})`,    // comment swallows everything
		"// cb1({})\n{\"ok\":true}", // call inside a line comment
		`\u0063b12({"ok":true})`,    // longer identifier
		`xcb1({"ok":true})`,         // different identifier
	}
	for _, body := range no {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test/api/w?callback=cb1", "text/plain", body)})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
}

func TestWave40QuerySeparatorShapes(t *testing.T) {
	// Semicolon is a parameter separator to many servers.
	entries := Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/w?x=1;callback=cb1",
		"application/javascript", `cb1({})`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJavaScript {
		t.Fatalf("semicolon separator entries = %+v", entries)
	}
	// Callback in the fragment or inside another value is
	// not a parameter.
	for _, rawURL := range []string{
		"https://app.example.test/api/w?x=1#callback=cb1",
		"https://app.example.test/api/w?next=callback%3Dcb1",
		"https://app.example.test/api/w?callbackx=cb1",
		"https://app.example.test/api/w?xcallback=cb1",
	} {
		entries := Analyze([]models.Exchange{exchange(
			rawURL, "application/javascript", `cb1({})`)})
		if len(entries) != 0 {
			t.Fatalf("url %s entries = %+v, want none", rawURL, entries)
		}
	}
}

func TestWave40SensitiveBackslashPaths(t *testing.T) {
	for path, sensitive := range map[string]bool{
		`/api\account`:    true,
		"/api%5caccount":  true,
		"/api/account":    true,
		"/api/accountant": false,
		`/api\meeting`:    false,
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test"+path+"?callback=cb1",
			"application/json", `{"ok":true}`)})
		_, found := verdicts(entries)[VerdictCallbackSensitive]
		if found != sensitive {
			t.Fatalf("path %s sensitive=%v entries=%+v", path, sensitive, entries)
		}
	}
}

func TestWave40IdentityMethodTemplatePadding(t *testing.T) {
	mk := func(id, method string) models.Exchange {
		ex := exchange("https://app.example.test/api/wid%0Agets?callback=cb1",
			"application/javascript", `cb1({})`)
		ex.IdentityLabel, ex.Method = id, method
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get "), mk("alice\nFAKE loud", "G\x00ET"), mk("", "GET")})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Template, "\n") {
		t.Fatalf("injection: %q %q", entries[0].Detail(), entries[0].Template)
	}
}

func TestWave40HugeMalformedSecret(t *testing.T) {
	for _, body := range []string{"", "\x00\xff", "/*",
		strings.Repeat("/*x*/", 40000) + `cb1({})`,
		strings.Repeat(";", 100000)} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test/api/w?callback=cb1", "text/plain", body)})
		_ = entries // must not panic or hang
	}
	entries := Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/w?callback=SECRETcbname",
		"text/plain", `SECRETcbname({"token":"SECRETVALUE"})`)})
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), "SECRET") {
		t.Fatalf("secret leak entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{exchange(
		"://bad?callback=cb1", "application/javascript", `cb1({})`)}); len(entries) != 0 {
		// Malformed URL: either skipped or templated to /;
		// never a crash and never the raw URL in output.
		for _, e := range entries {
			if strings.Contains(e.Detail(), "bad?callback") {
				t.Fatalf("raw url leaked: %s", e.Detail())
			}
		}
	}
}
