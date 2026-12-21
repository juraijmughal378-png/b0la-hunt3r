package workerguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 8 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes, confirmed failing first where noted.
// (Code quoted inside a string literal is still counted, as in
// earlier waves; comments are not code and must not count.)

// Worker identifiers are case-sensitive and receiver-exact,
// while global-object, bracket, optional-chain and
// escape-spelled constructions a browser runs still inventory.
func TestHardeningConstructorSpellings(t *testing.T) {
	for _, body := range []string{
		`new foo.Worker("https://cdn.other.test/w.js")`,
		`new $Worker("https://cdn.other.test/w.js")`,
		`new Worker2("https://cdn.other.test/w.js")`,
		`NEW Worker("https://cdn.other.test/w.js")`,
		`new worker("https://cdn.other.test/w.js")`,
		`// new Worker("http://cdn.other.test/w.js")`,
		`/* new Worker("http://cdn.other.test/w.js") */`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`new self.Worker("/w.js")`,
		`new globalThis.Worker("/w.js")`,
		`new top.SharedWorker("/w.js")`,
		`new window["Worker"]("/w.js")`,
		`new window?.Worker("/w.js")`,
		"new\u00a0Worker(\"/w.js\")",
		`new /*gate*/ Worker("/w.js")`,
		`new Work\u0065r("/w.js")`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		if _, ok := verdicts(entries)[VerdictSameOriginScript]; !ok {
			t.Errorf("body %q entries = %+v, want same-origin", body, entries)
		}
	}
}

// Literal values are decoded and URLs get browser cleanup:
// escapes, backslash authorities, tab-in-scheme and leading
// C0 controls resolve as a browser resolves them; default
// ports (with leading zeros) and a trailing dot are the same
// origin, a non-default port is not.
func TestHardeningLiteralAndURLCleanup(t *testing.T) {
	cases := []struct{ body, want string }{
		{`new Worker("https:\\\\cdn.other.test\\w.js")`, VerdictCrossOriginScript},
		{`new Worker("\\/\\/cdn.other.test/w.js")`, VerdictCrossOriginScript},
		{`new Worker("\x68ttps://cdn.other.test/w.js")`, VerdictCrossOriginScript},
		{"new Worker(\"ht\\ttps://cdn.other.test/w.js\")", VerdictCrossOriginScript},
		{"new Worker(\"\x01https://cdn.other.test/w.js\")", VerdictCrossOriginScript},
		{`new Worker("https://app.example.test:443/w.js")`, VerdictSameOriginScript},
		{`new Worker("https://app.example.test:0443/w.js")`, VerdictSameOriginScript},
		{`new Worker("https://app.example.test./w.js")`, VerdictSameOriginScript},
		{`new Worker("https://app.example.test:8443/w.js")`, VerdictCrossOriginScript},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", tc.body),
		})
		if _, ok := verdicts(entries)[tc.want]; !ok {
			t.Errorf("body %q entries = %+v, want %s", tc.body, entries, tc.want)
		}
	}
}

// Loopback http is a secure context in all its spellings:
// the whole 127/8 range, WHATWG IPv4 forms and trailing-dot
// localhost, judged canonically against the page host.
func TestHardeningLoopbackForms(t *testing.T) {
	for _, tc := range []struct{ pageURL, body string }{
		{"http://127.0.0.1/app", `new Worker("http://127.1/w.js")`},
		{"http://127.0.0.2/app", `new Worker("/w.js")`},
		{"http://localhost./app", `new Worker("http://localhost/w.js")`},
		{"http://[::1]/app", `new Worker("http://[0:0::1]/w.js")`},
	} {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		if len(entries) != 1 || entries[0].Loud {
			t.Errorf("%s %q entries = %+v, want quiet", tc.pageURL, tc.body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`new Worker("http://127.0.0.1.evil.example.test/w.js")`),
	})
	if _, ok := verdicts(entries)[VerdictHTTPScript]; !ok {
		t.Fatalf("lookalike entries = %+v, want http loud", entries)
	}
}

// Literal concatenation is the joined value; a literal glued
// to a dynamic part is not guessed, because the dynamic part
// can carry an @authority or a different path.
func TestHardeningConcatenation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`new Worker("https://cdn.other.test" + "/w.js")`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginScript]; !ok {
		t.Fatalf("concat entries = %+v, want cross-origin", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`new Worker("https://app.example.test" + "@evil.example.test/w.js")`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginScript]; !ok {
		t.Fatalf("userinfo concat entries = %+v, want cross-origin", entries)
	}
	for _, body := range []string{
		`new Worker("https://app.example.test" + suffix)`,
		`new Worker("/workers/" + name)`,
		`new Worker("https://cdn.other.test/" + name)`,
	} {
		entries = Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
}

// createObjectURL on the global URL object is a blob worker;
// another object's method is not. Huge input stays bounded.
func TestHardeningCreateObjectURLAndHuge(t *testing.T) {
	for _, body := range []string{
		`new Worker(self.URL.createObjectURL(blob))`,
		`new Worker(globalThis.URL.createObjectURL(blob))`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		if _, ok := verdicts(entries)[VerdictInlineScript]; !ok {
			t.Errorf("body %q entries = %+v, want inline", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`new Worker(foo.URL.createObjectURL(blob))`),
	})
	if len(entries) != 0 {
		t.Fatalf("foo.URL entries = %+v, want none", entries)
	}
	body := strings.Repeat(`new Worker(scriptUrl);`, 4000) +
		`new Worker("/w.js")`
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/app", body),
	})
	if e, ok := verdicts(entries)[VerdictSameOriginScript]; !ok || e.Hits != 1 {
		t.Fatalf("huge entries = %+v, want one same-origin", entries)
	}
}

// Direct edges of literal decoding and URL cleanup.
func TestHardeningLiteralAndCleanupEdges(t *testing.T) {
	for body, want := range map[string]string{
		`"\x41B"`: "AB", `"\101"`: "A", `"a\
b"`: "ab", "`a${x}b`": "",
		`"unterminated`: "", `123`: "",
	} {
		got, _, ok := parseJSString(body, 0)
		if want == "" && ok {
			t.Errorf("parseJSString(%q) = %q, want reject", body, got)
		}
		if want != "" && (!ok || got != want) {
			t.Errorf("parseJSString(%q) = %q,%v want %q", body, got, ok, want)
		}
	}
	if _, _, ok := parseLiteralConcat(`"a" + suffix`, 0); ok {
		t.Fatalf("glued dynamic accepted")
	}
	if got, _, ok := parseLiteralConcat(`"a" + 'b' + `+"`c`", 0); !ok || got != "abc" {
		t.Fatalf("concat = %q,%v", got, ok)
	}
	for ref, want := range map[string]string{
		"https:/cdn.other.test/w.js":   "https://cdn.other.test/w.js",
		"https:///cdn.other.test/w.js": "https://cdn.other.test/w.js",
		"////cdn.other.test/w.js":      "//cdn.other.test/w.js",
		"/w.js":                        "/w.js",
		"workers/w.js":                 "workers/w.js",
	} {
		if got := cleanURLRef(ref); got != want {
			t.Errorf("cleanURLRef(%q) = %q, want %q", ref, got, want)
		}
	}
}

// Direct edges of the shared JS view / host canonicalisation.
func TestHardeningJSViewEdges(t *testing.T) {
	if got := codeView(`const r = /x\/y/; a();`); strings.Contains(got, `x\/y`) {
		t.Fatalf("regex literal not blanked: %q", got)
	}
	if got := codeView(`a / b; c();`); !strings.Contains(got, "c()") {
		t.Fatalf("division hid code: %q", got)
	}
	if got := codeView("a\u2003b"); got != "a b" {
		t.Fatalf("unicode whitespace = %q", got)
	}
	if got := codeView(`<!-- x() --> y();`); strings.Contains(got, "x()") {
		t.Fatalf("html comment not blanked: %q", got)
	}
	for host, want := range map[string]string{
		"0177.0.0.1": "127.0.0.1", "127.1": "127.0.0.1",
		"256.0.0.1": "256.0.0.1", "APP.example.test.": "app.example.test",
	} {
		if got := canonicalHost(host); got != want {
			t.Errorf("canonicalHost(%q) = %q, want %q", host, got, want)
		}
	}
	if !isLoopbackCanonical("127.0.0.2") ||
		isLoopbackCanonical("127.0.0.1.evil.example.test") ||
		!isLoopbackCanonical("dev.localhost.") {
		t.Fatalf("isLoopbackCanonical edge mismatch")
	}
}
