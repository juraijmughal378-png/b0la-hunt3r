package storageguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const wave61URL = "https://app.example.test/app.js"
const wave61Call = `localStorage.setItem("auth_token", v)`

// Wave 61: JS spelled inside raw-text/RCDATA elements,
// template (nested), noscript, plaintext, lookalike
// handler attributes, closing-tag handlers, regex
// literals after keywords, Annex-B comments and a
// hashbang line never executes. Member lookalikes
// (foo.localStorage), longer identifiers and shadowed
// local declarations are not the global storage object,
// and a sandboxed srcdoc without allow-scripts is inert.
func TestWave61NonExecutableQuiet(t *testing.T) {
	bodies := []string{
		`<textarea><script>` + wave61Call + `</script></textarea>`,
		`<title><script>` + wave61Call + `</script></title>`,
		`<style><script>` + wave61Call + `</script></style>`,
		`<xmp><script>` + wave61Call + `</script></xmp>`,
		`<template><template><script>` + wave61Call +
			`</script></template></template><p>x</p>`,
		`<noscript><script>` + wave61Call + `</script></noscript>`,
		`<plaintext><script>` + wave61Call + `</script>`,
		`<div once="` + wave61Call + `" onbanana="` + wave61Call + `"></div>`,
		`<div></div onclick="` + wave61Call + `">`,
		`<script>function f(){ return /` + wave61Call + `/; }</script>`,
		`<script>var t = typeof /` + wave61Call + `/;</script>`,
		"<script><!-- " + wave61Call + "\nvar x = 1;</script>",
		"<script>var x = 1;\n--> " + wave61Call + "\n</script>",
		"#!node " + wave61Call + "\nvar x = 1;",
		`<script type="application/json">` + wave61Call + `</script>`,
		`<script type="importmap">` + wave61Call + `</script>`,
		`<script src="/x.js">` + wave61Call + `</script>`,
		`<script>foo.localStorage.setItem("auth_token", v);` +
			`foo.window.localStorage.setItem("auth_token", v);` +
			`localStorage2.setItem("auth_token", v);</script>`,
		`<script>const localStorage = fake;` + wave61Call + `;</script>`,
		`<script>function f(localStorage){` + wave61Call + `;}</script>`,
		`<script>const window = fake; window.localStorage.setItem("auth_token", v);</script>`,
		`<iframe sandbox srcdoc="<script>` + wave61Call + `</script>"></iframe>`,
		`<iframe sandbox="allow-same-origin" srcdoc="<script>` + wave61Call + `</script>"></iframe>`,
		`<div href="javascript:` + wave61Call + `"></div>`,
		`<script>const {localStorage: ls} = foo; ls.setItem("auth_token", v);</script>`,
		`<script>ls.setItem("auth_token", v); const ls = localStorage;</script>`,
		`<script>const {setItem} = localStorage; setItem("auth_token", v);</script>`,
	}
	for i, body := range bodies {
		if entries := hardAnalyze(wave61URL, body); len(entries) != 0 {
			t.Fatalf("body %d %q: entries = %+v, want none", i, body, entries)
		}
	}
	// A shadowed bare name does not hide the qualified
	// global spelling.
	entries := hardAnalyze(wave61URL,
		`<script>const localStorage = fake;`+
			`window.localStorage.setItem("auth_token", v);</script>`)
	if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("qualified past shadow: entries = %+v, want 1 loud", entries)
	}
	// Reassignment away from storage ends an alias; the
	// one use while it pointed at storage still counts.
	entries = hardAnalyze(wave61URL,
		`<script>let ls = localStorage; ls.setItem("auth_token", v);`+
			`ls = fake; ls.setItem("auth_token", v);</script>`)
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("alias reassignment: entries = %+v, want 1 hit", entries)
	}
}

// Wave 61: qualified, bracket, bracket-concat, optional
// chain, unicode-escaped, aliased, destructured and
// call/apply spellings are the same write; handler
// attributes, javascript: URLs and script-allowed srcdoc
// execute.
func TestWave61RealSpellingsCount(t *testing.T) {
	body := `<script>` +
		`window.localStorage.setItem("auth_token", v);` +
		`self.localStorage.setItem("auth_token", v);` +
		`globalThis.localStorage.setItem("auth_token", v);` +
		`window['localStorage'].setItem("auth_token", v);` +
		`window['local'+'Storage'].setItem("auth_token", v);` +
		`window?.localStorage.setItem("auth_token", v);` +
		`window?.['localStorage'].setItem("auth_token", v);` +
		`localStorage?.setItem("auth_token", v);` +
		`localStorage?.['setItem']?.("auth_token", v);` +
		`\u006cocalStorage.setItem("auth_token", v);` +
		`const ls = localStorage; ls.setItem("auth_token", v);` +
		`const ls2 = ls; ls2.token = v;` +
		`const {localStorage: ls3} = window; ls3['secret'] = v;` +
		`localStorage.setItem.call(localStorage, "auth_token", v);` +
		`localStorage.setItem.apply(localStorage, ["auth_token", v]);` +
		`const s = localStorage.setItem; s.call(localStorage, "auth_token", v);` +
		`const {sessionStorage} = window; sessionStorage.setItem("auth_token", v);` +
		`</script>` +
		`<button onclick='localStorage.setItem("auth_token", v)'>x</button>` +
		`<a href="javascript:localStorage.setItem('auth_token', v)">x</a>` +
		`<iframe srcdoc="<script>localStorage.setItem(&quot;auth_token&quot;, v)</script>"></iframe>` +
		`<iframe sandbox="allow-scripts" srcdoc="<script>localStorage.setItem(&quot;auth_token&quot;, v)</script>"></iframe>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 20 {
		t.Fatalf("local = %+v, entries = %+v, want 20 loud hits", e, entries)
	}
	if e := by[VerdictSessionSensitiveKey]; e.Loud || e.Hits != 1 {
		t.Fatalf("session = %+v, want 1 quiet hit", e)
	}
}

// Wave 61: loopback spellings (including inet_aton,
// IPv6, *.localhost, trailing dot and percent-encoded
// hosts) are inventoried quietly, never loud; a public
// http host and a lookalike suffix host stay loud.
// Padded identity/method spellings aggregate, empty
// identity is kept as "", and reversed input order
// yields the identical result (loud wins on merge).
func TestWave61LoopbackIdentityMethod(t *testing.T) {
	loopback := []string{
		"http://127.0.0.1/app.js", "http://127.1/app.js",
		"http://0x7f000001/app.js", "http://2130706433/app.js",
		"http://0177.0.0.1/app.js", "http://[::1]/app.js",
		"http://[::ffff:127.0.0.1]/app.js",
		"http://localhost./app.js", "http://app.localhost/app.js",
		"http://%31%32%37.0.0.1/app.js", "http://local%68ost/app.js",
		"https://localhost/app.js",
	}
	for _, raw := range loopback {
		entries := hardAnalyze(raw, wave61Call+";")
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Verdict != VerdictLocalSensitiveKey {
			t.Fatalf("%s: entries = %+v, want 1 quiet local entry", raw, entries)
		}
	}
	for _, raw := range []string{
		"http://app.example.test/app.js",
		"http://127.0.0.1.evil.example/app.js",
		"http://localhost.evil.example/app.js",
	} {
		entries := hardAnalyze(raw, wave61Call+";")
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("%s: entries = %+v, want 1 loud entry", raw, entries)
		}
	}

	exchanges := []models.Exchange{
		covExchange(" alice ", " post ", 200, wave61URL, wave61Call+";"),
		covExchange("alice\u200b", "POST", 200, wave61URL, wave61Call+";"),
		covExchange("alice\nFAKE", "P OST", 200, wave61URL, wave61Call+";"),
		covExchange("", "POST", 200, wave61URL, wave61Call+";"),
		// Same template/method/verdict from loopback must
		// not downgrade the merged loud entry.
		covExchange("alice", "POST", 200,
			"http://localhost/app.js", wave61Call+";"),
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 5 ||
		entries[0].Method != "POST" {
		t.Fatalf("entries = %+v, want 1 merged loud POST entry, 5 hits", entries)
	}
	if strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Detail(), "\u200b") {
		t.Fatalf("detail carries injection/padding: %q", entries[0].Detail())
	}
	foundEmpty, foundAlice := false, false
	for _, id := range entries[0].Identities {
		foundEmpty = foundEmpty || id == ""
		foundAlice = foundAlice || id == "alice"
	}
	if !foundEmpty || !foundAlice {
		t.Fatalf("identities = %q, want \"\" and alice present", entries[0].Identities)
	}
	reversed := make([]models.Exchange, len(exchanges))
	for i, ex := range exchanges {
		reversed[len(exchanges)-1-i] = ex
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, entries) {
		t.Fatalf("reversed = %+v, want %+v", got, entries)
	}
}

// Wave 61: secrets in userinfo, query, matrix params,
// token-shaped or control-bearing path segments and the
// stored key/value never reach Template, Shapes or
// Detail, and no Detail line can be injected.
func TestWave61SecretsNeverLeak(t *testing.T) {
	const secret = "s3cr3tvalue1234567890"
	urls := []string{
		"https://user:" + secret + "@app.example.test/app.js?token=" + secret,
		"https://app.example.test/app.js;jsessionid=" + secret,
		"https://app.example.test/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + secret + "/app.js",
		"https://app.example.test/x%0a" + secret + "/app.js",
		"https://app.example.test/token=" + secret + "/app.js",
	}
	for _, raw := range urls {
		entries := hardAnalyze(raw,
			`localStorage.setItem("auth_token", "`+secret+`");`)
		if len(entries) != 1 {
			t.Fatalf("%s: entries = %+v", raw, entries)
		}
		e := entries[0]
		blob := e.Template + " " + strings.Join(e.Shapes, " ") + " " + e.Detail()
		if strings.Contains(blob, secret) || strings.Contains(blob, "auth_token") ||
			strings.Contains(e.Detail(), "\n") {
			t.Fatalf("%s: output leaks: template %q detail %q", raw, e.Template, e.Detail())
		}
	}
}

// Wave 61: pathological bodies stay bounded — deeply
// nested template literals, many comments, a huge
// identifier, many bracket-concat parts and repeated
// unterminated unicode escapes complete and still find
// the real call after them.
func TestWave61BoundedPathological(t *testing.T) {
	nested := strings.Repeat("`${", 5000) + "1" + strings.Repeat("}`", 5000)
	bodies := []string{
		`<script>var s = ` + nested + `;` + wave61Call + `;</script>`,
		`<script>` + strings.Repeat("/* x */", 20000) + wave61Call + `;</script>`,
		`<script>var ` + strings.Repeat("a", 100000) + ` = 1;` + wave61Call + `;</script>`,
		`<script>window[` + strings.Repeat(`'a'+`, 20000) + `'b'].x = 1;` +
			wave61Call + `;</script>`,
		`<script>var s = "` + strings.Repeat(`\u{`, 20000) + `";` + wave61Call + `;</script>`,
		`<script>` + strings.Repeat("<!-- x\n", 20000) + wave61Call + `;</script>`,
		`<template>` + strings.Repeat("<template>", 5000) + wave61Call,
	}
	for i, body := range bodies {
		entries := hardAnalyze(wave61URL, body)
		if i == len(bodies)-1 {
			if len(entries) != 0 {
				t.Fatalf("body %d: entries = %+v, want none (inert template)", i, entries)
			}
			continue
		}
		if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 1 {
			t.Fatalf("body %d: entries = %+v, want 1 loud hit", i, entries)
		}
	}
	if entries := Analyze([]models.Exchange{
		page(wave61URL, strings.Repeat("x", 1<<20)),
		page(wave61URL, ""),
		page("://bad", wave61Call),
	}); len(entries) != 0 {
		t.Fatalf("huge/empty/malformed: entries = %+v", entries)
	}
}
