package credentialguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 48: code quoted in raw-text / RCDATA / inert
// containers, non-JS script types, src scripts and
// lookalike on* attributes never runs as served, so it
// must stay quiet even on a plain-http page. Real code
// after the inert region, executable script types, real
// handlers, javascript: URLs and iframe srcdoc documents
// still count.
func TestWave48NonExecutableShapesQuiet(t *testing.T) {
	call := `navigator.credentials.get({password:true})`
	quiet := []string{
		`<textarea><script>` + call + `</script></textarea>`,
		`<title><script>` + call + `</script></title>`,
		`<style><script>` + call + `</script></style>`,
		`<template><script>` + call + `</script></template>`,
		`<template><template></template><script>` + call + `</script></template>`,
		`<template><button onclick="` + call + `">x</button></template>`,
		`<noscript><script>` + call + `</script></noscript>`,
		`<xmp><script>` + call + `</script></xmp>`,
		`<iframe><script>` + call + `</script></iframe>`,
		`<noembed><script>` + call + `</script></noembed>`,
		`<noframes><script>` + call + `</script></noframes>`,
		`<plaintext><script>` + call + `</script>`,
		`<svg><![CDATA[<script>` + call + `</script>]]></svg>`,
		`<script type="text/plain">` + call + `</script>`,
		`<script type="application/json">` + call + `</script>`,
		`<script type="importmap">` + call + `</script>`,
		`<script type="speculationrules">` + call + `</script>`,
		`<script type="text/html">` + call + `</script>`,
		`<script src="/app.js">` + call + `</script>`,
		`<script src="">` + call + `</script>`,
		`<button onbanana="` + call + `">x</button>`,
		`<button once="` + call + `">x</button>`,
		`<button>x</button onclick="` + call + `">`,
		`<script>var r = /navigator.credentials.get({password:true})/;</script>`,
		"<script>var s = `navigator.credentials.get({password:true})`;</script>",
		`<script>function f() { return /navigator.credentials.get({password:true})/; }</script>`,
		"<script><!-- " + call + "\nvar x = 1;</script>",
		`<iframe sandbox srcdoc="<script>` + call + `</script>"></iframe>`,
		`<link href="javascript:` + call + `">`,
		`<img src="javascript:` + call + `">`,
	}
	for _, body := range quiet {
		if entries := hardAnalyze("http://app.example.test/x", body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
	loud := []string{
		`<textarea>text</textarea><script>` + call + `</script>`,
		`<template><script>` + call + `</script></template><script>` + call + `</script>`,
		`<script type="module">` + call + `</script>`,
		`<script type=" TEXT/JAVASCRIPT ; charset=utf-8">` + call + `</script>`,
		`<script type="">` + call + `</script>`,
		`<script type="text/ecmascript">` + call + `</script>`,
		`<textarea onclick="` + call + `">text</textarea>`,
		`<a href="javascript:` + call + `">x</a>`,
		`<a href=" JaVaScRiPt&#58;` + call + `">x</a>`,
		`<form action="javascript:` + call + `"></form>`,
		`<a href="javascript:navigator%2Ecredentials%2Eget({password:true})">x</a>`,
		`<button onclick="navigator&#46;credentials&#46;get({password:true})">x</button>`,
		`<script type="text&#47;javascript">` + call + `</script>`,
		`<iframe srcdoc="<script>` + call + `</script>"></iframe>`,
		`<iframe sandbox="allow-scripts" srcdoc="<script>` + call + `</script>"></iframe>`,
	}
	for _, body := range loud {
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Verdict != VerdictGet || entries[0].Hits != 1 {
			t.Fatalf("%q: entries = %+v, want one get", body, entries)
		}
	}
}

// Wave 48: qualified (window/globalThis/self), bracket,
// literal-concat, computed-key and unicode-escape spellings
// are the same API and must count; duplicate keys resolve
// last-wins as in JS; falsy option values request nothing;
// only the federated provider field decides cross-origin;
// a construction in a second argument is evaluated but is
// not what the call stores/requests.
func TestWave48QualifiedBracketConcatEscapeSpellings(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
		shape   string
		hits    int
	}{
		{`<script>globalThis.navigator.credentials.get({password:true})</script>`,
			VerdictGet, "credentials.get:password", 1},
		{`<script>self.navigator.credentials.store(new PasswordCredential({id:'sample-user',password:'sample-value'}))</script>`,
			VerdictPasswordCredential, "credentials.store:password-credential", 1},
		{`<script>(navigator).credentials.get({password:true})</script>`,
			VerdictGet, "credentials.get:password", 1},
		{`<script>window['nav'+'igator']['cred'+'entials']['ge'+'t']({password:true})</script>`,
			VerdictGet, "credentials.get:password", 1},
		{"<script>navigator[`cred`+`entials`].get({'pass'+'word':true})</script>",
			VerdictGet, "credentials.get:password", 1},
		{`<script>window[ "nav" + "igator" ].credentials.get({password:true})</script>`,
			VerdictGet, "credentials.get:password", 1},
		{`<script>new window['Password'+'Credential']({id:'sample-user',password:'sample-value'})</script>`,
			VerdictPasswordCredential, "construct:password-credential", 1},
		{`<script>\u006eavigator.credentials.get({password:true})</script>`,
			VerdictGet, "credentials.get:password", 1},
		{`<script>new \u0050asswordCredential({id:'sample-user',password:'sample-value'})</script>`,
			VerdictPasswordCredential, "construct:password-credential", 1},
		{`<script>navigator?.credentials?.['get']?.({password:true})</script>`,
			VerdictGet, "credentials.get:password", 1},
		{`<script>const c = new PasswordCredential;</script>`,
			VerdictPasswordCredential, "construct:password-credential", 1},
		{`<script>const c = new (window.PasswordCredential)({id:'sample-user',password:'sample-value'});</script>`,
			VerdictPasswordCredential, "construct:password-credential", 1},
		{`<script>const c = new(PasswordCredential)({id:'sample-user',password:'sample-value'});</script>`,
			VerdictPasswordCredential, "construct:password-credential", 1},
		{`<script>navigator.credentials.get({['password']:true,['publicKey']:{}})</script>`,
			VerdictGet, "credentials.get:password", 2},
		{`<script>navigator.credentials.get({['pass'+'word']:true})</script>`,
			VerdictGet, "credentials.get:password", 1},
		{`<script>navigator.credentials.get({password:false,password:true})</script>`,
			VerdictGet, "credentials.get:password", 1},
		{`<script>navigator.credentials.get({password:true,password:false})</script>`,
			VerdictGet, "credentials.get:generic", 1},
		{`<script>navigator.credentials.get({password:(false),publicKey:null,federated:0})</script>`,
			VerdictGet, "credentials.get:generic", 1},
		{`<script>navigator.credentials.get({password:!true})</script>`,
			VerdictGet, "credentials.get:generic", 1},
		{`<script>new FederatedCredential({id:'sample-user',provider:'https://idp.'+'example.test'})</script>`,
			VerdictFederatedCrossOrigin, "construct:federated-cross-origin", 1},
		{`<script>navigator.credentials.get({federated:{providers:['https://app.example.test']},other:{provider:'https://evil.example.test'}})</script>`,
			VerdictGet, "credentials.get:federated", 1},
		{`<script>navigator.credentials.get({provider:'https://evil.example.test',federated:{providers:['https://app.example.test']}})</script>`,
			VerdictGet, "credentials.get:federated", 1},
		{`<script>new FederatedCredential({id:'sample-user',provider:'https://evil.example.test',provider:'https://app.example.test'})</script>`,
			VerdictFederatedCredential, "construct:federated-credential", 1},
	}
	for _, tc := range cases {
		entries := hardAnalyze("https://app.example.test/x", tc.body)
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			entries[0].Hits != tc.hits ||
			!strings.Contains(strings.Join(entries[0].Shapes, ","), tc.shape) {
			t.Fatalf("%q: entries = %+v, want %s %s x%d",
				tc.body, entries, tc.verdict, tc.shape, tc.hits)
		}
	}
	// Second-argument constructions are evaluated, so they
	// inventory as constructs — not as the stored/requested
	// credential.
	entries := hardAnalyze("https://app.example.test/x",
		`<script>navigator.credentials.store(cred, new PasswordCredential({id:'sample-user',password:'sample-value'}))</script>`)
	by := verdicts(entries)
	if by[VerdictStore].Hits != 1 || by[VerdictPasswordCredential].Hits != 1 ||
		by[VerdictPasswordCredential].Shapes[0] != "construct:password-credential" {
		t.Fatalf("second-arg store entries = %+v", entries)
	}
	entries = hardAnalyze("https://app.example.test/x",
		`<script>navigator.credentials.get({password:true}, new FederatedCredential({id:'sample-user',provider:'https://idp.example.test'}))</script>`)
	by = verdicts(entries)
	if by[VerdictGet].Hits != 1 || by[VerdictFederatedCrossOrigin].Hits != 1 {
		t.Fatalf("second-arg get entries = %+v", entries)
	}
}

// Wave 48: lookalike identifiers/receivers and bare
// references stay quiet; every browser loopback spelling
// (inet_aton forms, IPv4-mapped IPv6, percent/fullwidth
// localhost) is a secure context and must not go loud,
// while near-loopback public hosts still do; provider
// hosts canonicalise the same way for same-origin.
func TestWave48LookalikesAndLoopbackSpellings(t *testing.T) {
	quiet := []string{
		`<script>foo.navigator.credentials.get({password:true})</script>`,
		`<script>xwindow.navigator.credentials.get({password:true})</script>`,
		`<script>windowx.navigator.credentials.get({password:true})</script>`,
		`<script>globalThisx.navigator.credentials.get({password:true})</script>`,
		`<script>navigator.credentialsx.get({password:true})</script>`,
		`<script>navigator.credentials.getx({password:true})</script>`,
		`<script>navigator.credentials.getter({password:true})</script>`,
		`<script>new PasswordCredentialx({id:'sample-user'})</script>`,
		`<script>new foo.PasswordCredential({id:'sample-user'})</script>`,
		`<script>new window.PasswordCredentialx({id:'sample-user'})</script>`,
		`<script>new PasswordCredential.foo({id:'sample-user'})</script>`,
		`<script>PasswordCredential({id:'sample-user',password:'sample-value'})</script>`,
		`<script>const x = PasswordCredential;</script>`,
		`<script>const g = navigator.credentials.get;</script>`,
		`<script>const s = navigator.credentials.store;</script>`,
		`<script>anew PasswordCredential({id:'sample-user'})</script>`,
		`<script>foo.new PasswordCredential({id:'sample-user'})</script>`,
	}
	for _, body := range quiet {
		if entries := hardAnalyze("http://app.example.test/x", body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`<script>navigator.credentials.get({passWord:true})</script>`,
		`<script>navigator.credentials.get({passwordish:true})</script>`,
	} {
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Shapes[0] != "credentials.get:generic" {
			t.Fatalf("%q: entries = %+v, want generic get", body, entries)
		}
	}
	body := `<script>navigator.credentials.get({password:true})</script>`
	for _, rawURL := range []string{
		"http://127.1/x", "http://127.0.1/x", "http://0x7f000001/x",
		"http://2130706433/x", "http://0177.0.0.1/x", "http://0x7f000000/x",
		"http://[::ffff:127.0.0.1]/x", "http://[0:0:0:0:0:0:0:1]/x",
		"http://%6cocalhost/x", "http://ｌocalhost/x",
		"http://app。localhost/x", "http://sub.localhost./x",
	} {
		entries := hardAnalyze(rawURL, body)
		if len(entries) != 1 || entries[0].Loud {
			t.Fatalf("%s: entries = %+v, want quiet loopback", rawURL, entries)
		}
	}
	for _, rawURL := range []string{
		"http://128.0.0.1/x", "http://0x80000001/x",
		"http://2147483648/x", "http://127.0.0.1.evil.example.test/x",
		"http://localhost.evil.example.test/x", "http://evillocalhost/x",
		"http://[::ffff:128.0.0.1]/x",
	} {
		entries := hardAnalyze(rawURL, body)
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("%s: entries = %+v, want loud", rawURL, entries)
		}
	}
	// Provider canonicalisation: percent-encoded and
	// inet_aton spellings of the page host are same-origin;
	// an out-of-range port is not a usable provider URL.
	same := []struct{ page, provider string }{
		{"https://app.example.test/x", "https://%61pp.example.test/idp"},
		{"http://127.0.0.1/x", "http://127.1/idp"},
		{"https://app.example.test/x", "https://evil.example.test:99999/idp"},
	}
	for _, tc := range same {
		entries := hardAnalyze(tc.page,
			`<script>new FederatedCredential({id:'sample-user',provider:'`+tc.provider+`'})</script>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCredential {
			t.Fatalf("%s provider %s: entries = %+v, want same-origin federated",
				tc.page, tc.provider, entries)
		}
	}
}

// Wave 48: padded identity/method spellings aggregate,
// control/format characters cannot inject lines into a
// Detail, credential values and URL secrets never appear
// in any output field, and reversed input is identical.
func TestWave48AggregationInjectionDeterminismLeak(t *testing.T) {
	body := `<script>navigator.credentials.get({password:true})</script>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: body},
		{IdentityLabel: "\talice\n", Method: "GE\nT", Status: 201,
			URL: "https://app.example.test/login", ResponseBody: body},
		{IdentityLabel: "alice\nFAKE loud entry", Method: "GET", Status: 200,
			URL:          "https://app.example.test/log%0aFAKE%0dentry/login",
			ResponseBody: body},
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 aggregated", entries)
	}
	for _, e := range entries {
		if strings.ContainsAny(e.Detail(), "\n\r") ||
			strings.ContainsAny(e.Template, "\n\r") {
			t.Fatalf("detail/template carries a line break: %q %q",
				e.Detail(), e.Template)
		}
		for _, id := range e.Identities {
			if strings.ContainsAny(id, "\n\r\t,") || id != strings.TrimSpace(id) {
				t.Fatalf("identity not normalised: %q", id)
			}
		}
	}
	aggregated := false
	for _, e := range entries {
		if e.Method == "GET" && e.Hits == 3 &&
			reflect.DeepEqual(e.Identities, []string{"alice"}) {
			aggregated = true
		}
	}
	if !aggregated {
		t.Fatalf("padded spellings did not aggregate: %+v", entries)
	}

	secrets := []string{
		"sample-password-value", "sample-user-id",
		"idp-secret.example.test", "sample-query-token",
		"sample-fragment-token", "sample-userinfo-secret",
		"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
	}
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://user:sample-userinfo-secret@app.example.test/reset/" +
			"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6" +
			"?token=sample-query-token#sample-fragment-token",
		ResponseBody: `<script>navigator.credentials.store(new PasswordCredential(` +
			`{id:'sample-user-id',password:'sample-password-value'}));` +
			`new FederatedCredential({id:'sample-user-id',` +
			`provider:'https://idp-secret.example.test'})</script>`,
	}})
	if len(entries) == 0 {
		t.Fatalf("secret-shape entries = %+v, want some", entries)
	}
	for _, e := range entries {
		blob := e.Detail() + "|" + e.Template + "|" + e.Method + "|" +
			strings.Join(e.Identities, ",") + "|" + strings.Join(e.Shapes, ",")
		for _, secret := range secrets {
			if strings.Contains(blob, secret) {
				t.Fatalf("output leaks %q: %s", secret, blob)
			}
		}
	}

	mixed := []models.Exchange{
		{IdentityLabel: "bob", Method: "POST", Status: 201,
			URL: "http://app.example.test/zeta", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/alpha",
			ResponseBody: `<button onclick="` + `navigator.credentials.get({password:true})` + `" onmouseover="navigator.credentials.store(cred)">x</button>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/alpha", ResponseBody: body},
	}
	reversed := []models.Exchange{mixed[2], mixed[1], mixed[0]}
	if forward, backward := Analyze(mixed), Analyze(reversed); !reflect.DeepEqual(forward, backward) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", forward, backward)
	}
}

// Wave 48: empty/malformed/huge inputs never panic and
// keep known verdicts; status boundaries are exact; the
// keyword prefilter must not skip escape/concat spellings
// hiding in a large benign body.
func TestWave48EmptyMalformedHugeBoundaries(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	if entries := Analyze([]models.Exchange{{}}); len(entries) != 0 {
		t.Fatalf("empty exchange entries = %+v", entries)
	}
	body := `<script>navigator.credentials.get({password:true})</script>`
	for status, want := range map[int]int{199: 0, 200: 1, 299: 1, 300: 0} {
		entries := Analyze([]models.Exchange{
			covExchange("alice", "GET", status, "https://app.example.test/x", body)})
		if len(entries) != want {
			t.Fatalf("status %d: entries = %+v, want %d", status, entries, want)
		}
	}
	known := map[string]bool{
		VerdictInsecureContext: true, VerdictPasswordCredential: true,
		VerdictFederatedCrossOrigin: true, VerdictFederatedCredential: true,
		VerdictGet: true, VerdictStore: true,
	}
	malformed := []string{
		"", "<", "<script", "<script>navigator.credentials.get({password:true}",
		"<script>var s = 'unterminated navigator.credentials.get({password:true})</script>",
		"<script>/* unterminated navigator.credentials.get({password:true})",
		"<script>var t = `unterminated ${navigator.credentials.get({password:true})}</script>",
		"<script>var r = /unterminated navigator.credentials.get({password:true})</script>",
		"\xff\xfe<script>navigator.credentials.get({password:true})</script>",
		"\x00\x00<script>\x00navigator.credentials.get({password:true})\x00</script>",
		"<script>navigator.credentials.get(</script>",
		"<script>new PasswordCredential(</script>",
		strings.Repeat("<div><span>", 5000),
		strings.Repeat("var x = 'aaaaaaaaaaaaaaaa';", 20000),
	}
	for _, bad := range malformed {
		for _, e := range hardAnalyze("https://app.example.test/x", bad) {
			if !known[e.Verdict] || strings.ContainsAny(e.Detail(), "\n\r") {
				t.Fatalf("malformed %q: entry = %+v", bad[:min(len(bad), 60)], e)
			}
		}
	}
	// Escape/concat spellings after a large benign prefix
	// still count (prefilter must not skip them).
	huge := "<script>" + strings.Repeat("var x = 1;", 20000) +
		`window[ "nav" + "igator" ].credentials.get({password:true});` +
		`\u006eavigator.credentials.store(cred);</script>`
	entries := hardAnalyze("https://app.example.test/x", huge)
	by := verdicts(entries)
	if by[VerdictGet].Hits != 1 || by[VerdictStore].Hits != 1 {
		t.Fatalf("huge entries = %+v", entries)
	}
	// A call before the scan cap counts once however much
	// benign tail follows.
	entries = hardAnalyze("https://app.example.test/x",
		body+strings.Repeat("x", maxBodyScan))
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("capped entries = %+v", entries)
	}
}
