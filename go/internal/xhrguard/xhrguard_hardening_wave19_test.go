package xhrguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const wave19Evil = `"https://evil.example.test/"`

func wave19Verdicts(body string) map[string]Entry {
	return verdicts(Analyze([]models.Exchange{
		page("https://app.example.test/", body),
	}))
}

// Wave 19: withCredentials value spellings a browser
// evaluates as truthy — negations inside parentheses,
// overflowing numeric literals — and logical assignment
// with its real semantics (||= sets, &&= clears, ??=
// never assigns on a boolean attribute).
func TestWave19WithCredentialsSpellings(t *testing.T) {
	loud := []string{
		`x.withCredentials = (!false);`,
		`x.withCredentials = ((!!1));`,
		`x.withCredentials = !((0));`,
		`x.withCredentials = !(!true);`,
		`x.withCredentials = 1e999;`, // Infinity
		`x.withCredentials = 0x100000000000000000;`,
		`x.withCredentials = 0b1` + strings.Repeat("0", 70) + `;`,
		`x.withCredentials ||= true;`,
		`x.withCredentials = true; x.withCredentials ||= false;`,
		`x.withCredentials = true; x.withCredentials ??= false;`,
		`x.withCredentials = true; x.withCredentials &&= true;`,
	}
	for _, assign := range loud {
		by := wave19Verdicts(`<script>x.open("GET",` + wave19Evil + `); ` + assign + `</script>`)
		if _, ok := by[VerdictCredentialedCrossOrigin]; !ok {
			t.Fatalf("%s: not credentialed: %+v", assign, by)
		}
	}
	quiet := []string{
		`x.withCredentials = !(!0);`,
		`x.withCredentials = (false);`,
		`x.withCredentials = 1e-999;`, // underflows to 0
		`x.withCredentials = 0x0;`,
		`x.withCredentials ??= true;`, // boolean attr is never nullish
		`x.withCredentials &&= true;`, // prior false stands
		`x.withCredentials = true; x.withCredentials &&= false;`,
		`x.withCredentials = true; x.withCredentials &&= maybe();`,
		`x.withCredentials ||= false;`,
	}
	for _, assign := range quiet {
		by := wave19Verdicts(`<script>x.open("GET",` + wave19Evil + `); ` + assign + `</script>`)
		if _, ok := by[VerdictCredentialedCrossOrigin]; ok {
			t.Fatalf("%s: wrongly credentialed: %+v", assign, by)
		}
		if _, ok := by[VerdictCrossOrigin]; !ok {
			t.Fatalf("%s: cross-origin call lost: %+v", assign, by)
		}
	}
}

// Wave 19: executable code in an iframe srcdoc document
// and in javascript: URLs on navigable elements runs;
// the same spelling on img/link/script src, inside a
// template, or as srcdoc plain text does not. srcdoc
// wins over an iframe src.
func TestWave19SrcdocAndJavascriptURLs(t *testing.T) {
	loudCall := `x.open('GET','https://evil.example.test/');x.withCredentials=true;`
	loud := []string{
		`<iframe srcdoc="&lt;script&gt;` + loudCall + `&lt;/script&gt;"></iframe>`,
		`<iframe src="javascript:` + loudCall + `"></iframe>`,
		`<a href="javascript:` + loudCall + `">x</a>`,
		"<a href=\"  JaVaScRiPt:" + loudCall + `">x</a>`,
		"<a href=\"java\tscript:" + loudCall + `">x</a>`,
		`<a href="javascript:x.open(%27GET%27,%27https://evil.example.test/%27);x.withCredentials=true">x</a>`,
		`<form action="javascript:` + loudCall + `"></form>`,
		`<button formaction="javascript:` + loudCall + `">go</button>`,
		`<area href="javascript:` + loudCall + `">`,
	}
	for _, body := range loud {
		by := wave19Verdicts(body)
		if _, ok := by[VerdictCredentialedCrossOrigin]; !ok {
			t.Fatalf("%.60s: not credentialed: %+v", body, by)
		}
	}
	quiet := []string{
		`<iframe srcdoc="x.open('GET','https://evil.example.test/')"></iframe>`,
		`<iframe srcdoc="<p>hi</p>" src="javascript:` + loudCall + `"></iframe>`,
		`<img src="javascript:` + loudCall + `">`,
		`<link href="javascript:` + loudCall + `">`,
		`<script src="javascript:` + loudCall + `"></script>`,
		`<template><a href="javascript:` + loudCall + `">x</a></template>`,
		`<a href="https://evil.example.test/">x</a>`,
		`<a href="java script:` + loudCall + `">x</a>`,
	}
	for _, body := range quiet {
		if by := wave19Verdicts(body); len(by) != 0 {
			t.Fatalf("%.60s: inert code flagged: %+v", body, by)
		}
	}
}

// Wave 19: a bound open() — receiver from the bound
// thisArg, method possibly pre-bound — and non-ASCII
// identifier receivers are the same call.
func TestWave19BindAndUnicodeReceiver(t *testing.T) {
	loud := []string{
		`<script>x.withCredentials=true; x.open.bind(x)("GET",` + wave19Evil + `);</script>`,
		`<script>y.withCredentials=true; x.open.bind(y)("GET",` + wave19Evil + `);</script>`,
		`<script>x.withCredentials=true; x.open.bind(x,"GET")(` + wave19Evil + `);</script>`,
		`<script>x.withCredentials=true; x.open.bind(x,"GE"+"T")(` + wave19Evil + `);</script>`,
		"<script>ßx.open(\"GET\"," + wave19Evil + `); ßx.withCredentials=true;</script>`,
		"<script>const ßy = ßx; ßy.open(\"GET\"," + wave19Evil + `); ßx.withCredentials=true;</script>`,
	}
	for _, body := range loud {
		by := wave19Verdicts(body)
		if _, ok := by[VerdictCredentialedCrossOrigin]; !ok {
			t.Fatalf("%.70s: not credentialed: %+v", body, by)
		}
	}
	// Credentials on the unbound receiver do not ride a
	// call bound to another object; a popup bind and a
	// thisArg-less bind are not XHR shapes.
	by := wave19Verdicts(`<script>x.withCredentials=true; x.open.bind(y)("GET",` + wave19Evil + `);</script>`)
	if _, ok := by[VerdictCredentialedCrossOrigin]; ok {
		t.Fatalf("bind to y credentialed by x: %+v", by)
	}
	for _, body := range []string{
		`<script>window.open.bind(window)("GET",` + wave19Evil + `);</script>`,
		`<script>x.open.bind()("GET",` + wave19Evil + `);</script>`,
		`<script>x.open.bind(null)("GET",` + wave19Evil + `);</script>`,
	} {
		if by := wave19Verdicts(body); len(by) != 0 {
			t.Fatalf("%.60s: non-XHR bind flagged: %+v", body, by)
		}
	}
}

// Wave 19: rendered fields stay bounded however hostile
// the recording's identity, method or path length.
func TestWave19RenderedFieldsBounded(t *testing.T) {
	longPath := "https://app.example.test/" +
		strings.Repeat("segment/", 500) + strings.Repeat("a", 500)
	entries := Analyze([]models.Exchange{{
		IdentityLabel: strings.Repeat("alice ", 200),
		Method:        strings.Repeat("GET", 100),
		Status:        200,
		URL:           longPath,
		ResponseBody:  `<script>x.open("GET","/api/me")</script>`,
	}})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if len([]rune(e.Identities[0])) > 128 || len(e.Method) > 32 ||
		len(e.Template) > 32*65 || len(e.Detail()) > 1024 {
		t.Fatalf("unbounded fields: identity %d method %d template %d detail %d",
			len([]rune(e.Identities[0])), len(e.Method),
			len(e.Template), len(e.Detail()))
	}
}
