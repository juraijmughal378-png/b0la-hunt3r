package eventsourceguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 56: non-executable HTML shapes, qualified /
// bracket / escape / concat spellings, loopback and host
// spellings, identity/method aggregation without Detail
// injection, and bounded malformed/huge inputs.

const wave56Loud = `new EventSource("https://api.other.example.test/s", {withCredentials: true})`

func wave56Analyze(body string) []Entry {
	return Analyze([]models.Exchange{page("https://app.example.test/a", body)})
}

func TestWave56NonExecutableAndLookalikesQuiet(t *testing.T) {
	bodies := []string{
		`<p>` + wave56Loud + `</p>`,
		`<textarea><script>` + wave56Loud + `</script></textarea>`,
		`<title><script>` + wave56Loud + `</script></title>`,
		`<template><script>` + wave56Loud + `</script></template>`,
		`<template><button onclick="` + wave56Loud + `"></button></template>`,
		`<noscript><script>` + wave56Loud + `</script></noscript>`,
		`<style>` + wave56Loud + `</style>`,
		`<xmp><script>` + wave56Loud + `</script></xmp>`,
		`<plaintext><script>` + wave56Loud + `</script>`,
		`<script type="application/json">` + wave56Loud + `</script>`,
		`<script type="text/plain">` + wave56Loud + `</script>`,
		`<script src="/app.js">` + wave56Loud + `</script>`,
		`<div title='` + wave56Loud + `'></div>`,
		`<div onbanana="` + wave56Loud + `"></div>`,
		`</div onclick="` + wave56Loud + `">`,
		`<!-- <script>` + wave56Loud + `</script> -->`,
		`<script>// ` + wave56Loud + "\n</script>",
		`<script>const s = "` + wave56Loud + `";</script>`,
		`<script>new foo.EventSource("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>new mywindow.EventSource("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>new window.EventSourceExtra("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>new EventSource2("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>new $EventSource("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>const ES = foo.EventSource; new ES("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>new ES("https://api.other.example.test/s", {withCredentials: true}); const ES = window.EventSource;</script>`,
		`<script>let ES = window.EventSource; ES = Fake; new ES("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>newEventSource("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>const ES = window.EventSource; newES("https://api.other.example.test/s", {withCredentials: true})</script>`,
		`<script>const {EventSource: ES} = window.foo; new ES("https://api.other.example.test/s", {withCredentials: true})</script>`,
	}
	for _, body := range bodies {
		if entries := wave56Analyze(body); len(entries) != 0 {
			t.Errorf("false positive %q: %+v", body, entries)
		}
	}
}

func TestWave56ExecutedSpellingsCount(t *testing.T) {
	cross := `"https://api.other.example.test/s"`
	bodies := []string{
		`<script>new (window.EventSource)(` + cross + `, {withCredentials: true})</script>`,
		`<script>new ((EventSource))(` + cross + `, {withCredentials: true})</script>`,
		`<script>new window["Event"+"Source"](` + cross + `, {withCredentials: true})</script>`,
		`<script>new globalThis?.["EventSource"](` + cross + `, {withCredentials: true})</script>`,
		`<script>new self.EventSource("https://api." + "other.example.test/s", {withCredentials: true})</script>`,
		`<script>new EventSour\u0063e(` + cross + `, {withCredentials: true})</script>`,
		`<script>new EventSource(` + cross + `, {["withCredentials"]: true})</script>`,
		`<script>new EventSource(` + cross + `, {["with"+"Credentials"]: true})</script>`,
		`<script>new EventSource(` + cross + `, ({withCredentials: (true)}))</script>`,
		`<script>new EventSource(` + cross + `, Object.assign({}, {withCredentials: true}))</script>`,
		`<script>new EventSource(` + cross + `, {get withCredentials() { return true; }})</script>`,
		`<script>const ES = window.EventSource; new ES(` + cross + `, {withCredentials: true})</script>`,
		`<script>const {EventSource: ES} = window; new ES(` + cross + `, {withCredentials: true})</script>`,
		`<script>Reflect.construct(EventSource, [` + cross + `, {withCredentials: true}])</script>`,
		`<script type="module">` + wave56Loud + `</script>`,
		`<body onload="new EventSource('https://api.other.example.test/s', {withCredentials: true})">`,
		`<button onclick="new &#69;ventSource('https://api.other.example.test/s', {withCredentials: true})">x</button>`,
		wave56Loud, // plain JS response body
		"<script><!--\n" + wave56Loud + "\n//--></script>",
		"<p>İİİ</p><script>" + wave56Loud + "</script>",
	}
	for _, body := range bodies {
		entries := wave56Analyze(body)
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud || e.Hits != 1 || len(entries) != 1 {
			t.Errorf("missed %q: %+v", body, entries)
		}
	}
}

func TestWave56LoopbackAndHostSpellingsNotLoud(t *testing.T) {
	// https page -> http loopback target: potentially
	// trustworthy, not a cleartext downgrade.
	for _, target := range []string{
		"http://127.0.0.1/s", "http://127.1/s", "http://0x7f000001/s",
		"http://2130706433/s", "http://0177.0.0.1/s", "http://localhost/s",
		"http://api.localhost/s", "http://localhost./s", "http://[::1]/s",
		"http://[0:0:0:0:0:0:0:1]/s",
	} {
		entries := wave56Analyze(`<script>new EventSource("` + target + `")</script>`)
		for _, e := range entries {
			if e.Loud {
				t.Errorf("loopback downgrade loud for %s: %+v", target, entries)
			}
		}
		if len(entries) != 1 {
			t.Errorf("loopback %s entries = %+v, want one quiet", target, entries)
		}
	}
	// Loopback page -> loopback target, credentialed: dev shape.
	entries := Analyze([]models.Exchange{
		page("https://localhost/a", `<script>new EventSource("https://127.0.0.1/s", {withCredentials: true})</script>`),
		page("http://127.0.0.1/a", `<script>new EventSource("http://localhost:3000/s", {withCredentials: true})</script>`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Errorf("loopback-to-loopback loud: %+v", entries)
		}
	}
	// Public page -> credentialed loopback stays loud
	// (local-service probing), but is not a downgrade.
	entries = wave56Analyze(`<script>new EventSource("http://127.0.0.1/s", {withCredentials: true})</script>`)
	if _, ok := verdicts(entries)[VerdictHTTPDowngrade]; ok {
		t.Errorf("loopback reported as downgrade: %+v", entries)
	}
	if e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; !ok || !e.Loud {
		t.Errorf("public->loopback credentialed = %+v", entries)
	}
	// Host spellings of the page host are same-origin;
	// percent-spelled other host is cross-origin.
	same := []string{
		"https://app.example.test./s",
		"https://%61pp.example.test/s",
		"https:app.example.test/s",
	}
	for _, target := range same {
		entries := wave56Analyze(`<script>new EventSource("` + target + `", {withCredentials: true})</script>`)
		if e, ok := verdicts(entries)[VerdictSameOrigin]; !ok || e.Loud || len(entries) != 1 {
			t.Errorf("same-origin spelling %s = %+v", target, entries)
		}
	}
	// WHATWG: a same-scheme "https:host/path" literal is
	// a relative path on the page host (same-origin
	// above), while extra slashes spell the authority.
	for _, target := range []string{
		"https:///api.other.example.test/s",
		"https://%61pi.other.example.test/s",
	} {
		entries := wave56Analyze(`<script>new EventSource("` + target + `", {withCredentials: true})</script>`)
		if e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; !ok || !e.Loud {
			t.Errorf("cross-origin spelling %s = %+v", target, entries)
		}
	}
	// Percent-spelled page host still inventories.
	entries = Analyze([]models.Exchange{
		page("https://%61pp.example.test/a", `<script>`+wave56Loud+`</script>`),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Errorf("percent page host = %+v", entries)
	}
}

func TestWave56SecretAggregationAndInjection(t *testing.T) {
	const secret = "s3cr3t-token-xyz"
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " g et ", Status: 200,
			URL:          "https://app.example.test/items/123?token=" + secret,
			ResponseBody: `<script>new EventSource("https://api.other.example.test/s?token=` + secret + `", {withCredentials: true, note: "` + secret + `"})</script>`},
		{IdentityLabel: "alice\nFAKE-LINE", Method: "GET", Status: 201,
			URL:          "https://app.example.test/items/456%0aFAKE-LINE",
			ResponseBody: `<script>` + wave56Loud + `</script>`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 || entries[0].Method != "GET" {
		t.Fatalf("aggregation = %+v", entries)
	}
	if len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("identities = %q", entries[0].Identities)
	}
	d := entries[0].Detail()
	if strings.Contains(d, secret) || strings.Contains(d, "api.other") ||
		strings.Contains(d, "\n") || strings.Contains(d, "FAKE") {
		t.Errorf("detail leaks/injects: %q", d)
	}
	if strings.Contains(entries[0].Template, "\n") ||
		strings.Contains(entries[0].Template, "FAKE") {
		t.Errorf("template injects: %q", entries[0].Template)
	}
}

func TestWave56BoundariesHugeDeterminism(t *testing.T) {
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %#v", got)
	}
	for _, body := range []string{"", "<", "<script", "\xff\xfe<><",
		"<script>new EventSource(", "<textarea", "<!--"} {
		_ = wave56Analyze(body) // must not panic or hang
	}
	// Many HTML comments: comment blanking must not be quadratic.
	_ = wave56Analyze(strings.Repeat("<!--x-->", 30000))
	// Deeply nested templates: inert skipping is linear.
	_ = wave56Analyze(strings.Repeat("<template>", 10000) +
		strings.Repeat("</template>", 10000))
	// Deep template interpolation nesting.
	deep := "<script>const s=" + strings.Repeat("`a${", 3000) + "1" +
		strings.Repeat("}`", 3000) + ";</script>"
	_ = wave56Analyze(deep)
	// Deep parentheses around the literal argument.
	parens := "<script>new EventSource(" + strings.Repeat("(", 20000) +
		`"/s"` + strings.Repeat(")", 20000) + ")</script>"
	_ = wave56Analyze(parens)
	// Deep spread nesting in options.
	spread := `<script>new EventSource("/s", ` +
		strings.Repeat("{...{", 3000) + "withCredentials:true" +
		strings.Repeat("}}", 3000) + `)</script>`
	_ = wave56Analyze(spread)
	// Past the scan bound is not inventoried.
	huge := strings.Repeat("a", maxBodyScan) + `<script>` + wave56Loud + `</script>`
	if got := wave56Analyze(huge); len(got) != 0 {
		t.Errorf("past bound flagged: %+v", got)
	}
	// Determinism under input reordering.
	a := Analyze([]models.Exchange{
		page("https://app.example.test/b", `<script>new EventSource("/s")</script>`),
		page("https://app.example.test/a", `<script>`+wave56Loud+`</script>`),
	})
	b := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>`+wave56Loud+`</script>`),
		page("https://app.example.test/b", `<script>new EventSource("/s")</script>`),
	})
	if len(a) != len(b) {
		t.Fatalf("reorder len %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Verdict != b[i].Verdict || a[i].Template != b[i].Template ||
			a[i].Detail() != b[i].Detail() {
			t.Errorf("reorder changed output: %+v vs %+v", a, b)
		}
	}
}
