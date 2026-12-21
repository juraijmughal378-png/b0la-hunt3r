package serialguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 16: inert-content / handler-allowlist
// false positives (lex synced with the newer guards),
// javascript:/srcdoc surfaces, bracket-concat and
// optional-bracket spellings, and source-ordered
// serial-object/port/writable alias tracking.

func wave16Verdicts(body, rawURL string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(rawURL, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const wave16HTTPS = "https://app.example.test/x"
const wave16Call = "navigator.serial.requestPort()"

func TestWave16FalsePositives(t *testing.T) {
	bodies := []string{
		`<textarea><script>` + wave16Call + `</script></textarea>`,
		`<title><script>` + wave16Call + `</script></title>`,
		`<template><button onclick="` + wave16Call + `"></template>`,
		`<template><textarea></template><script>` + wave16Call + `</script></textarea></template>`,
		`<noscript><script>` + wave16Call + `</script></noscript>`,
		`<plaintext><script>` + wave16Call + `</script>`,
		`</div onclick="` + wave16Call + `">`,
		`<div onbanana="` + wave16Call + `"></div>`,
		`<script>function f(){return /navigator.serial.requestPort()/}</script>`,
		"<script><!-- " + wave16Call + "\n</script>",
		`<div href="javascript:` + wave16Call + `"></div>`,
		`<div srcdoc="<script>` + wave16Call + `</script>"></div>`,
		`<iframe srcdoc="` + wave16Call + `"></iframe>`,
		// Writer/alias uses before assignment or after
		// reassignment are not the tracked port/serial.
		`<script>port.writable.getWriter(); const port=await ` + wave16Call + `</script>`,
		`<script>s.requestPort(); const s=navigator.serial;</script>`,
		`<script>const s=navigator.serial; s=other; s.requestPort()</script>`,
		`<script>const {serial:s}=foo; s.requestPort()</script>`,
		`<script>const s=navigator.serial.requestPort; s()</script>`,
	}
	for _, body := range bodies {
		got := wave16Verdicts(body, wave16HTTPS)
		// The direct requestPort in the writer-ordering
		// bodies is real; only the writer must be absent.
		if strings.Contains(body, "port.writable") {
			if got[VerdictWriter] != 0 || got[VerdictRequestPort] != 1 {
				t.Errorf("writer ordering %q: %v", body, got)
			}
			continue
		}
		if len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
	// Reassigned port: requestPort is real, writer is not.
	got := wave16Verdicts(
		`<script>let port=await `+wave16Call+`; port=other; port.writable.getWriter()</script>`,
		wave16HTTPS)
	if got[VerdictWriter] != 0 || got[VerdictRequestPort] != 1 {
		t.Errorf("reassigned port: %v", got)
	}
}

func TestWave16TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<a href="javascript:` + wave16Call + `">x</a>`, VerdictRequestPort},
		{`<iframe srcdoc="<script>` + wave16Call + `</script>"></iframe>`, VerdictRequestPort},
		{`<script onload="` + wave16Call + `"></script>`, VerdictRequestPort},
		{`<script>navigator['ser'+'ial'].requestPort()</script>`, VerdictRequestPort},
		{`<script>navigator?.['serial']?.['request'+'Port']?.()</script>`, VerdictRequestPort},
		{`<script>(navigator).serial.requestPort()</script>`, VerdictRequestPort},
		{`<script>( navigator ).serial.requestPort()</script>`, VerdictRequestPort},
		{`<script>(window.navigator).serial.getPorts()</script>`, VerdictGetPorts},
		{`<script>navigator.serial.requestPort.call(navigator.serial)</script>`, VerdictRequestPort},
		{`<script>const s=navigator.serial; s.requestPort()</script>`, VerdictRequestPort},
		{`<script>const s=navigator.serial; const t=s; t.getPorts()</script>`, VerdictGetPorts},
		{`<script>const {serial}=navigator; serial.requestPort()</script>`, VerdictRequestPort},
		{`<script>const {serial:s}=window.navigator; s.getPorts()</script>`, VerdictGetPorts},
		{`<script>const s=navigator.serial; const port=await s.requestPort(); port.writable.getWriter()</script>`, VerdictWriter},
		{`<script>const [port]=await navigator.serial.getPorts(); port.writable.getWriter()</script>`, VerdictWriter},
		{`<script>const port=await navigator.serial.requestPort(); const p2=port; p2.writable.getWriter()</script>`, VerdictWriter},
		{`<script>const port=await navigator.serial.requestPort(); const w=port.writable; const x=w; x.getWriter()</script>`, VerdictWriter},
		{`<script>(await navigator.serial.requestPort({filters:[]})).writable.getWriter()</script>`, VerdictWriter},
		{`<script>(await navigator.serial.getPorts())[0].writable.getWriter()</script>`, VerdictWriter},
		{`<script>const s=navigator.serial; (await s.requestPort()).writable.getWriter()</script>`, VerdictWriter},
		// Entity-spelled handler: prefilter must not
		// require a plain-text needle.
		{`<button onclick="&#110;avigator.serial.requestPort()">x</button>`, VerdictRequestPort},
	}
	for _, c := range cases {
		if got := wave16Verdicts(c.body, wave16HTTPS); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	// Exact counts: alias use is not double-counted
	// with the direct shape.
	got := wave16Verdicts(
		`<script>const port=await `+wave16Call+`; port.writable.getWriter()</script>`,
		wave16HTTPS)
	if got[VerdictRequestPort] != 1 || got[VerdictWriter] != 1 {
		t.Errorf("exact counts: %v", got)
	}
}

func TestWave16InsecureLoopbackSecretHuge(t *testing.T) {
	body := `<script>const s=navigator.serial; s.requestPort()</script>`
	if got := wave16Verdicts(body, "http://app.example.test/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("insecure alias: %v", got)
	}
	for _, u := range []string{"http://localhost/x", "http://[::1]/x", wave16HTTPS} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || got[0].Loud {
			t.Errorf("quiet %s: %+v", u, got)
		}
	}
	const secret = "s3cr3t-wave16-value"
	got := Analyze([]models.Exchange{{
		IdentityLabel: "alice\nFAKE", Method: "GET", Status: 200,
		URL:          "https://app.example.test/x?token=" + secret,
		ResponseBody: `<a href="javascript:navigator.serial.requestPort({filters:['` + secret + `']})">x</a>`,
	}})
	if len(got) != 1 || strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Detail(), "\nFAKE") {
		t.Errorf("secret/aggregation: %+v", got)
	}
	// Many aliases: fixed-pattern single pass, exact
	// count, no per-alias regex compilation blow-up.
	var b strings.Builder
	b.WriteString("<script>const s=navigator.serial;")
	for i := 0; i < 2000; i++ {
		b.WriteString("s.requestPort();")
	}
	b.WriteString("</script>")
	if got := wave16Verdicts(b.String(), wave16HTTPS); got[VerdictRequestPort] != 2000 {
		t.Errorf("huge alias uses: %v", got)
	}
}
