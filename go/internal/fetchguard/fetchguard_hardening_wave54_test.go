package fetchguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave54Page(body string) models.Exchange {
	return page("https://app.example.test/a", body)
}

// Fetch text that never executes as served — template,
// textarea, JSON script block, src script inline body,
// prose — must not flag loud; handler attributes and
// iframe srcdoc do execute and still count.
func TestWave54InertContextsQuiet(t *testing.T) {
	loud := `fetch("https://api.other.example.test/x",{credentials:"include"})`
	for name, body := range map[string]string{
		"template": `<template><script>` + loud + `</script></template>`,
		"textarea": `<textarea><script>` + loud + `</script></textarea>`,
		"title":    `<title><script>` + loud + `</script></title>`,
		"noscript": `<noscript><script>` + loud + `</script></noscript>`,
		"json":     `<script type="application/json">` + loud + `</script>`,
		"src":      `<script src="/a.js">` + loud + `</script>`,
		"prose":    `<p>` + loud + `</p>`,
		"attr":     `<div title='` + loud + `'></div>`,
	} {
		if entries := Analyze([]models.Exchange{wave54Page(body)}); len(entries) != 0 {
			t.Errorf("%s: entries %+v, want none", name, entries)
		}
	}
	for name, body := range map[string]string{
		"handler": `<button onclick='` + loud + `'>x</button>`,
		"srcdoc":  `<iframe srcdoc="<script>fetch('https://api.other.example.test/x',{credentials:'include'})</script>"></iframe>`,
		"live":    `<script>` + loud + `</script>`,
	} {
		entries := Analyze([]models.Exchange{wave54Page(body)})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("%s: entries %+v, want one loud", name, entries)
		}
	}
	// A sandboxed srcdoc without allow-scripts is inert.
	sandboxed := `<iframe sandbox srcdoc="<script>fetch('https://api.other.example.test/x',{credentials:'include'})</script>"></iframe>`
	if entries := Analyze([]models.Exchange{wave54Page(sandboxed)}); len(entries) != 0 {
		t.Errorf("sandboxed srcdoc: entries %+v, want none", entries)
	}
}

func TestWave54ShadowedFetchQuiet(t *testing.T) {
	loud := `fetch("https://api.other.example.test/x",{credentials:"include"})`
	for name, body := range map[string]string{
		"function": `<script>function fetch(u,o){return 1} ` + loud + `</script>`,
		"const":    `<script>const fetch = myFetch; ` + loud + `</script>`,
		"param":    `<script>function go(fetch){ ` + loud + ` }</script>`,
	} {
		if entries := Analyze([]models.Exchange{wave54Page(body)}); len(entries) != 0 {
			t.Errorf("%s: entries %+v, want none", name, entries)
		}
	}
	// Qualified global still counts beside a shadow.
	body := `<script>function fetch(u,o){return 1} window.` + loud + `</script>`
	if entries := Analyze([]models.Exchange{wave54Page(body)}); len(entries) != 1 || !entries[0].Loud {
		t.Errorf("window.fetch beside shadow: %+v", entries)
	}
}

func TestWave54LoopbackPercentComputedCall(t *testing.T) {
	// Loopback http from an https page is a secure
	// context, not a downgrade.
	entries := Analyze([]models.Exchange{wave54Page(
		`<script>fetch("http://127.0.0.1:3000/x");fetch("http://localhost/x")</script>`)})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("loopback fetch loud: %+v", e)
		}
	}
	// Percent-encoded host, computed literal key and
	// fetch.call spelling all count as browsers run them.
	for name, body := range map[string]string{
		"percent":   `<script>fetch("https://%61pi.other.example.test/x",{credentials:"include"})</script>`,
		"computed":  `<script>fetch("https://api.other.example.test/x",{["credentials"]:"include"})</script>`,
		"concatkey": `<script>fetch("https://api.other.example.test/x",{["cred"+"entials"]:"include"})</script>`,
		"call":      `<script>fetch.call(window,"https://api.other.example.test/x",{credentials:"include"})</script>`,
	} {
		entries := Analyze([]models.Exchange{wave54Page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictCredentialedCrossOrigin {
			t.Errorf("%s: entries %+v, want credentialed loud", name, entries)
		}
	}
}

func TestWave54IdentityMethodTemplateNormalised(t *testing.T) {
	ex := models.Exchange{
		IdentityLabel: " alice\nFAKE", Method: " get ", Status: 200,
		URL:          "https://app.example.test/a%0aFAKE/42",
		ResponseBody: `<script>fetch("/api")</script>`,
	}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 {
		t.Fatalf("entries %+v", entries)
	}
	e := entries[0]
	if e.Method != "GET" || len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("method/identity not normalised: %+v", e)
	}
	if strings.Contains(e.Template, "\n") || strings.Contains(e.Detail(), "\nFAKE") {
		t.Fatalf("detail injection via template/label: %q", e.Detail())
	}
}

func TestWave54ContentTypeDecidesSurface(t *testing.T) {
	mk := func(ct, body string) models.Exchange {
		ex := wave54Page(body)
		ex.ResponseHeaders = []models.HeaderRecord{{Name: "content-type", Present: true, Value: ct}}
		return ex
	}
	loud := `fetch("https://api.other.example.test/x",{credentials:"include"})`
	if entries := Analyze([]models.Exchange{mk("application/json", `{"x":"`+loud+`"}`)}); len(entries) != 0 {
		t.Errorf("json body: %+v, want none", entries)
	}
	if entries := Analyze([]models.Exchange{mk("text/javascript", loud)}); len(entries) != 1 || !entries[0].Loud {
		t.Errorf("javascript body: %+v, want loud", entries)
	}
	if entries := Analyze([]models.Exchange{mk("text/html", `<p>`+loud+`</p>`)}); len(entries) != 0 {
		t.Errorf("html prose: %+v, want none", entries)
	}
}

func TestWave54ManyCommentsAndDeepTemplateBounded(t *testing.T) {
	body := "<script>" + strings.Repeat("<!--x-->", 20000) + `fetch("/api")</script>`
	start := time.Now()
	entries := Analyze([]models.Exchange{wave54Page(body)})
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("many-comments body took %v (quadratic comment blanking?)", elapsed)
	}
	if len(entries) != 1 {
		t.Fatalf("entries %+v", entries)
	}
	deep := "<script>fetch(`" + strings.Repeat("${`", 5000) + strings.Repeat("`}", 5000) + "`)</script>"
	start = time.Now()
	Analyze([]models.Exchange{wave54Page(deep)})
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("deep template body took %v", elapsed)
	}
	// Deeply parenthesised literal and nested spread
	// must not recurse without bound.
	parens := "<script>fetch(" + strings.Repeat("(", 5000) + `"/api"` + strings.Repeat(")", 5000) + ")</script>"
	Analyze([]models.Exchange{wave54Page(parens)})
	spread := `<script>fetch("/api",{` + strings.Repeat("...{", 5000) + strings.Repeat("}", 5000) + "})</script>"
	Analyze([]models.Exchange{wave54Page(spread)})
}
