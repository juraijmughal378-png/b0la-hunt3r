package relguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 40 CR (reviewer second pass):
// WHATWG special-scheme slash resolution is scheme-aware
// (a same-scheme single slash is a path, a differing
// scheme names an authority even with no dot in it),
// tag names must end at a real delimiter, script
// double-escape keeps quoted links inert, an invalid or
// non-http(s) <base> cannot retarget relative links,
// IPv4 "0x"/double-dot spellings fold as browsers fold
// them, and modulepreload is CORS-mode by default so a
// missing crossorigin attribute is not a mismatch.

func wave40Ex(pageURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: pageURL, Status: 200, ResponseBody: body}
}

func TestWave40SpecialSchemeSlashes(t *testing.T) {
	httpsPage := "https://app.example.test/dir/page"
	// Same scheme, zero or one slash: a relative path on
	// the page origin, never an authority.
	for _, href := range []string{
		"https:evil.example/x.js", "https:/evil.example/x.js",
		`https:\evil.example\x.js`, "https:../x.js",
	} {
		out := Analyze([]models.Exchange{wave40Ex(httpsPage,
			`<link rel="preload" as="script" href="`+href+`">`)})
		if len(out) != 0 {
			t.Errorf("same-scheme %q inventoried: %+v", href, out)
		}
	}
	// Same scheme, two or more slashes: an authority,
	// dot or no dot.
	for _, href := range []string{
		"https:///intranet/x.js", "https:////intranet/x.js",
		`https:/\intranet/x.js`,
	} {
		out := Analyze([]models.Exchange{wave40Ex(httpsPage,
			`<link rel="preload" as="script" href="`+href+`">`)})
		if len(out) != 1 || out[0].Verdict != VerdictPreloadNoCrossorigin {
			t.Errorf("authority %q: %+v, want cross-origin preload", href, out)
		}
	}
	// Differing scheme: any slash count names an
	// authority, including a dotless intranet host.
	for _, href := range []string{
		"http:intranet/x.js", "http:/intranet/x.js",
		"http:///intranet/x.js", `http:\intranet\x.js`,
	} {
		out := Analyze([]models.Exchange{wave40Ex(httpsPage,
			`<link rel="preload" as="script" href="`+href+`">`)})
		if len(out) != 1 || !out[0].Loud {
			t.Errorf("differing-scheme %q: %+v, want loud", href, out)
		}
	}
	// Differing scheme with no authority at all is
	// invalid, not a relative reference.
	for _, href := range []string{"http:", "http:?q", "http:#f"} {
		out := Analyze([]models.Exchange{wave40Ex(httpsPage,
			`<link rel="preload" as="script" href="`+href+`">`)})
		if len(out) != 0 {
			t.Errorf("authority-less %q inventoried: %+v", href, out)
		}
	}
}

func TestWave40TagNameBoundaryAndScriptDoubleEscape(t *testing.T) {
	pageURL := "https://app.example.test/"
	loud := `<link rel="preload" as="script" href="http://evil.example/x.js">`
	for name, body := range map[string]string{
		"colon tag":  `<link:foo rel="preload" as="script" href="http://evil.example/x.js">`,
		"dot tag":    `<link.foo rel="preload" as="script" href="http://evil.example/x.js">`,
		"script dbl": `<script><!--<script></script>` + loud + `</script>`,
		"base colon": `<base:foo href="http://evil.example/">` +
			`<link rel="preload" as="script" href="x.js">`,
	} {
		if out := Analyze([]models.Exchange{wave40Ex(pageURL, body)}); len(out) != 0 {
			t.Errorf("%s: inert shape flagged: %+v", name, out)
		}
	}
	for name, body := range map[string]string{
		"after script":    `<script><!--<script></script>` + loud + `</script>` + loud,
		"comment exited":  `<script><!-- note --></script>` + loud,
		"abrupt comment":  `<script><!--><script></script>` + loud,
		"abrupt comment2": `<script><!---><script></script>` + loud,
		"plain script":    `<script>var s = "<script>";</script>` + loud,
		"unknown element": `<link-foo></link-foo>` + loud,
	} {
		out := Analyze([]models.Exchange{wave40Ex(pageURL, body)})
		if len(out) != 1 || !out[0].Loud || out[0].Hits != 1 {
			t.Errorf("%s: real link missed or doubled: %+v", name, out)
		}
	}
	// A bogus </template:foo> does not close a template.
	out := Analyze([]models.Exchange{wave40Ex(pageURL,
		`<template></template:foo>`+loud+`</template>`)})
	if len(out) != 0 {
		t.Errorf("template closed by lookalike: %+v", out)
	}
}

func TestWave40BaseValidation(t *testing.T) {
	pageURL := "https://app.example.test/dir/page"
	rel := `<link rel="preload" as="script" href="x.js">`
	for name, body := range map[string]string{
		"bad port base": `<base href="http://evil.example:99999/">` + rel,
		"ftp base":      `<base href="ftp://evil.example/">` + rel,
		"data base":     `<base href="data:text/html,x">` + rel,
		// Same-scheme slash spelling is a path on the
		// page origin, not a cross-origin base.
		"same-scheme base": `<base href="https:/evil.example/">` + rel,
		"same-scheme bare": `<base href="https:evil.example/">` + rel,
	} {
		if out := Analyze([]models.Exchange{wave40Ex(pageURL, body)}); len(out) != 0 {
			t.Errorf("%s: relative link retargeted: %+v", name, out)
		}
	}
	// A differing-scheme bare base does name its host.
	out := Analyze([]models.Exchange{wave40Ex(pageURL,
		`<base href="http:evil.example/">`+rel)})
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("differing-scheme base missed: %+v", out)
	}
}

func TestWave40IPv4Spellings(t *testing.T) {
	// "0x" is the WHATWG spelling of 0.0.0.0.
	out := Analyze([]models.Exchange{wave40Ex("https://0.0.0.0/app",
		`<link rel="preconnect" href="https://0x">`)})
	if len(out) != 0 {
		t.Fatalf("0x origin not folded: %+v", out)
	}
	// A double trailing dot is a distinct domain, not
	// the IPv4 origin.
	out = Analyze([]models.Exchange{wave40Ex("https://127.0.0.1/app",
		`<link rel="preconnect" href="https://127.0.0.1..">`)})
	if len(out) != 1 || out[0].Verdict != VerdictResourceHintCrossOrigin {
		t.Fatalf("double-dot host folded into IPv4: %+v", out)
	}
}

func TestWave40ModulepreloadCrossoriginDefault(t *testing.T) {
	// Module fetches are CORS-mode by default: a
	// cross-origin modulepreload without crossorigin is
	// reusable, not a double-fetch mismatch. A classic
	// preload without it still is.
	out := Analyze([]models.Exchange{wave40Ex("https://app.example.test/",
		`<link rel="modulepreload" href="https://cdn.example.test/m.js">`+
			`<link rel="preload" as="script" href="https://cdn.example.test/a.js">`)})
	if len(out) != 2 {
		t.Fatalf("entries: %+v", out)
	}
	byVerdict := verdicts(out)
	mod, ok := byVerdict[VerdictCrossOriginPreload]
	if !ok || len(mod.Shapes) != 1 ||
		mod.Shapes[0] != "modulepreload:script:https:cross-origin" {
		t.Fatalf("modulepreload verdict: %+v", out)
	}
	if _, ok := byVerdict[VerdictPreloadNoCrossorigin]; !ok {
		t.Fatalf("classic preload mismatch lost: %+v", out)
	}
}
