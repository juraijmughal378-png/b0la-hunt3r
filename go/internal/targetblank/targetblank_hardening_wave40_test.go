package targetblank

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 40 CR (reviewer second pass):
// WHATWG special-scheme slash resolution is scheme-aware
// (relguard already judged https:evil.example a relative
// path; this module called it cross-origin), tag names
// must end at a real delimiter, script double-escape
// keeps quoted anchors inert, template nesting is
// counted from real tags only, and IPv4 "0x"/double-dot
// spellings fold as browsers fold them.

func wave40Analyze(pageURL, body string) []Entry {
	return Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: pageURL, ResponseBody: body,
	}})
}

func TestWave40SpecialSchemeSlashes(t *testing.T) {
	httpsPage := "https://app.example.test/dir/page"
	// Same scheme, zero or one slash: a relative path on
	// the page origin, never an authority.
	for _, href := range []string{
		"https:evil.example/x", "https:/evil.example/x",
		`https:\evil.example\x`, "https:../x",
	} {
		entries := wave40Analyze(httpsPage,
			`<a href="`+href+`" target="_blank">x</a>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel {
			t.Errorf("same-scheme %q: %+v, want same-origin quiet", href, entries)
		}
	}
	// Same scheme, two or more slashes: an authority,
	// dot or no dot. Differing scheme: any slash count.
	for _, href := range []string{
		"https:///intranet/x", "https:////intranet/x",
		`https:/\intranet/x`, "http:intranet/x",
		"http:/intranet/x", "http:///intranet/x",
	} {
		entries := wave40Analyze(httpsPage,
			`<a href="`+href+`" target="_blank">x</a>`)
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("authority %q: %+v, want loud cross-origin", href, entries)
		}
	}
	// A same-scheme bare <base href> is a path on the
	// page origin; a differing-scheme one names its host.
	entries := wave40Analyze(httpsPage,
		`<base href="https:evil.example/"><a href="x" target="_blank">x</a>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel {
		t.Fatalf("same-scheme base: %+v", entries)
	}
	entries = wave40Analyze(httpsPage,
		`<base href="http:evil.example/"><a href="x" target="_blank">x</a>`)
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("differing-scheme base: %+v", entries)
	}
	// Authority-less spellings are invalid, not
	// same-origin navigations.
	for _, href := range []string{"https://", "https://?q", "//?q", "http:?q"} {
		entries := wave40Analyze(httpsPage,
			`<a href="`+href+`" target="_blank">x</a>`)
		if len(entries) != 0 {
			t.Errorf("authority-less %q inventoried: %+v", href, entries)
		}
	}
}

func TestWave40TagNameBoundaryAndScriptDoubleEscape(t *testing.T) {
	pageURL := "https://app.example.test/"
	anchor := `<a href="https://evil.example.test/" target="_blank">x</a>`
	for name, body := range map[string]string{
		"colon tag":  `<a:foo href="https://evil.example.test/" target="_blank">x</a:foo>`,
		"dot tag":    `<a.foo href="https://evil.example.test/" target="_blank">x</a.foo>`,
		"script dbl": `<script><!--<script></script>` + anchor + `</script>`,
		"base colon": `<base:foo target="_blank">` +
			`<a href="https://evil.example.test/">x</a>`,
	} {
		if entries := wave40Analyze(pageURL, body); len(entries) != 0 {
			t.Errorf("%s: inert shape flagged: %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"after script":   `<script><!--<script></script>` + anchor + `</script>` + anchor,
		"comment exited": `<script><!-- note --></script>` + anchor,
		"abrupt comment": `<script><!--><script></script>` + anchor,
		"plain script":   `<script>var s = "<script>";</script>` + anchor,
	} {
		entries := wave40Analyze(pageURL, body)
		if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 1 {
			t.Errorf("%s: real anchor missed or doubled: %+v", name, entries)
		}
	}
}

func TestWave40TemplateNestingFromRealTags(t *testing.T) {
	pageURL := "https://app.example.test/"
	anchor := `<a href="https://evil.example.test/" target="_blank">x</a>`
	for name, body := range map[string]string{
		// Lookalike and quoted <template> spellings do
		// not nest; the anchor after the real close is
		// live markup.
		"templatex": `<template><templatex></template>` + anchor,
		"comment":   `<template><!-- <template> --></template>` + anchor,
		"attr":      `<template><div title="<template>"></div></template>` + anchor,
		"nested":    `<template><template></template></template>` + anchor,
	} {
		entries := wave40Analyze(pageURL, body)
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("%s: anchor after template missed: %+v", name, entries)
		}
	}
	// A genuinely nested template still hides its anchor,
	// and a bogus close does not end the template.
	for name, body := range map[string]string{
		"still nested": `<template><template>` + anchor + `</template></template>`,
		"bogus close":  `<template></template:foo>` + anchor + `</template>`,
	} {
		if entries := wave40Analyze(pageURL, body); len(entries) != 0 {
			t.Errorf("%s: template anchor flagged: %+v", name, entries)
		}
	}
}

func TestWave40IPv4Spellings(t *testing.T) {
	entries := wave40Analyze("https://0.0.0.0/",
		`<a href="https://0x/x" target="_blank">x</a>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel {
		t.Fatalf("0x origin not folded: %+v", entries)
	}
	entries = wave40Analyze("https://127.0.0.1/",
		`<a href="https://127.0.0.1../x" target="_blank">x</a>`)
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("double-dot host folded into IPv4: %+v", entries)
	}
}
