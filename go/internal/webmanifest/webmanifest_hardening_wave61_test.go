package webmanifest

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 61: adversarial FP/TP/boundary probing.

func wave61Loud(entries []Entry) bool {
	for _, e := range entries {
		if e.Loud {
			return true
		}
	}
	return false
}

func TestWave61InertShapesQuiet(t *testing.T) {
	const loud = `<link rel="manifest" href="http://app.example.test/m.json">`
	for name, body := range map[string]string{
		"noscript":       `<noscript>` + loud + `</noscript>`,
		"style":          `<style>/*` + loud + `*/</style>`,
		"textarea":       `<textarea>` + loud + `</textarea>`,
		"xmp":            `<xmp>` + loud + `</xmp>`,
		"quoted attr":    `<div title="` + loud + `"></div>`,
		"nbsp rel":       `<link rel="stylesheet manifest" href="http://app.example.test/m.json">`,
		"dup rel first":  `<link rel="stylesheet" rel="manifest" href="http://app.example.test/m.json">`,
		"manifest comma": `<link rel="manifest,stylesheet" href="http://app.example.test/m.json">`,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		}); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", name, entries)
		}
	}
	// A link spelled inside a JSON body is data, not markup.
	if entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"name":"<link rel='manifest' href='http://app.example.test/m.json'>"}`),
	}); len(entries) != 0 {
		t.Fatalf("json-body link: %+v", entries)
	}
	// Abrupt / incorrectly-closed comments end where a
	// browser ends them: the real link after counts.
	for name, body := range map[string]string{
		"abrupt":       `<!-->` + loud,
		"abrupt dash":  `<!--->` + loud,
		"bang close":   `<!-- x --!>` + loud,
		"normal close": `<!-- x -->` + loud,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("%s: entries = %+v, want one loud", name, entries)
		}
	}
	// "--! >" is not a comment close: the first link stays
	// inert, the one after the real close counts.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<!-- x --! >`+loud+` -->`+loud),
	})
	if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("bang-space comment: %+v", entries)
	}
	// Token-list rel, entity-encoded rel/href and unquoted
	// attributes are real spellings.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<link rel="stylesheet manifest" href=/m.json>`),
		page("https://app.example.test/other",
			`<link rel="manif&#101;st" href="http&#58;//app.example.test/m.json">`),
	})
	if len(entries) != 2 || !wave61Loud(entries) {
		t.Fatalf("real spellings: %+v", entries)
	}
}

func TestWave61ManifestJSONKeysAndTrailing(t *testing.T) {
	// Case-variant keys must not invent fields (the Go JSON
	// struct case-insensitivity trap), beside a real field
	// or alone.
	if entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"Start_URL":"https://evil.example.test/","SCOPE":"https://evil.example.test/"}`),
	}); len(entries) != 0 {
		t.Fatalf("case-variant keys: %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"Start_URL":"https://evil.example.test/","scope":"/app/"}`),
	})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("case-variant beside real scope: %+v", entries)
	}
	// A fully escaped key is still the key a browser reads.
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"\u0073tart_url":"https://evil.example.test/"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginStartURL {
		t.Fatalf("escaped key: %+v", entries)
	}
	// Duplicate keys: last wins, as in JSON.parse.
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"https://evil.example.test/","start_url":"/app/"}`),
	})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("duplicate last-wins quiet: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"/app/","start_url":"https://evil.example.test/"}`),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("duplicate last-wins loud: %+v", entries)
	}
	// Trailing garbage means the manifest never parsed;
	// trailing whitespace is fine.
	if entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"https://evil.example.test/"} garbage`),
	}); len(entries) != 0 {
		t.Fatalf("trailing garbage: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			"{\"start_url\":\"https://evil.example.test/\"} \n"),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("trailing whitespace: %+v", entries)
	}
}

func TestWave61LoopbackNotLoud(t *testing.T) {
	for _, host := range []string{
		"127.1", "0x7f000001", "2130706433", "0177.0.0.1",
		"[::1]", "[::ffff:127.0.0.1]", "localhost.",
		"dev.localhost", "%31%32%37.0.0.1", "%6cocalhost",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page",
				`<link rel="manifest" href="http://`+host+`/m.json">`),
		})
		if wave61Loud(entries) {
			t.Errorf("loopback %s loud: %+v", host, entries)
		}
	}
	// Loopback manifest launching on another loopback
	// spelling over http is the local-dev shape, not loud.
	entries := Analyze([]models.Exchange{
		manifestJSON("https://localhost/manifest.json",
			`{"start_url":"http://127.1/","scope":"http://dev.localhost/app/"}`),
	})
	if wave61Loud(entries) {
		t.Fatalf("loopback start_url/scope loud: %+v", entries)
	}
	// Public http and loopback lookalikes stay loud.
	for _, host := range []string{
		"app.example.test", "127.0.0.1.evil.example",
		"localhost.evil.example", "notlocalhost.example",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page",
				`<link rel="manifest" href="http://`+host+`/m.json">`),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("public/lookalike %s not loud: %+v", host, entries)
		}
	}
}

func TestWave61WHATWGSpellings(t *testing.T) {
	quietSame := []string{
		"https:evil.example/m.json",  // same scheme: relative path
		"https:/evil.example/m.json", // same scheme: absolute path
		"https://app.example.test:0443/m.json",
	}
	for _, href := range quietSame {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page",
				`<link rel="manifest" href="`+href+`">`),
		})
		if len(entries) != 1 || entries[0].Loud ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "link:same-origin" {
			t.Errorf("%s: %+v, want quiet same-origin", href, entries)
		}
	}
	quietCross := []string{
		"https:///evil.example/m.json", "///evil.example/m.json",
		"////evil.example/m.json", `\\evil.example\m.json`,
		`https:\\evil.example\m.json`, "https://%65vil.example/m.json",
	}
	for _, href := range quietCross {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page",
				`<link rel="manifest" href="`+href+`">`),
		})
		if len(entries) != 1 || entries[0].Loud ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "link:cross-origin" {
			t.Errorf("%s: %+v, want quiet cross-origin", href, entries)
		}
	}
	loud := []string{
		"http:evil.example/m.json", "http:/evil.example/m.json",
		"http:///evil.example/m.json", `http:\\evil.example\m.json`,
		"ht\ttp://app.example.test/m.json",
		"http://app.example.\ntest/m.json",
		"&#x0e;http://app.example.test/m.json",
		"http://%65vil.example/m.json",
	}
	for _, href := range loud {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page",
				`<link rel="manifest" href="`+href+`">`),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("%q: %+v, want loud", href, entries)
		}
	}
	// Percent-encoded page host still judges against the
	// host a browser sees; an integer IPv4 start_url naming
	// the manifest host is same-origin.
	entries := Analyze([]models.Exchange{
		page("https://%61pp.example.test/page",
			`<link rel="manifest" href="http://app.example.test/m.json">`),
		manifestJSON("https://203.0.113.10/manifest.json",
			`{"start_url":"https://3405803786/"}`),
	})
	if !wave61Loud(entries) || len(entries) != 2 {
		t.Fatalf("percent page / integer host: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict == VerdictCrossOriginStartURL {
			t.Fatalf("integer IPv4 start_url cross-origin: %+v", entries)
		}
	}
	// The same spellings judge manifest fields: http:host
	// is a cross-origin http start_url, https:host a path.
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"http:evil.example/"}`),
	})
	if len(entries) != 2 || !wave61Loud(entries) {
		t.Fatalf("http: start_url: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"https:evil.example/"}`),
	})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("https: start_url: %+v", entries)
	}
}

func TestWave61BaseAndFirstManifestLink(t *testing.T) {
	// The first <base href> retargets a relative manifest
	// link; a second base and an inert base do not.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<base href="http://evil.example/"><link rel="manifest" href="m.json">`),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("base-retargeted manifest: %+v", entries)
	}
	for name, body := range map[string]string{
		"second base": `<base href="/static/"><base href="http://evil.example/">` +
			`<link rel="manifest" href="m.json">`,
		"inert base": `<template><base href="http://evil.example/"></template>` +
			`<link rel="manifest" href="m.json">`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		if len(entries) != 1 || entries[0].Loud {
			t.Errorf("%s: %+v, want quiet", name, entries)
		}
	}
	// Browsers use the first manifest link; later ones are
	// inert, whichever way round they fall.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<link rel="manifest" href="/m.json">`+
				`<link rel="manifest" href="http://app.example.test/m.json">`),
	})
	if len(entries) != 1 || entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("second manifest link counted: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<link rel="manifest" href="http://app.example.test/m.json">`+
				`<link rel="manifest" href="/m.json">`),
	})
	if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("first manifest link: %+v", entries)
	}
}

func TestWave61IdentityMethodSecrets(t *testing.T) {
	const secret = "SECRET9x7"
	url := "https://user:" + secret + "@app.example.test/a%0aFAKE/page" +
		";jsessionid=" + secret + "?x=" + secret
	body := `<link rel="manifest" href="http://user:` + secret +
		`@app.example.test/m.json;jsessionid=` + secret + `?y=` + secret + `">`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200,
			URL: url, ResponseBody: body},
		{IdentityLabel: "alice\nFAKE", Method: "G\tET", Status: 200,
			URL: url, ResponseBody: body},
		{IdentityLabel: "", Method: "GET", Status: 200,
			URL: url, ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		entries[0].Method != "GET" ||
		!reflect.DeepEqual(entries[0].Identities, []string{"alice"}) {
		t.Fatalf("aggregation: %+v", entries)
	}
	joined := entries[0].Detail() + entries[0].Template +
		strings.Join(entries[0].Shapes, ",")
	if strings.Contains(joined, secret) ||
		strings.Contains(joined, "\n") ||
		strings.Contains(entries[0].Template, ";") {
		t.Fatalf("leak/injection: %q", joined)
	}
}

func TestWave61DeterminismHugeMalformed(t *testing.T) {
	// Kelvin signs before the tag must not shift scanner
	// offsets (strings.ToLower would shrink them).
	body := strings.Repeat("K", 32) +
		`<link rel="manifest" href="http://app.example.test/m.json">`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page", body),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("kelvin prefix: %+v", entries)
	}
	// Deep template nesting, many abrupt comments and many
	// inert links stay bounded and deterministic.
	body = strings.Repeat("<!--x--!>", 5000) +
		strings.Repeat("<template>", 2000) +
		`<link rel="manifest" href="http://app.example.test/m.json">` +
		strings.Repeat("</template>", 2000) +
		strings.Repeat(`<link rel="stylesheet" href="/x.css">`, 2000) +
		`<link rel="manifest" href="http://app.example.test/m.json">`
	ex := []models.Exchange{page("https://app.example.test/page", body)}
	first, second := Analyze(ex), Analyze(ex)
	if len(first) != 1 || !first[0].Loud || first[0].Hits != 1 ||
		!reflect.DeepEqual(first, second) {
		t.Fatalf("huge/determinism: %+v vs %+v", first, second)
	}
	for _, b := range []string{
		"", "<link", "<link rel=", "\x00<link rel='manifest'>",
		"<!--", "<!-->", "<template><link rel=manifest href=/m>",
		strings.Repeat("<a ", 10000), strings.Repeat("<!--", 10000),
	} {
		_ = Analyze([]models.Exchange{
			page("https://app.example.test/page", b),
		})
	}
}
