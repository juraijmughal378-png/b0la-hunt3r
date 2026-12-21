package targetblank

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 AA: <base target> is inherited by
// links with no target of their own, hostname spellings
// fold for origin judgement, percent-encoded hosts
// resolve, bogus/abrupt comments and unquoted-value
// quotes follow the HTML tokenizer, and identity/method
// format characters cannot reach a detail line.

func wave11aaAnalyze(body string) []Entry {
	return Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/home", ResponseBody: body,
	}})
}

const wave11aaCross = `<a href="https://evil.example.test/">x</a>`

func TestWave11AABaseTargetInheritance(t *testing.T) {
	entries := wave11aaAnalyze(`<base target="_blank">` + wave11aaCross)
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoRel ||
		!entries[0].Loud {
		t.Fatalf("base target missed: %+v", entries)
	}
	// Protected and same-origin shapes inherit too.
	entries = wave11aaAnalyze(`<base target="_blank">` +
		`<a href="https://evil.example.test/" rel="noopener">x</a>` +
		`<a href="/local">y</a>`)
	if len(entries) != 2 {
		t.Fatalf("base target shapes: %+v", entries)
	}
	// An explicit target overrides the base; an empty
	// one inherits it.
	entries = wave11aaAnalyze(`<base target="_blank">` +
		`<a href="https://evil.example.test/" target="_self">x</a>`)
	if len(entries) != 0 {
		t.Fatalf("explicit _self overridden by base: %+v", entries)
	}
	entries = wave11aaAnalyze(`<base target="_blank">` +
		`<a href="https://evil.example.test/" target="">x</a>`)
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("empty target did not inherit: %+v", entries)
	}
	// First base target wins; href and target are picked
	// from the first base carrying each, independently.
	entries = wave11aaAnalyze(`<base href="/sub/">` +
		`<base target="_blank"><base target="_self">` + wave11aaCross)
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("separate base href/target: %+v", entries)
	}
	entries = wave11aaAnalyze(`<base target="_self"><base target="_blank">` +
		wave11aaCross)
	if len(entries) != 0 {
		t.Fatalf("second base target honoured: %+v", entries)
	}
	// A base target quoted in a template is inert, and
	// <area> inherits like <a>.
	entries = wave11aaAnalyze(`<template><base target="_blank"></template>` +
		wave11aaCross)
	if len(entries) != 0 {
		t.Fatalf("template base target honoured: %+v", entries)
	}
	entries = wave11aaAnalyze(`<base target="_blank">` +
		`<map><area href="https://evil.example.test/"></map>`)
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("area did not inherit base target: %+v", entries)
	}
}

func TestWave11AAOriginSpellingFolding(t *testing.T) {
	for name, tc := range map[string]struct{ page, href string }{
		"trailing dot": {"https://app.example.test/",
			"https://app.example.test./x"},
		"ipv4 spelling": {"https://127.0.0.1/", "https://127.1/x"},
		"ipv4 hex":      {"https://127.0.0.1/", "https://0x7f000001/x"},
		"ipv6 expanded": {"https://[::1]/",
			"https://[0:0:0:0:0:0:0:1]/x"},
		"percent same": {"https://app.example.test/",
			"https://%61pp.example.test/x"},
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          tc.page,
			ResponseBody: `<a href="` + tc.href + `" target="_blank">x</a>`,
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel {
			t.Errorf("%s: %+v, want same-origin quiet", name, entries)
		}
	}
	// Percent-encoded cross-origin host still flags, and
	// mapped IPv6 stays distinct from plain IPv4.
	entries := wave11aaAnalyze(
		`<a href="https://%65vil.example.test/x" target="_blank">x</a>`)
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("percent cross-origin host missed: %+v", entries)
	}
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://127.0.0.1/",
		ResponseBody: `<a href="https://[::ffff:127.0.0.1]/x" ` +
			`target="_blank">x</a>`,
	}})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("mapped origin folded into IPv4: %+v", entries)
	}
}

func TestWave11AACommentAndAttrShapes(t *testing.T) {
	anchor := `<a href="https://evil.example.test/" target="_blank">x</a>`
	for name, body := range map[string]string{
		"bogus comment": `<? ` + anchor + ` ?>`,
		"cdata":         `<![CDATA[ ` + anchor + ` ]]>`,
	} {
		if entries := wave11aaAnalyze(body); len(entries) != 0 {
			t.Errorf("%s: inert anchor flagged: %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"abrupt comment":  `<!-->` + anchor,
		"abrupt comment2": `<!--->` + anchor,
		"bang comment":    `<!-- note --!>` + anchor,
		"stray lt text":   `<p>1 < 2</p> x < y ` + anchor,
		"apostrophe": `<a title=don't href="https://evil.example.test/" ` +
			`target="_blank">x</a>`,
	} {
		entries := wave11aaAnalyze(body)
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("%s: real anchor missed: %+v", name, entries)
		}
	}
}

func TestWave11AAAggregationAndBadPort(t *testing.T) {
	body := `<a href="https://evil.example.test/" target="_blank">x</a>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "", Method: "GET", Status: 200,
			URL: "https://app.example.test/a\u202eb", ResponseBody: body},
		{IdentityLabel: "alice\u2060x", Method: "GE\u202eT", Status: 200,
			URL: "https://app.example.test/ab", ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		entries[0].Method != "GET" {
		t.Fatalf("aggregation: %+v", entries)
	}
	if len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "alicex" {
		t.Fatalf("identities: %v", entries[0].Identities)
	}
	if strings.ContainsAny(entries[0].Template+entries[0].Detail(),
		"\u202e\u2060") {
		t.Fatalf("format char reached output: %q %q",
			entries[0].Template, entries[0].Detail())
	}
	entries = wave11aaAnalyze(
		`<a href="https://evil.example.test:99999/x" target="_blank">x</a>`)
	if len(entries) != 0 {
		t.Fatalf("browser-rejected port flagged: %+v", entries)
	}
	entries = wave11aaAnalyze(
		`<a href="https://evil.example.test:65535/x" target="_blank">x</a>`)
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("max valid port missed: %+v", entries)
	}
}
