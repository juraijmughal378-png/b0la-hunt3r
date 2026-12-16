package cspguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-16 (Week-5 FP-killer): meta-policy
// parsing shapes a browser would not honour must not
// suppress the missing-CSP verdict, and shapes a browser
// would honour must not be missed. Each bug below was
// confirmed failing before its fix.

func hardHTML(body string) []Entry {
	return Analyze([]models.Exchange{
		htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"},
		}, body),
	})
}

// A commented-out meta policy enforces nothing: the page is
// missing CSP, not meta-only. data-http-equiv / data-content
// are not the real attributes either.
func TestHardeningCommentedAndDataAttrMetaNotPolicy(t *testing.T) {
	for _, body := range []string{
		`<html><head><!-- <meta http-equiv="Content-Security-Policy" content="script-src 'self'"> --></head></html>`,
		`<html><head><!-- retired policy
<meta http-equiv="Content-Security-Policy" content="script-src 'self'">
--></head></html>`,
		`<html><head><meta data-http-equiv="Content-Security-Policy" content="script-src 'self'"></head></html>`,
		`<html><head><meta http-equiv="Content-Security-Policy" data-content="script-src 'self'"></head></html>`,
		// Unterminated comment: everything after it is comment.
		`<html><head><!-- <meta http-equiv="Content-Security-Policy" content="script-src 'self'"></head></html>`,
	} {
		entries := hardHTML(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Fatalf("body %q entries = %+v, want missing-on-html only", body, entries)
		}
	}
	// A real meta after a closed comment still counts.
	entries := hardHTML(`<html><head><!-- nav --><meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'"></head></html>`)
	by := verdicts(entries)
	if _, ok := by[VerdictMetaOnly]; !ok {
		t.Fatalf("meta after comment entries = %+v", entries)
	}
	if _, ok := by[VerdictScriptUnsafeInline]; !ok {
		t.Fatalf("meta after comment missing unsafe-inline: %+v", entries)
	}
}

// Browsers accept unquoted attribute values, decode HTML
// entities in them, and a quoted content value may contain
// '>'. All three were missed, reading an enforced page as
// missing CSP (or missing its unsafe shape).
func TestHardeningMetaEncodingTricks(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"unquoted http-equiv",
			`<html><head><meta http-equiv=content-security-policy content="script-src 'unsafe-inline'"></head></html>`,
			VerdictScriptUnsafeInline},
		{"unquoted content",
			`<html><head><meta http-equiv="Content-Security-Policy" content=script-src></head></html>`,
			VerdictMetaOnly},
		{"entity-encoded quotes",
			`<html><head><meta http-equiv="Content-Security-Policy" content="script-src &#39;unsafe-inline&#39;"></head></html>`,
			VerdictScriptUnsafeInline},
		{"entity-encoded http-equiv",
			`<html><head><meta http-equiv="content-security&#45;policy" content="script-src 'unsafe-eval'"></head></html>`,
			VerdictScriptUnsafeEval},
		{"greater-than inside quoted content",
			`<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'; report-uri /r?a>b"></head></html>`,
			VerdictScriptUnsafeInline},
		{"duplicate attribute first wins",
			`<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self'" content="script-src 'unsafe-inline'"></head></html>`,
			VerdictMetaOnly},
	}
	for _, tc := range cases {
		entries := hardHTML(tc.body)
		by := verdicts(entries)
		if _, ok := by[tc.want]; !ok {
			t.Fatalf("%s: entries = %+v, want %s", tc.name, entries, tc.want)
		}
		if tc.name == "duplicate attribute first wins" {
			if _, ok := by[VerdictScriptUnsafeInline]; ok {
				t.Fatalf("duplicate content attribute: second value judged: %+v", entries)
			}
		}
	}
}

// Multiple meta policies intersect in the browser, like
// duplicate headers: a weak first meta beside a nonce meta
// does not permit inline script. An empty first meta must
// not hide a real second one. The same intersection holds
// between an enforcing header and a meta policy.
func TestHardeningMultiplePoliciesIntersect(t *testing.T) {
	weak := `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`
	strongMeta := `<meta http-equiv="Content-Security-Policy" content="script-src 'nonce-abc123'; object-src 'none'; base-uri 'self'">`
	entries := hardHTML(`<html><head>` + weak + strongMeta + `</head></html>`)
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; ok {
		t.Fatalf("weak+strong meta judged unsafe-inline: %+v", entries)
	}
	// Order must not matter.
	entries = hardHTML(`<html><head>` + strongMeta + weak + `</head></html>`)
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; ok {
		t.Fatalf("strong+weak meta judged unsafe-inline: %+v", entries)
	}
	// Empty first meta, real second meta.
	entries = hardHTML(`<html><head><meta http-equiv="Content-Security-Policy" content="">` + weak + `</head></html>`)
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
		t.Fatalf("empty-first meta hid second policy: %+v", entries)
	}
	// Weak header + strong meta: intersection blocks inline.
	shape := models.ParseCSPShape("script-src 'unsafe-inline'")
	entries = Analyze([]models.Exchange{
		htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"},
			{Name: "content-security-policy", Present: true, CSP: &shape},
		}, `<html><head>`+strongMeta+`</head></html>`),
	})
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; ok {
		t.Fatalf("weak header + strong meta judged unsafe-inline: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictMetaOnly]; ok {
		t.Fatalf("header+meta judged meta-only: %+v", entries)
	}
	// Weak header + weak meta still permits inline (true
	// positive must survive the intersection).
	entries = Analyze([]models.Exchange{
		htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"},
			{Name: "content-security-policy", Present: true, CSP: &shape},
		}, `<html><head>`+weak+`</head></html>`),
	})
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
		t.Fatalf("weak header + weak meta not judged unsafe-inline: %+v", entries)
	}
}

// frame-ancestors in a meta policy is ignored by browsers,
// so a meta-only policy can never earn the strong shape on
// its say-so; the frame-ancestors gap stays inventoried.
func TestHardeningMetaFrameAncestorsIgnored(t *testing.T) {
	body := `<html><head><meta http-equiv="Content-Security-Policy" ` +
		`content="script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"></head></html>`
	by := verdicts(hardHTML(body))
	if _, ok := by[VerdictStrongShape]; ok {
		t.Fatalf("meta frame-ancestors earned strong shape: %+v", by)
	}
	if _, ok := by[VerdictFrameAncestorsUnset]; !ok {
		t.Fatalf("meta frame-ancestors gap not inventoried: %+v", by)
	}
}

// Content-Type essence decides HTML: a parameter mentioning
// text/html, or a lookalike media type, is not an HTML page
// (false missing-CSP), while case/space variants are.
func TestHardeningContentTypeEssence(t *testing.T) {
	for _, ct := range []string{
		"application/json; note=text/html",
		"text/htmlx",
		"text/x-html",
		"application/xhtml+xml",
	} {
		entries := Analyze([]models.Exchange{
			htmlPage([]models.HeaderRecord{
				{Name: "content-type", Present: true, Value: ct},
			}, `<html></html>`),
		})
		if len(entries) != 0 {
			t.Fatalf("ct %q entries = %+v, want none", ct, entries)
		}
	}
	for _, ct := range []string{"text/html", "TEXT/HTML ; charset=utf-8", " text/html;charset=utf-8"} {
		entries := Analyze([]models.Exchange{
			htmlPage([]models.HeaderRecord{
				{Name: "content-type", Present: true, Value: ct},
			}, `<html></html>`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Fatalf("ct %q entries = %+v, want missing", ct, entries)
		}
	}
	// Body sniffing without a content type: a custom element
	// or the word in prose is not an HTML document.
	for _, body := range []string{
		`<htmlfoo>custom element</htmlfoo>`,
		`{"note":"<html> in a string"}`,
		`see <!doctype htmlfoo> for details`,
	} {
		entries := Analyze([]models.Exchange{
			htmlPage([]models.HeaderRecord{}, body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`<!DOCTYPE html><p>hi</p>`,
		`<html lang="en"><body>hi</body></html>`,
		"  <HTML>\n<body>hi</body>",
	} {
		entries := Analyze([]models.Exchange{
			htmlPage([]models.HeaderRecord{}, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Fatalf("body %q entries = %+v, want missing", body, entries)
		}
	}
}

// Boundary/huge/unicode shapes must not panic or invent a
// policy: invalid UTF-8, NULs, a meta split by the scan cap,
// and a huge attribute value.
func TestHardeningBoundaryShapes(t *testing.T) {
	bodies := []string{
		"<html>\x00\xff\xfe</html>",
		"<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"" +
			strings.Repeat("a", 300*1024) + "\"></head></html>",
		"<html>" + strings.Repeat("<meta name=\"x\" content=\"y\">", 20000) + "</html>",
		"<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'unsafe-inline' \u202e\"></head></html>",
	}
	for _, body := range bodies {
		_ = hardHTML(body) // must not panic; verdicts vary by shape
	}
	// The unicode-bidi body still carries a real unsafe meta.
	entries := hardHTML(bodies[3])
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
		t.Fatalf("unicode meta entries = %+v", entries)
	}
	// Nil vs empty and a zero exchange stay quiet.
	if entries := Analyze([]models.Exchange{{}}); len(entries) != 0 {
		t.Fatalf("zero exchange entries = %+v", entries)
	}
}
