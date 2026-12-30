package frameguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: <base href> resolution, foreign
// content integration points, identity/method/host/template
// leakage and splitting. Failing-first against the
// pre-hardening code unless noted as a pin.

// A browser resolves a relative iframe src against the
// document base URL: a cross-origin (or http) <base href>
// before the iframe makes the frame cross-origin (or
// mixed) even though the src looks same-origin. The first
// base with an href wins; a base after the iframe, or one
// in inert markup, does not retarget it.
func TestH19BaseHrefResolvesFrames(t *testing.T) {
	loud := []struct{ body, verdict string }{
		{`<base href="https://widget.example.net/"><iframe src="/embed"></iframe>`,
			VerdictCrossOriginUnsandboxed},
		{`<base href="http://widget.example.net/"><iframe src="/embed" sandbox="allow-scripts"></iframe>`,
			VerdictHTTPFrame},
		// First base wins over a later same-origin one.
		{`<base href="https://widget.example.net/"><base href="https://app.example.test/"><iframe src="/embed"></iframe>`,
			VerdictCrossOriginUnsandboxed},
		// Protocol-relative base inherits the page scheme.
		{`<base href="//widget.example.net/"><iframe src="embed"></iframe>`,
			VerdictCrossOriginUnsandboxed},
	}
	for _, c := range loud {
		entries := Analyze([]models.Exchange{page(c.body)})
		if _, ok := verdicts(entries)[c.verdict]; !ok {
			t.Errorf("base body %q entries = %+v, want %s loud", c.body, entries, c.verdict)
		}
	}
	quiet := []string{
		// Base after the iframe does not retarget it.
		`<iframe src="/embed"></iframe><base href="https://widget.example.net/">`,
		// Inert bases do not count.
		`<template><base href="https://widget.example.net/"></template><iframe src="/embed"></iframe>`,
		`<script>var b = "<base href='https://widget.example.net/'>";</script><iframe src="/embed"></iframe>`,
		// Same-origin base keeps the frame same-origin.
		`<base href="/subdir/"><iframe src="panel"></iframe>`,
		// An absolute src ignores the base entirely.
		`<base href="https://widget.example.net/"><iframe src="https://app.example.test/panel"></iframe>`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{page(body)})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("base body %q loud %+v, want none loud", body, e)
			}
		}
	}
}

// HTML integration points inside svg/math frame for real:
// SVG foreignObject/desc/title and MathML text integration
// points (mi/mo/mn/ms/mtext). annotation-xml is one only
// with an HTML encoding. A breakout start tag (p, div, br…)
// inside foreign content pops back to HTML, so a following
// iframe is a real frame.
func TestH19ForeignContentIntegrationPoints(t *testing.T) {
	src := `src="https://widget.example.net/x"`
	live := []string{
		`<svg><desc><iframe ` + src + `></iframe></desc></svg>`,
		`<svg><title><iframe ` + src + `></iframe></title></svg>`,
		`<math><mi><iframe ` + src + `></iframe></mi></math>`,
		`<math><mtext><iframe ` + src + `></iframe></mtext></math>`,
		`<math><annotation-xml encoding="text/html"><iframe ` + src + `></iframe></annotation-xml></math>`,
		`<math><annotation-xml encoding="application/xhtml+xml"><iframe ` + src + `></iframe></annotation-xml></math>`,
		`<svg><p><iframe ` + src + `></iframe></svg>`,
		`<math><div><iframe ` + src + `></iframe></math>`,
		`<svg><br><iframe ` + src + `></iframe></svg>`,
	}
	for _, body := range live {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok {
			t.Errorf("live foreign frame %q: %+v, want cross-origin loud", body, entries)
		}
	}
	inert := []string{
		`<math><annotation-xml><iframe ` + src + `></iframe></annotation-xml></math>`,
		`<math><annotation-xml encoding="application/mathml+xml"><iframe ` + src + `></iframe></annotation-xml></math>`,
		`<svg><circle><iframe ` + src + `></iframe></circle></svg>`,
		`<math><mrow><iframe ` + src + `></iframe></mrow></math>`,
	}
	for _, body := range inert {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("inert foreign frame %q flagged: %+v", body, entries)
		}
	}
}

// Secret/email identity labels and credential-shaped
// methods must never print; lookalike spellings of one
// identity/method aggregate instead of splitting.
func TestH19IdentityMethodLeakageAndSplitting(t *testing.T) {
	body := `<iframe src="https://widget.example.net/x"></iframe>`
	var exs []models.Exchange
	for _, label := range []string{"Alice", "alice", "ａlice", "аlice", "alice\u200b", "alice\u202e"} {
		ex := page(body)
		ex.IdentityLabel = label
		exs = append(exs, ex)
	}
	for _, method := range []string{"ＧＥＴ", " g e t "} {
		ex := page(body)
		ex.Method = method
		exs = append(exs, ex)
	}
	entries := Analyze(exs)
	if len(entries) != 1 || entries[0].Hits != len(exs) ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" ||
		entries[0].Method != "GET" {
		t.Fatalf("lookalike splitting: %+v", entries)
	}

	secrets := []string{"sk-live-FAKEFAKEFAKE1111", "ghp_FAKEFAKEFAKEFAKE2222"}
	exs = nil
	for _, label := range append(secrets, "alice@example.test", strings.Repeat("a", 500)) {
		ex := page(body)
		ex.IdentityLabel = label
		exs = append(exs, ex)
	}
	entries = Analyze(exs)
	if len(entries) != 1 {
		t.Fatalf("secret-label entries = %+v", entries)
	}
	// Distinct secret labels stay distinct records.
	if len(entries[0].Identities) != 4 {
		t.Fatalf("secret labels merged: %+v", entries[0].Identities)
	}
	for _, id := range entries[0].Identities {
		if len([]rune(id)) > 140 {
			t.Fatalf("identity label unbounded: %q", id)
		}
	}
	for _, secret := range append(secrets, "alice@example.test") {
		if strings.Contains(entries[0].Detail(), secret) {
			t.Fatalf("identity %q leaked in detail %q", secret, entries[0].Detail())
		}
	}

	for _, method := range []string{"Bearer sk-live-FAKEFAKEFAKE3333", strings.Repeat("X", 500)} {
		ex := page(body)
		ex.Method = method
		entries = Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Method != "{redacted}" ||
			strings.Contains(entries[0].Detail(), "FAKEFAKE") {
			t.Fatalf("method %q leaked: %+v", method, entries)
		}
	}
	// Ordinary methods stay readable and distinct (pin).
	ex := page(body)
	ex.Method = "PROPFIND"
	if entries = Analyze([]models.Exchange{ex}); len(entries) != 1 ||
		entries[0].Method != "PROPFIND" {
		t.Fatalf("ordinary method mangled: %+v", entries)
	}
}

// A token-shaped framed subdomain must not print; host
// spellings a browser IDNA-folds to the page host are
// same-origin, not a loud cross-origin frame. Template
// segments fold lookalikes, drop bidi and stay bounded.
func TestH19HostAndTemplateHygiene(t *testing.T) {
	secret := "sk-live-FAKEFAKEFAKE4444"
	entries := Analyze([]models.Exchange{
		page(`<iframe src="https://` + secret + `.example.net/x"></iframe>`),
	})
	if len(entries) != 1 || strings.Contains(strings.ToLower(entries[0].Detail()), strings.ToLower(secret)) ||
		len(entries[0].Hosts) != 1 || strings.Contains(entries[0].Hosts[0], strings.ToLower(secret)) {
		t.Fatalf("token subdomain leaked: %+v", entries)
	}

	same := []struct{ pageURL, body string }{
		{"https://app.example.test/dashboard", `<iframe src="https://app。example。test/panel"></iframe>`},
		{"https://app.example.test/dashboard", `<iframe src="https://ａpp.example.test/panel"></iframe>`},
		// A double trailing dot is NOT here: it is an
		// invalid host, not the page origin (lane AX
		// 2026-12-30; see laneax_wave7_test.go).
		{"https://bücher.example.test/dashboard", `<iframe src="https://xn--bcher-kva.example.test/panel"></iframe>`},
		{"https://127.0.0.1/dashboard", `<iframe src="https://[::ffff:127.0.0.1]/panel"></iframe>`},
	}
	for _, c := range same {
		ex := page(c.body)
		ex.URL = c.pageURL
		entries := Analyze([]models.Exchange{ex})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("same-origin %s %q loud: %+v", c.pageURL, c.body, e)
			}
		}
		if _, ok := verdicts(entries)[VerdictSameOrigin]; !ok {
			t.Errorf("same-origin %s %q: %+v", c.pageURL, c.body, entries)
		}
	}

	ex := page(`<iframe src="https://widget.example.net/x"></iframe>`)
	ex.URL = "https://app.example.test/pro\u202ejects/" + strings.Repeat("a", 500)
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "\u202e") ||
		len([]rune(entries[0].Template)) > 160 {
		t.Fatalf("template hygiene: %+v", entries)
	}
	// Fullwidth route spelling aggregates with the plain one.
	a := page(`<iframe src="https://widget.example.net/x"></iframe>`)
	b := page(`<iframe src="https://widget.example.net/x"></iframe>`)
	b.URL = "https://app.example.test/ｄashboard"
	if entries = Analyze([]models.Exchange{a, b}); len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("fullwidth template split: %+v", entries)
	}
}

// A hand-built entry must not leak through Detail().
func TestH19HandBuiltDetailScrubbed(t *testing.T) {
	secret := "sk-live-FAKEFAKEFAKE5555"
	e := Entry{
		Template: "/x/" + secret + "\u202e", Method: "Bearer " + secret,
		Verdict: VerdictCrossOriginUnsandboxed, Loud: true,
		Identities: []string{secret, "alice@example.test"},
		Hits:       1, Statuses: []int{200},
		Hosts: []string{secret + ".example.net"},
	}
	if d := e.Detail(); strings.Contains(d, secret) ||
		strings.Contains(d, "alice@example.test") || strings.Contains(d, "\u202e") {
		t.Fatalf("hand-built detail leaked: %q", d)
	}
	// Ordinary entries render unchanged (pin).
	e = Entry{Template: "/dashboard", Method: "GET",
		Verdict: VerdictCrossOriginUnsandboxed, Loud: true,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
		Hosts: []string{"widget.example.net"}}
	if d := e.Detail(); !strings.Contains(d, "GET /dashboard") ||
		!strings.Contains(d, "widget.example.net") ||
		!strings.Contains(d, "identities alice") {
		t.Fatalf("ordinary detail mangled: %q", d)
	}
}

// Pins: shapes already judged correctly stay judged so.
func TestH19Pins(t *testing.T) {
	// A hidden iframe still loads and frames.
	entries := Analyze([]models.Exchange{
		page(`<iframe hidden style="display:none" src="https://widget.example.net/x"></iframe>`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok {
		t.Fatalf("hidden iframe: %+v", entries)
	}
	// Duplicate sandbox: first occurrence wins in browsers.
	entries = Analyze([]models.Exchange{
		page(`<iframe src="https://widget.example.net/x" sandbox="allow-scripts" sandbox="allow-scripts allow-same-origin"></iframe>`),
	})
	if _, ok := verdicts(entries)[VerdictSandboxEscapeCombo]; ok {
		t.Fatalf("duplicate sandbox second won: %+v", entries)
	}
	// Empty srcdoc still takes precedence over src.
	entries = Analyze([]models.Exchange{
		page(`<iframe srcdoc src="https://widget.example.net/x"></iframe>`),
	})
	if len(entries) != 0 {
		t.Fatalf("empty srcdoc framed src: %+v", entries)
	}
	// Vertical tab is not HTML whitespace: one unknown
	// sandbox token, not the escape combo.
	entries = Analyze([]models.Exchange{
		page("<iframe src=\"https://widget.example.net/x\" sandbox=\"allow-scripts\vallow-same-origin\"></iframe>"),
	})
	if _, ok := verdicts(entries)[VerdictSandboxEscapeCombo]; ok {
		t.Fatalf("VT sandbox judged combo: %+v", entries)
	}
	// Userinfo confusion: the framed host is after the @.
	entries = Analyze([]models.Exchange{
		page(`<iframe src="https://app.example.test@widget.example.net/x"></iframe>`),
	})
	e, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]
	if !ok || len(e.Hosts) != 1 || e.Hosts[0] != "widget.example.net" {
		t.Fatalf("userinfo confusion: %+v", entries)
	}
}
