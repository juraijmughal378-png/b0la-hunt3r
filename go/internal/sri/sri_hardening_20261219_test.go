package sri

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening: subresource carriers a browser
// fetches beyond script/stylesheet tags — preload and
// modulepreload (SRI applies), icons, frames, obsolete
// background attributes and svg <use> (mixed content) —
// must inventory; lookalikes that fetch nothing stay
// quiet. An input type keyword with padding is not the
// image state, so it loads nothing.
func TestH19PreloadAndPassiveCarriers(t *testing.T) {
	loud := []string{
		`<link rel="preload" as="script" href="https://cdn.example.net/x.js">`,
		`<link rel="modulepreload" href="https://cdn.example.net/x.js">`,
		`<link rel="preload" as="SCRIPT" href="http://cdn.example.net/x.js">`,
	}
	for _, body := range loud {
		got := Analyze([]models.Exchange{page(body)})
		if by := verdicts(got); by[VerdictScriptNoIntegrity].Hits != 1 {
			t.Errorf("preload script missed %q: %+v", body, got)
		}
	}
	got := Analyze([]models.Exchange{page(
		`<link rel="preload" as="style" href="https://cdn.example.net/a.css">` +
			`<link rel="preload" as="script" href="https://cdn.example.net/y.js" integrity="` +
			validIntegrityAttr + `">`)})
	by := verdicts(got)
	if by[VerdictStyleNoIntegrity].Hits != 1 || by[VerdictIntegrityObserved].Hits != 1 {
		t.Errorf("preload style/integrity = %+v", got)
	}
	passive := []string{
		`<link rel="icon" href="http://cdn.example.net/f.ico">`,
		`<link rel="apple-touch-icon" href="http://cdn.example.net/f.png">`,
		`<link rel="manifest" href="http://cdn.example.net/m.json">`,
		`<link rel="preload" as="image" href="http://cdn.example.net/p.png">`,
		// frame src is mixed-active since 2026-12-29
		// (review_20261229_test.go), not passive.
		`<body background="http://img.example.net/bg.png">`,
		`<table><tr><td background="http://img.example.net/bg.png">x</td></tr></table>`,
		`<svg><use href="http://cdn.example.net/s.svg#i"></use></svg>`,
	}
	for _, body := range passive {
		got := Analyze([]models.Exchange{page(body)})
		if len(got) != 1 || got[0].Verdict != VerdictMixedPassive {
			t.Errorf("passive carrier %q = %+v, want mixed passive", body, got)
		}
	}
	quiet := []string{
		`<link rel="dns-prefetch" href="http://cdn.example.net">`,
		`<link rel="preconnect" href="http://cdn.example.net">`,
		`<link rel="preloadx" as="script" href="https://cdn.example.net/x.js">`,
		`<input type=" image " src="http://img.example.net/b.png">`,
		`<input type="imagex" src="http://img.example.net/b.png">`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
			t.Errorf("non-loading lookalike flagged %q: %+v", body, got)
		}
	}
}

// A stylesheet @import is a real subresource fetch: http
// on an https page is active mixed content and a
// cross-origin import carries no integrity. Only leading
// @import rules count — one after another rule, inside a
// comment, or inside a string is inert CSS.
func TestH19CSSImport(t *testing.T) {
	got := Analyze([]models.Exchange{page(
		`<style>@import "http://cdn.example.net/a.css";</style>`)})
	by := verdicts(got)
	if by[VerdictMixedActive].Hits != 1 || by[VerdictStyleNoIntegrity].Hits != 1 {
		t.Errorf("http @import = %+v, want mixed active + style", got)
	}
	for _, body := range []string{
		`<style>@charset "utf-8"; @import url(https://cdn.example.net/a.css);</style>`,
		`<style>/* c */ @import url('https://cdn.example.net/a.css') screen;</style>`,
		`<svg><style>@import "https://cdn.example.net/a.css";</style></svg>`,
	} {
		got := Analyze([]models.Exchange{page(body)})
		if len(got) != 1 || got[0].Verdict != VerdictStyleNoIntegrity {
			t.Errorf("@import %q = %+v, want style verdict", body, got)
		}
	}
	quiet := []string{
		`<style>body { color: red; } @import "https://cdn.example.net/a.css";</style>`,
		`<style>/* @import "https://cdn.example.net/a.css"; */</style>`,
		`<style>body::after { content: "@import 'https://cdn.example.net/a.css'"; }</style>`,
		`<style>@media screen { @import "https://cdn.example.net/a.css"; }</style>`,
		`<style>@import "/local.css";</style>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
			t.Errorf("inert @import flagged %q: %+v", body, got)
		}
	}
}

// Descriptor-less srcset candidates after the first, and
// special-scheme references without slashes
// (https:cdn.example.net/x.js loads from that host in a
// browser), must be judged; a query-only reference loads
// nothing new.
func TestH19SrcsetAndSchemeSpellings(t *testing.T) {
	got := Analyze([]models.Exchange{page(
		`<img srcset="https://img.example.net/a.png, http://img.example.net/b.png">`)})
	if len(got) != 1 || got[0].Verdict != VerdictMixedPassive || got[0].Hits != 1 {
		t.Errorf("descriptor-less srcset = %+v, want one mixed passive hit", got)
	}
	got = Analyze([]models.Exchange{page(
		`<img srcset="data:image/png;base64,AAAA 1x, http://img.example.net/b.png 2x">`)})
	if len(got) != 1 || got[0].Verdict != VerdictMixedPassive {
		t.Errorf("data-uri srcset = %+v, want mixed passive", got)
	}
	got = Analyze([]models.Exchange{page(
		`<script src="https:cdn.example.net/x.js"></script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity ||
		len(got[0].Hosts) != 1 || got[0].Hosts[0] != "cdn.example.net" {
		t.Errorf("slash-less https = %+v, want loud cdn hit", got)
	}
	got = Analyze([]models.Exchange{page(
		`<script src="http:cdn.example.net/x.js"></script>`)})
	by := verdicts(got)
	if by[VerdictMixedActive].Hits != 1 || by[VerdictScriptNoIntegrity].Hits != 1 {
		t.Errorf("slash-less http = %+v, want mixed + script", got)
	}
	for _, body := range []string{
		`<script src="https:?v=2"></script>`,
		`<script src="https:#frag"></script>`,
	} {
		if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
			t.Errorf("same-document reference flagged %q: %+v", body, got)
		}
	}
}

// Origin comparison: a page on a non-default port loading
// the same host on the default port is cross-origin.
// Fullwidth and ideographic-dot host spellings are the
// page host a browser loads from; an IPv6 zone host is
// rejected by browsers and loads nothing; a token-shaped
// subdomain and bidi padding never reach the report.
func TestH19PortAndHostSpellings(t *testing.T) {
	got := Analyze([]models.Exchange{wave60Page(
		"https://app.example.test:8443/d",
		`<script src="https://app.example.test/x.js"></script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
		t.Errorf("non-default page port = %+v, want cross-origin loud", got)
	}
	// Same host, scheme-only difference stays the mixed
	// axis alone (pinned design).
	got = Analyze([]models.Exchange{page(
		`<script src="http://app.example.test/x.js"></script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictMixedActive {
		t.Errorf("same-host http = %+v, want mixed only", got)
	}
	for _, src := range []string{
		"https://ｃdn.example.net/x.js",
		"https://cdn。example。net/x.js",
		"https://cdn.example.net。/x.js",
	} {
		body := `<script src="` + src + `"></script>`
		if got := Analyze([]models.Exchange{wave60Page("https://cdn.example.net/d", body)}); len(got) != 0 {
			t.Errorf("lookalike host %q = %+v, want same-origin silence", src, got)
		}
	}
	if got := Analyze([]models.Exchange{page(
		`<script src="https://[fe80::1%25eth0]/x.js"></script>`)}); len(got) != 0 {
		t.Errorf("zone host flagged: %+v", got)
	}
	secret := "sk" + "-live-abcdefgh12345678"
	got = Analyze([]models.Exchange{page(
		`<script src="https://` + secret + `.example.net/x.js"></script>`)})
	if len(got) != 1 || strings.Contains(got[0].Detail(), secret) {
		t.Errorf("token subdomain leaked: %+v", got)
	}
	got = Analyze([]models.Exchange{page(
		"<script src=\"https://cdn\u202e.example.net/x.js\"></script>")})
	if len(got) != 1 || strings.Contains(got[0].Detail(), "\u202e") ||
		len(got[0].Hosts) != 1 || got[0].Hosts[0] != "cdn.example.net" {
		t.Errorf("bidi host = %+v, want folded cdn.example.net", got)
	}
}

// upgrade-insecure-requests (enforcing header shape or a
// meta policy before the subresource) makes the browser
// upgrade http subresources to https: no mixed content,
// while the cross-origin SRI signal stands. Report-only
// and a meta policy after the load change nothing.
func TestH19CSPUpgradeInsecure(t *testing.T) {
	body := `<script src="http://cdn.example.net/x.js"></script>`
	ex := page(body)
	ex.ResponseHeaders = []models.HeaderRecord{{
		Name: "content-security-policy", Present: true,
		CSP: &models.CSPShape{UpgradeInsecure: true},
	}}
	got := Analyze([]models.Exchange{ex})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
		t.Errorf("header upgrade = %+v, want script verdict only", got)
	}
	ex.ResponseHeaders[0].Name = "content-security-policy-report-only"
	got = Analyze([]models.Exchange{ex})
	if by := verdicts(got); by[VerdictMixedActive].Hits != 1 {
		t.Errorf("report-only upgrade = %+v, want mixed kept", got)
	}
	meta := `<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">`
	got = Analyze([]models.Exchange{page(meta + body)})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
		t.Errorf("meta upgrade = %+v, want script verdict only", got)
	}
	got = Analyze([]models.Exchange{page(body + meta + body)})
	by := verdicts(got)
	if by[VerdictMixedActive].Hits != 1 || by[VerdictScriptNoIntegrity].Hits != 2 {
		t.Errorf("late meta = %+v, want first load mixed, both script", got)
	}
}

// Secret-shaped and email identity labels never print and
// stay distinct; case/fullwidth/homoglyph spellings of
// one identity aggregate. A credential recorded as the
// method never prints. Template segments fold lookalikes,
// drop bidi padding, redact credential pairs and cap
// oversized segments.
func TestH19IdentityMethodTemplateLeakage(t *testing.T) {
	mk := func(id, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL: url, ResponseBody: wave60Cross}
	}
	secretA := "gh" + "p_abcdefgh12345678"
	secretB := "gh" + "p_87654321hgfedcba"
	got := Analyze([]models.Exchange{
		mk(secretA, "GET", "https://app.example.test/d"),
		mk(secretB, "GET", "https://app.example.test/d"),
		mk("alice@example.test", "GET", "https://app.example.test/d"),
		mk("ａlice", "ＧＥＴ", "https://app.example.test/d"),
		mk("Alice", "GET", "https://app.example.test/d"),
		mk("аlice", "GET", "https://app.example.test/d"), // Cyrillic а
	})
	if len(got) != 1 {
		t.Fatalf("entries = %+v, want one aggregated entry", got)
	}
	d := got[0].Detail()
	for _, leak := range []string{secretA, secretB, "alice@example.test"} {
		if strings.Contains(d, leak) {
			t.Errorf("identity leaked %q in %q", leak, d)
		}
	}
	// alice + two distinct secrets + one email = 4 records.
	if len(got[0].Identities) != 4 {
		t.Errorf("identities = %q, want alice + 3 redacted records", got[0].Identities)
	}
	secret := "sk" + "-live-abcdefgh12345678"
	got = Analyze([]models.Exchange{
		mk("alice", "Bearer "+secret, "https://app.example.test/d"),
	})
	if len(got) != 1 || strings.Contains(got[0].Detail(), secret) ||
		!strings.HasPrefix(got[0].Method, "{redacted}") {
		t.Errorf("secret method = %+v, want redacted method", got)
	}
	got = Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/pro\u202ejects/password=hunter2secretvalue"),
		mk("alice", "GET", "https://app.example.test/projects/"+strings.Repeat("a", 300)),
		mk("alice", "GET", "https://app.example.test/ｐrojects"),
	})
	for _, e := range got {
		if strings.Contains(e.Template, "hunter2secretvalue") ||
			strings.Contains(e.Template, "\u202e") ||
			strings.Contains(e.Template, strings.Repeat("a", 200)) {
			t.Errorf("template leaked: %q", e.Template)
		}
	}
	found := false
	for _, e := range got {
		if e.Template == "/projects" && e.Hits == 1 {
			found = true // fullwidth spelling folded to the plain route
		}
	}
	if !found {
		t.Errorf("fullwidth route not folded: %+v", got)
	}
}

// A hand-built entry cannot inject lines or leak secrets
// through Detail, and recorded hosts/identities are
// capped deterministically however many distinct values
// the recording carries.
func TestH19HandBuiltDetailScrubAndCaps(t *testing.T) {
	secret := "sk" + "-live-abcdefgh12345678"
	hand := Entry{
		Method: "Bearer " + secret, Template: "/x\nFAKE-LINE",
		Verdict: VerdictScriptNoIntegrity, Loud: true,
		Identities: []string{"gh" + "p_abcdefgh12345678", "alice@example.test"},
		Hosts:      []string{secret + ".example.net"},
		Hits:       1, Statuses: []int{200},
	}
	d := hand.Detail()
	// The control-bearing segment folds to {redacted}
	// (wave 7B, superseding the wave-60 %0A pin).
	for _, leak := range []string{secret, "gh" + "p_abcdefgh12345678",
		"alice@example.test", "\n"} {
		if strings.Contains(d, leak) {
			t.Errorf("hand-built detail leaked %q: %q", leak, d)
		}
	}
	var exchanges []models.Exchange
	for i := 0; i < 200; i++ {
		body := `<script src="https://cdn` + strings.Repeat("x", i%7) +
			`-` + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) +
			`.example.net/x.js"></script>`
		ex := page(body)
		ex.IdentityLabel = "user-" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26))
		exchanges = append(exchanges, ex)
	}
	first := Analyze(exchanges)
	rev := make([]models.Exchange, len(exchanges))
	for i, ex := range exchanges {
		rev[len(exchanges)-1-i] = ex
	}
	second := Analyze(rev)
	if len(first) != 1 || len(first[0].Hosts) > 64 || len(first[0].Identities) > 64 {
		t.Fatalf("uncapped entry: hosts=%d identities=%d",
			len(first[0].Hosts), len(first[0].Identities))
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("cap depends on exchange order")
	}
}
