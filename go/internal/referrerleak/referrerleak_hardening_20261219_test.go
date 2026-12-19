package referrerleak

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-19: identity/method/host/param
// leakage, sensitive-name vocabulary and lookalikes,
// Referrer-Policy header, meta/base document position,
// CSS/form/frame loads, origin canonicalisation.

func h19Ex(rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: rawURL, ResponseBody: body}
}

const h19CDN = `<script src="https://cdn.example.net/x.js"></script>`
const h19Page = "https://app.example.test/reset?token=FAKEVALUE19"

func h19ByVerdict(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

// Secret/email identity labels, a credential recorded as
// the method, a token-shaped subresource subdomain and a
// secret glued into a parameter name must never print;
// lookalike spellings of one identity aggregate.
func TestH19IdentityMethodHostParamLeakage(t *testing.T) {
	secret := h19Ex(h19Page, h19CDN)
	secret.IdentityLabel = "sk-live-FAKE19SECRET"
	email := h19Ex(h19Page, h19CDN)
	email.IdentityLabel = "alice@example.test"
	got := Analyze([]models.Exchange{secret, email})
	if len(got) != 1 {
		t.Fatalf("entries = %+v", got)
	}
	if strings.Contains(got[0].Detail(), "FAKE19") ||
		strings.Contains(got[0].Detail(), "alice@example.test") {
		t.Fatalf("identity leaked: %s", got[0].Detail())
	}
	if len(got[0].Identities) != 2 {
		t.Fatalf("distinct secret labels merged: %v", got[0].Identities)
	}
	for _, id := range got[0].Identities {
		if !strings.HasPrefix(id, "{redacted}") {
			t.Fatalf("identity not redacted: %q", id)
		}
	}

	var twins []models.Exchange
	for _, label := range []string{"Alice", "ａｌｉｃｅ", "alice\u200b", "аlice"} {
		ex := h19Ex(h19Page, h19CDN)
		ex.IdentityLabel = label
		twins = append(twins, ex)
	}
	got = Analyze(twins)
	if len(got) != 1 || len(got[0].Identities) != 1 ||
		got[0].Identities[0] != "alice" || got[0].Hits != 4 {
		t.Fatalf("identity twins split: %+v", got)
	}

	ex := h19Ex(h19Page, h19CDN)
	ex.Method = "Bearer sk-live-FAKE19SECRET"
	got = Analyze([]models.Exchange{ex})
	if len(got) != 1 || got[0].Method != "{redacted}" ||
		strings.Contains(got[0].Detail(), "FAKE19") {
		t.Fatalf("method leaked: %+v", got)
	}
	ex.Method = "ＧＥＴ"
	got = Analyze([]models.Exchange{ex})
	if len(got) != 1 || got[0].Method != "GET" {
		t.Fatalf("fullwidth method split: %+v", got)
	}

	got = Analyze([]models.Exchange{h19Ex(h19Page,
		`<script src="https://sk-live-fake19secret.example.net/x.js"></script>`)})
	if len(got) != 1 || strings.Contains(got[0].Detail(), "fake19") {
		t.Fatalf("token subdomain leaked: %+v", got)
	}
	if len(got[0].Hosts) != 1 ||
		!strings.HasPrefix(got[0].Hosts[0], "{redacted}.") {
		t.Fatalf("hosts = %v", got[0].Hosts)
	}

	got = Analyze([]models.Exchange{h19Ex(
		"https://app.example.test/reset?sk-live-FAKE19token=x", h19CDN)})
	if len(got) != 1 || strings.Contains(got[0].Detail(), "FAKE19") {
		t.Fatalf("glued param name leaked: %+v", got)
	}

	ex = h19Ex(h19Page, h19CDN)
	ex.IdentityLabel = strings.Repeat("a", 500)
	got = Analyze([]models.Exchange{ex})
	if len(got) != 1 || len(got[0].Identities) != 1 ||
		utf8.RuneCountInString(got[0].Identities[0]) > 140 {
		t.Fatalf("long identity unbounded: %+v", got)
	}
}

// Credential parameter names sibling inventories flag, plus
// homoglyph/fullwidth/format-char spellings and bracket
// carriers; lookalikes stay quiet.
func TestH19SensitiveParamVocabularyAndLookalikes(t *testing.T) {
	loud := []string{
		"pwd", "passphrase", "passcode", "totp", "pin", "pincode",
		"signature", "secret_key", "api_secret", "access_key",
		"auth", "authorization", "jwt", "session", "reset_code",
		"auth_code", "credential", "credentials", "encryption_key",
		"tоken", "ｔoken", "to\u200bken", "token[]", "data[token]",
		"data[reset_token]",
	}
	for _, name := range loud {
		rawURL := "https://app.example.test/reset?" + name + "=FAKEVALUE19"
		got := Analyze([]models.Exchange{h19Ex(rawURL, h19CDN)})
		if len(got) != 1 || got[0].Verdict != VerdictSensitiveCrossOrigin {
			t.Errorf("param %q entries = %+v, want loud", name, got)
		}
		if len(got) == 1 && strings.Contains(got[0].Detail(), "FAKEVALUE19") {
			t.Errorf("param %q value leaked: %s", name, got[0].Detail())
		}
	}
	quiet := []string{
		"tokenizer", "token_count", "author", "secretary",
		"signature_verified", "zipcode", "country_code",
		"session_count", "auth_provider", "key_id", "public_key",
	}
	for _, name := range quiet {
		rawURL := "https://app.example.test/reset?" + name + "=x"
		if got := Analyze([]models.Exchange{h19Ex(rawURL, h19CDN)}); len(got) != 0 {
			t.Errorf("param %q flagged %+v, want quiet", name, got)
		}
	}
}

// The recorded Referrer-Policy response header is the
// document policy until a meta overrides it; a comma list
// resolves to its last valid token. A present-but-valueless
// header (value not recorded) proves nothing.
func TestH19ReferrerPolicyHeader(t *testing.T) {
	withHeader := func(rawURL, body, value string) models.Exchange {
		ex := h19Ex(rawURL, body)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "Referrer-Policy", Present: true, Value: value},
		}
		return ex
	}
	got := Analyze([]models.Exchange{withHeader(h19Page, h19CDN, "no-referrer")})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
		t.Fatalf("safe header convicted loud: %+v", got)
	}
	got = Analyze([]models.Exchange{withHeader(
		"https://app.example.test/dashboard", h19CDN, "unsafe-url")})
	if _, ok := h19ByVerdict(got)[VerdictPolicyUnsafe]; !ok {
		t.Fatalf("unsafe header missed: %+v", got)
	}
	got = Analyze([]models.Exchange{withHeader(
		h19Page, h19CDN, "unsafe-url, strict-origin")})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
		t.Fatalf("last-valid-token safe header convicted: %+v", got)
	}
	got = Analyze([]models.Exchange{withHeader(
		"https://app.example.test/dashboard", h19CDN,
		"strict-origin, unsafe-url")})
	if _, ok := h19ByVerdict(got)[VerdictPolicyUnsafe]; !ok {
		t.Fatalf("last-valid-token unsafe header missed: %+v", got)
	}
	// Meta overrides header in both directions.
	got = Analyze([]models.Exchange{withHeader(h19Page,
		`<meta name="referrer" content="no-referrer">`+h19CDN, "unsafe-url")})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
		t.Fatalf("safe meta over unsafe header convicted: %+v", got)
	}
	got = Analyze([]models.Exchange{withHeader(
		"https://app.example.test/dashboard",
		`<meta name="referrer" content="unsafe-url">`+h19CDN, "no-referrer")})
	if _, ok := h19ByVerdict(got)[VerdictPolicyUnsafe]; !ok {
		t.Fatalf("unsafe meta over safe header missed: %+v", got)
	}
	// Element policy still wins over the header.
	got = Analyze([]models.Exchange{withHeader(h19Page,
		`<script referrerpolicy="no-referrer" src="https://cdn.example.net/x.js"></script>`,
		"unsafe-url")})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
		t.Fatalf("element policy over header convicted: %+v", got)
	}
	// Valueless header record: nothing proven, loud stands.
	ex := h19Ex(h19Page, h19CDN)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Referrer-Policy", Present: true},
	}
	got = Analyze([]models.Exchange{ex})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; !ok {
		t.Fatalf("valueless header suppressed loud: %+v", got)
	}
}

// Meta and base only govern loads after them; a later valid
// meta replaces an earlier one, an invalid one changes
// nothing.
func TestH19MetaAndBasePosition(t *testing.T) {
	got := Analyze([]models.Exchange{h19Ex(h19Page,
		h19CDN+`<meta name="referrer" content="no-referrer">`)})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; !ok {
		t.Fatalf("late safe meta protected earlier load: %+v", got)
	}
	got = Analyze([]models.Exchange{h19Ex(h19Page,
		`<meta name="referrer" content="unsafe-url">`+
			`<meta name="referrer" content="no-referrer">`+h19CDN)})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
		t.Fatalf("last meta (safe) not honoured: %+v", got)
	}
	got = Analyze([]models.Exchange{h19Ex(
		"https://app.example.test/dashboard",
		`<meta name="referrer" content="no-referrer">`+
			`<meta name="referrer" content="unsafe-url">`+h19CDN)})
	if _, ok := h19ByVerdict(got)[VerdictPolicyUnsafe]; !ok {
		t.Fatalf("last meta (unsafe) missed: %+v", got)
	}
	got = Analyze([]models.Exchange{h19Ex(
		"https://app.example.test/dashboard",
		`<meta name="referrer" content="unsafe-url">`+
			`<meta name="referrer" content="banana">`+h19CDN)})
	if _, ok := h19ByVerdict(got)[VerdictPolicyUnsafe]; !ok {
		t.Fatalf("invalid meta cleared unsafe policy: %+v", got)
	}
	got = Analyze([]models.Exchange{h19Ex(h19Page,
		`<script src="x.js"></script><base href="https://cdn.example.net/">`)})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
		t.Fatalf("late base rewrote earlier load: %+v", got)
	}
}

// CSS url()/@import, form actions, frames, button
// formaction and link imagesrcset all fetch cross-origin
// with the page Referer; CSS comments and strings do not.
func TestH19CSSFormFrameLoads(t *testing.T) {
	loud := []string{
		`<style>.x{background:url(https://cdn.example.net/p.png)}</style>`,
		`<div style="background-image:url('https://cdn.example.net/p.png')"></div>`,
		`<style>@import "https://cdn.example.net/x.css";</style>`,
		`<style>@import url(https://cdn.example.net/x.css);</style>`,
		`<form action="https://cdn.example.net/collect"><input></form>`,
		`<frame src="https://cdn.example.net/f.html">`,
		`<button formaction="https://cdn.example.net/go">x</button>`,
		`<link rel="preload" as="image" imagesrcset="https://cdn.example.net/p.png 1x">`,
	}
	for _, body := range loud {
		got := Analyze([]models.Exchange{h19Ex(h19Page, body)})
		if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; !ok {
			t.Errorf("body %s missed cross-origin load: %+v", body, got)
		}
	}
	inert := []string{
		`<style>/* url(https://cdn.example.net/p.png) */</style>`,
		`<div style="content:'url(https://cdn.example.net/p.png)'"></div>`,
		`<form action="/local"><input></form>`,
		`<style>.x{background:url(data:image/png;base64,iVBORFAKE)}</style>`,
		`<style>.x{background:url(/local.png)}</style>`,
	}
	for _, body := range inert {
		got := Analyze([]models.Exchange{h19Ex(h19Page, body)})
		if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
			t.Errorf("body %s fabricated cross-origin load: %+v", body, got)
		}
	}
	// Document policy protects CSS loads too.
	got := Analyze([]models.Exchange{h19Ex(h19Page,
		`<meta name="referrer" content="no-referrer">`+
			`<style>.x{background:url(https://cdn.example.net/p.png)}</style>`)})
	if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
		t.Fatalf("safe meta did not protect CSS load: %+v", got)
	}
}

// IPv6/punycode spellings of one host are one origin; a
// non-http(s) page and out-of-range ports fetch nothing a
// browser would send a Referer for.
func TestH19OriginCanonicalAndScheme(t *testing.T) {
	same := []struct{ page, body string }{
		{"https://[2001:0db8:0000:0000:0000:0000:0000:0001]/reset?token=FAKEVALUE19",
			`<script src="https://[2001:db8::1]/x.js"></script>`},
		{"https://bücher.example.test/reset?token=FAKEVALUE19",
			`<script src="https://xn--bcher-kva.example.test/x.js"></script>`},
		{"https://xn--bcher-kva.example.test/reset?token=FAKEVALUE19",
			`<script src="https://bücher.example.test/x.js"></script>`},
		{h19Page, `<script src="https://cdn.example.net:99999/x.js"></script>`},
	}
	for _, tc := range same {
		got := Analyze([]models.Exchange{h19Ex(tc.page, tc.body)})
		if _, ok := h19ByVerdict(got)[VerdictSensitiveCrossOrigin]; ok {
			t.Errorf("page %s body %s convicted cross-origin: %+v",
				tc.page, tc.body, got)
		}
	}
	for _, rawURL := range []string{
		"ftp://app.example.test/reset?token=FAKEVALUE19",
		"https://app.example.test:99999/reset?token=FAKEVALUE19",
	} {
		if got := Analyze([]models.Exchange{h19Ex(rawURL, h19CDN)}); len(got) != 0 {
			t.Errorf("url %s flagged %+v, want no entry", rawURL, got)
		}
	}
}

// Hand-built entries and hostile path segments must not
// leak through Detail or the template.
func TestH19DetailHandBuiltAndTemplateScrub(t *testing.T) {
	e := Entry{
		Template: "/reset/sk-live-FAKE19SECRET", Method: "Bearer sk-live-FAKE19SECRET",
		Verdict: VerdictSensitiveCrossOrigin, Loud: true,
		Identities: []string{"sk-live-FAKE19SECRET", "alice@example.test"},
		Hits:       1, Statuses: []int{200},
		Params: []string{"sk-live-FAKE19token"},
		Hosts:  []string{"sk-live-fake19secret.example.net"},
	}
	d := e.Detail()
	if strings.Contains(d, "FAKE19") || strings.Contains(d, "fake19") ||
		strings.Contains(d, "alice@example.test") {
		t.Fatalf("hand-built detail leaked: %s", d)
	}
	for _, rawURL := range []string{
		"https://app.example.test/users/{sk-live-FAKE19SECRET}?token=FAKEVALUE19",
		"https://app.example.test/password=FAKE19SECRET?token=FAKEVALUE19",
		"https://app.example.test/" + strings.Repeat("a", 500) + "?token=FAKEVALUE19",
		"https://app.example.test/pro\u202ejects?token=FAKEVALUE19",
	} {
		got := Analyze([]models.Exchange{h19Ex(rawURL, h19CDN)})
		if len(got) != 1 {
			t.Fatalf("url %s entries = %+v", rawURL, got)
		}
		if strings.Contains(got[0].Detail(), "FAKE19") ||
			strings.ContainsAny(got[0].Template, "\u202e") ||
			utf8.RuneCountInString(got[0].Template) > 200 {
			t.Fatalf("template leaked/unbounded: %q", got[0].Template)
		}
	}
}
