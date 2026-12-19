package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Cache-Control is a list header: duplicate records
// combine, a quoted extension value must not fabricate a
// directive, any positive s-maxage authorises shared
// storage, and must-revalidate with a freshness lifetime
// is the third RFC 9111 spelling that lets a shared
// cache store an authorised response.
func TestH19CacheControlListSemantics(t *testing.T) {
	// Duplicate records combine (first record alone is
	// quiet, the combined list is public).
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200, authReq,
			[]models.HeaderRecord{
				hdr("cache-control", "max-age=60"),
				hdr("cache-control", "public"),
			}),
	})
	if !verdictSet(got)[VerdictPrivatePublicCache] {
		t.Fatalf("duplicate cache-control records not combined: %+v", got)
	}
	// A quoted extension value containing ", public" is
	// not a public directive.
	got = Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", `x-note="a, public"`)})})
	if verdictSet(got)[VerdictPrivatePublicCache] {
		t.Fatalf("quoted comma fabricated public: %+v", got)
	}
	// Duplicate s-maxage: one positive spelling is enough
	// for some shared cache to store it.
	got = Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "s-maxage=3600, s-maxage=0")})})
	if !verdictSet(got)[VerdictPrivateSharedCache] {
		t.Fatalf("positive s-maxage spelling missed: %+v", got)
	}
	// must-revalidate + max-age authorises shared storage
	// of an authorised response (RFC 9111 section 3.5).
	got = Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "must-revalidate, max-age=3600")})})
	if !verdictSet(got)[VerdictPrivateSharedCache] {
		t.Fatalf("must-revalidate shared storage missed: %+v", got)
	}
	// must-revalidate alone (no freshness) and max-age
	// alone stay quiet, as pinned before.
	for _, cc := range []string{"must-revalidate", "max-age=3600", "must-revalidate, max-age=0"} {
		got = Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test/account", 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", cc)})})
		if len(got) != 0 {
			t.Fatalf("cache-control %q: got %+v, want quiet", cc, got)
		}
	}
}

// A reflected origin spelled with its default port is
// still the reflected external origin; an IPv6 authority
// spelled expanded is the same authority as compressed.
func TestH19CORSOriginCanonicalForms(t *testing.T) {
	mk := func(url, origin, acao string) models.Exchange {
		return exchange("GET", url, 200,
			[]models.HeaderRecord{hdr("origin", origin)},
			[]models.HeaderRecord{
				hdr("access-control-allow-origin", acao),
				hdr("access-control-allow-credentials", "true"),
			})
	}
	got := Analyze([]models.Exchange{mk(
		"https://api.example.test/data",
		"https://app.example.test:443", "https://app.example.test")})
	if !verdictSet(got)[VerdictCORSCredentialedExt] {
		t.Fatalf("default-port reflection missed: %+v", got)
	}
	got = Analyze([]models.Exchange{mk(
		"http://[2001:db8::1]:8080/data",
		"http://[2001:0db8:0000:0000:0000:0000:0000:0001]:8080",
		"http://[2001:0db8:0000:0000:0000:0000:0000:0001]:8080")})
	if verdictSet(got)[VerdictCORSCredentialedExt] {
		t.Fatalf("expanded IPv6 judged external: %+v", got)
	}
	// inet_aton spelling of the target authority is not
	// external either.
	got = Analyze([]models.Exchange{mk(
		"http://192.168.1.1:8080/data",
		"http://3232235777:8080", "http://3232235777:8080")})
	if verdictSet(got)[VerdictCORSCredentialedExt] {
		t.Fatalf("aton authority judged external: %+v", got)
	}
}

// Secret-shaped identity labels and methods must never
// print; fullwidth/format spellings fold so aggregation
// and the cache method check cannot be dodged.
func TestH19IdentityMethodLeakageAndFolding(t *testing.T) {
	secret := "ghp_0123456789abcdefghij0123456789abcd"
	ex1 := exchange("ＧＥＴ", "https://api.example.test/account", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	ex1.IdentityLabel = secret
	ex2 := exchange("GET", "https://api.example.test/account", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	ex2.IdentityLabel = "alice@example.test"
	ex3 := exchange("GET", "https://api.example.test/account", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	ex3.IdentityLabel = "ａlice\u202e"
	ex4 := exchange("GET", "https://api.example.test/account", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	ex4.IdentityLabel = "alice"
	got := Analyze([]models.Exchange{ex1, ex2, ex3, ex4})
	if len(got) != 1 || got[0].Verdict != VerdictPrivatePublicCache || got[0].Hits != 4 {
		t.Fatalf("fullwidth GET / aggregation: %+v", got)
	}
	joined := strings.Join(got[0].Identities, ",") + got[0].Detail() + got[0].Method
	if strings.Contains(joined, secret) || strings.Contains(joined, "alice@example.test") ||
		strings.ContainsRune(joined, '\u202e') {
		t.Fatalf("identity leakage: %q", joined)
	}
	// alice spellings aggregate to one identity.
	count := 0
	for _, id := range got[0].Identities {
		if id == "alice" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("identities = %v", got[0].Identities)
	}
	// A credential recorded as the method never prints.
	ex5 := rawExchange("sk-live-0123456789abcdefghij",
		"https://api.example.test/a", 200, nil,
		[]models.HeaderRecord{hdr("content-type", "text/html")})
	for _, e := range Analyze([]models.Exchange{ex5}) {
		if strings.Contains(e.Method+e.Detail(), "sk-live") {
			t.Fatalf("method leakage: %+v", e)
		}
	}
}

// Bidi/format characters and unbounded segments must not
// ride into the endpoint template or Detail, including
// hand-built entries.
func TestH19EndpointScrubbing(t *testing.T) {
	long := strings.Repeat("route-", 40) + "end"
	ex := rawExchange("GET",
		"https://api.example.test/pro\u202ejects/"+long+"/{sk-live-0123456789abcdefghij}",
		200, nil, []models.HeaderRecord{hdr("content-type", "text/html")})
	got := Analyze([]models.Exchange{ex})
	if len(got) == 0 {
		t.Fatal("hardening verdicts missing")
	}
	for _, e := range got {
		if strings.ContainsRune(e.Endpoint+e.Detail(), '\u202e') ||
			strings.Contains(e.Endpoint, "sk-live") ||
			len(e.Endpoint) > 200 {
			t.Fatalf("endpoint not scrubbed: %q", e.Endpoint)
		}
	}
	hand := Entry{Verdict: VerdictHSTSMissing, Method: "GET\u202e",
		Endpoint: "/x\u202e/sk-live-0123456789abcdefghij"}
	if strings.ContainsRune(hand.Detail(), '\u202e') ||
		strings.Contains(hand.Detail(), "sk-live") {
		t.Fatalf("hand-built detail leakage: %q", hand.Detail())
	}
}

// An unrecognised SameSite category is invalid, duplicate
// list-valued hardening headers combine, and a quoted
// HSTS extension cannot smuggle a weak max-age.
func TestH19CookieAndDuplicateHardening(t *testing.T) {
	resp := append([]models.HeaderRecord{{
		Name: "set-cookie", Present: true,
		Cookies: []models.CookieFlags{
			{SessionLike: true, Secure: true, HTTPOnly: true, SameSite: "banana"},
		},
	}}, strongHardening...)
	if got := verdictSet(Analyze([]models.Exchange{captured(resp)})); !got[VerdictSessionCookieBadSame] {
		t.Fatalf("unrecognised SameSite not invalid: %v", got)
	}
	// Duplicate Referrer-Policy records combine with
	// fallback semantics: the last recognised token wins.
	resp = []models.HeaderRecord{
		hdr("strict-transport-security", "max-age=31536000"),
		hdr("x-content-type-options", "nosniff"),
		hdr("x-frame-options", "DENY"),
		hdr("referrer-policy", "strict-origin"),
		hdr("referrer-policy", "unsafe-url"),
		hdr("permissions-policy", "camera=()"),
	}
	if got := verdictSet(Analyze([]models.Exchange{captured(resp)})); !got[VerdictReferrerWeak] {
		t.Fatalf("duplicate referrer-policy not combined: %v", got)
	}
	// Duplicate XCTO / XFO records combine into a value
	// that is not the single strong token.
	resp = []models.HeaderRecord{
		hdr("strict-transport-security", "max-age=31536000"),
		hdr("x-content-type-options", "nosniff"),
		hdr("x-content-type-options", "junk"),
		hdr("x-frame-options", "DENY"),
		hdr("x-frame-options", "ALLOW-FROM https://evil.example.test"),
		hdr("referrer-policy", "strict-origin"),
		hdr("permissions-policy", "camera=()"),
	}
	got := verdictSet(Analyze([]models.Exchange{captured(resp)}))
	if !got[VerdictXCTOInvalid] || !got[VerdictFrameWeak] {
		t.Fatalf("duplicate XCTO/XFO not combined: %v", got)
	}
	// HSTS: first header wins in browsers; a quoted
	// extension value must not smuggle max-age=0.
	resp = append([]models.HeaderRecord{
		hdr("strict-transport-security",
			`max-age=31536000; report-uri="https://x.example.test/r;max-age=0"`),
	}, strongHardening[1:]...)
	if got := verdictSet(Analyze([]models.Exchange{captured(resp)})); got[VerdictHSTSWeak] {
		t.Fatalf("quoted HSTS extension judged weak: %v", got)
	}
}
