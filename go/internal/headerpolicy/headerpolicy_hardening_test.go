package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// captured builds an https exchange whose response capture
// was on and carries exactly resp (no strong defaults).
func captured(resp []models.HeaderRecord) models.Exchange {
	return rawExchange("GET", "https://api.example.test/page", 200, nil, resp)
}

func verdictSet(entries []Entry) map[string]bool {
	out := map[string]bool{}
	for _, e := range entries {
		out[e.Verdict] = true
	}
	return out
}

func TestHardeningStrongPostureQuiet(t *testing.T) {
	resp := append([]models.HeaderRecord{hdr("content-type", "text/html")}, strongHardening...)
	if got := Analyze([]models.Exchange{captured(resp)}); len(got) != 0 {
		t.Fatalf("strong posture claimed: %v", verdicts(got))
	}
}

func TestHSTSMissingOnlyOnHTTPS(t *testing.T) {
	https := verdictSet(Analyze([]models.Exchange{captured(
		[]models.HeaderRecord{hdr("content-type", "text/html")})}))
	if !https[VerdictHSTSMissing] {
		t.Fatalf("https without HSTS not flagged: %v", https)
	}
	httpEx := rawExchange("GET", "http://api.example.test/page", 200, nil,
		[]models.HeaderRecord{hdr("content-type", "text/html")})
	if verdictSet(Analyze([]models.Exchange{httpEx}))[VerdictHSTSMissing] {
		t.Fatal("http response flagged hsts_missing")
	}
}

func TestHSTSWeakShapes(t *testing.T) {
	for _, value := range []string{
		"max-age=86400", "max-age=0", "includeSubDomains",
		"max-age=soon", "max-age=31535999",
	} {
		resp := append([]models.HeaderRecord{
			hdr("strict-transport-security", value)}, strongHardening[1:]...)
		got := verdictSet(Analyze([]models.Exchange{captured(resp)}))
		if !got[VerdictHSTSWeak] || got[VerdictHSTSMissing] {
			t.Errorf("HSTS %q: got %v, want weak only", value, got)
		}
	}
	// Present but value not recorded (dropped over-long):
	// neither missing nor weak.
	resp := append([]models.HeaderRecord{
		hdr("strict-transport-security", "")}, strongHardening[1:]...)
	got := verdictSet(Analyze([]models.Exchange{captured(resp)}))
	if got[VerdictHSTSWeak] || got[VerdictHSTSMissing] {
		t.Fatalf("valueless HSTS claimed: %v", got)
	}
}

func TestXCTOInvalidAndReferrerWeak(t *testing.T) {
	resp := []models.HeaderRecord{
		hdr("strict-transport-security", "max-age=63072000"),
		hdr("x-content-type-options", "sniff"),
		hdr("x-frame-options", "SAMEORIGIN"),
		hdr("referrer-policy", "unsafe-url"),
		hdr("permissions-policy", "camera=()"),
	}
	got := verdictSet(Analyze([]models.Exchange{captured(resp)}))
	if !got[VerdictXCTOInvalid] || !got[VerdictReferrerWeak] || len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	// Fallback list: last recognised token is effective.
	resp[3] = hdr("referrer-policy", "unsafe-url, strict-origin")
	got = verdictSet(Analyze([]models.Exchange{captured(resp)}))
	if got[VerdictReferrerWeak] {
		t.Fatalf("fallback referrer policy claimed weak: %v", got)
	}
	resp[3] = hdr("referrer-policy", "banana")
	got = verdictSet(Analyze([]models.Exchange{captured(resp)}))
	if !got[VerdictReferrerWeak] {
		t.Fatalf("unrecognised referrer policy not weak: %v", got)
	}
}

func TestFrameProtectionShapes(t *testing.T) {
	base := []models.HeaderRecord{
		hdr("strict-transport-security", "max-age=63072000"),
		hdr("x-content-type-options", "nosniff"),
		hdr("referrer-policy", "same-origin"),
		hdr("permissions-policy", "camera=()"),
	}
	// No XFO, no CSP: missing.
	got := verdictSet(Analyze([]models.Exchange{captured(base)}))
	if !got[VerdictFrameMissing] {
		t.Fatalf("no frame protection not flagged: %v", got)
	}
	// Weak XFO, no CSP: weak.
	weak := append(append([]models.HeaderRecord{}, base...),
		hdr("x-frame-options", "ALLOW-FROM https://other.example.test"))
	got = verdictSet(Analyze([]models.Exchange{captured(weak)}))
	if !got[VerdictFrameWeak] || got[VerdictFrameMissing] {
		t.Fatalf("weak XFO: got %v", got)
	}
	// CSP present (value never recorded): frame aspect is
	// unjudgeable — no verdict, counted in coverage.
	withCSP := append(append([]models.HeaderRecord{}, base...),
		hdr("content-security-policy", ""))
	ex := captured(withCSP)
	got = verdictSet(Analyze([]models.Exchange{ex}))
	if got[VerdictFrameMissing] || got[VerdictFrameWeak] {
		t.Fatalf("CSP-present frame claimed: %v", got)
	}
	if cov := CoverageOf([]models.Exchange{ex}); cov.FrameCSPOnly != 1 {
		t.Fatalf("FrameCSPOnly = %+v", cov)
	}
	// Strong XFO + CSP: judged strong, not CSP-only.
	strong := append(append([]models.HeaderRecord{}, withCSP...),
		hdr("x-frame-options", "DENY"))
	if cov := CoverageOf([]models.Exchange{captured(strong)}); cov.FrameCSPOnly != 0 {
		t.Fatalf("strong XFO counted CSP-only: %+v", cov)
	}
}

func TestPermissionsLegacyFeaturePolicyCounts(t *testing.T) {
	resp := append([]models.HeaderRecord{
		hdr("feature-policy", "camera 'none'")}, strongHardening[:4]...)
	got := verdictSet(Analyze([]models.Exchange{captured(resp)}))
	if got[VerdictPermissionsMissing] {
		t.Fatalf("legacy feature-policy claimed missing: %v", got)
	}
}

func cookieExchange(cookies ...models.CookieFlags) models.Exchange {
	resp := append(append([]models.HeaderRecord{}, strongHardening...),
		models.HeaderRecord{Name: "set-cookie", Present: true, Cookies: cookies})
	return captured(resp)
}

func TestSessionCookieVerdicts(t *testing.T) {
	got := verdictSet(Analyze([]models.Exchange{cookieExchange(
		models.CookieFlags{SessionLike: true})}))
	for _, want := range []string{VerdictSessionCookieNoSecure,
		VerdictSessionCookieNoHTTPOnly, VerdictSessionCookieNoSameSite} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	// Fully-flagged session cookie: quiet.
	got = verdictSet(Analyze([]models.Exchange{cookieExchange(
		models.CookieFlags{SessionLike: true, Secure: true,
			HTTPOnly: true, SameSite: "lax", PathPresent: true})}))
	if len(got) != 0 {
		t.Fatalf("flagged session cookie claimed: %v", got)
	}
	// Non-session cookie with no flags: not judged.
	got = verdictSet(Analyze([]models.Exchange{cookieExchange(
		models.CookieFlags{SessionLike: false})}))
	if len(got) != 0 {
		t.Fatalf("preference cookie claimed: %v", got)
	}
}

func TestSessionCookieSameSiteShapes(t *testing.T) {
	// None without Secure: specific verdict replaces the
	// generic missing-Secure one.
	got := verdictSet(Analyze([]models.Exchange{cookieExchange(
		models.CookieFlags{SessionLike: true, HTTPOnly: true, SameSite: "none"})}))
	if !got[VerdictSessionCookieNoneNoSec] || got[VerdictSessionCookieNoSecure] {
		t.Fatalf("none-without-secure: got %v", got)
	}
	// Invalid category.
	got = verdictSet(Analyze([]models.Exchange{cookieExchange(
		models.CookieFlags{SessionLike: true, Secure: true,
			HTTPOnly: true, SameSite: "invalid"})}))
	if !got[VerdictSessionCookieBadSame] || len(got) != 1 {
		t.Fatalf("invalid samesite: got %v", got)
	}
	// Cookie coverage counted.
	cov := CoverageOf([]models.Exchange{cookieExchange(
		models.CookieFlags{SessionLike: true, Secure: true,
			HTTPOnly: true, SameSite: "strict"})})
	if cov.CookieJudged != 1 || cov.HardeningJudged != 1 {
		t.Fatalf("coverage = %+v", cov)
	}
}

func TestHardeningDetailLines(t *testing.T) {
	for _, verdict := range []string{
		VerdictHSTSMissing, VerdictHSTSWeak, VerdictFrameMissing,
		VerdictFrameWeak, VerdictXCTOMissing, VerdictXCTOInvalid,
		VerdictReferrerMissing, VerdictReferrerWeak,
		VerdictPermissionsMissing, VerdictSessionCookieNoSecure,
		VerdictSessionCookieNoHTTPOnly, VerdictSessionCookieNoSameSite,
		VerdictSessionCookieBadSame, VerdictSessionCookieNoneNoSec,
	} {
		d := Entry{Verdict: verdict, Method: "GET", Endpoint: "/x"}.Detail()
		if !strings.Contains(d, "GET /x") || len(d) < 40 {
			t.Errorf("%s detail = %q", verdict, d)
		}
	}
}
