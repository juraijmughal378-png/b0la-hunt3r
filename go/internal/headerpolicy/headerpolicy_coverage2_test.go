package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's remaining verdict
// cases, rank's remaining cases, externalOrigin's
// parse-error path, cacheDirectives' empty-part skip,
// CoverageOf's CORS-only path, the sort's method
// tiebreak, and hardeningVerdicts' SameSite=None
// dedupe (two cookies: one none-without-secure, one
// plain without-secure).
func TestDetailRemainingVerdicts(t *testing.T) {
	cases := []struct {
		verdict  string
		contains string
	}{
		{VerdictPrivateSharedCache, "s-maxage"},
		{VerdictCORSWildcardCreds, "Access-Control-Allow-Origin: *"},
		{VerdictCORSNullOriginCreds, "null origin"},
		{VerdictCORSCredentialedExt, "external origin"},
		{"not-a-real-verdict", "unrecognised header-policy verdict"},
	}
	for _, tc := range cases {
		e := Entry{Verdict: tc.verdict, Method: "GET", Endpoint: "/api/v1/me"}
		if got := e.Detail(); !strings.Contains(got, tc.contains) {
			t.Errorf("Detail(%s) = %q, want it to contain %q", tc.verdict, got, tc.contains)
		}
	}
}

func TestRankAllVerdicts(t *testing.T) {
	ordered := []string{
		VerdictPrivatePublicCache,
		VerdictPrivateSharedCache,
		VerdictCORSWildcardCreds,
		VerdictCORSNullOriginCreds,
		VerdictCORSCredentialedExt,
		VerdictSessionCookieNoSecure,
		VerdictSessionCookieNoHTTPOnly,
		VerdictSessionCookieNoneNoSec,
		VerdictHSTSMissing,
		VerdictHSTSWeak,
		VerdictFrameMissing,
		VerdictFrameWeak,
		VerdictXCTOMissing,
		VerdictXCTOInvalid,
		VerdictReferrerMissing,
		VerdictReferrerWeak,
		VerdictPermissionsMissing,
		VerdictSessionCookieNoSameSite,
	}
	for i, v := range ordered {
		if got := rank(v); got != i {
			t.Errorf("rank(%s) = %d, want %d", v, got, i)
		}
	}
	if got := rank("not-a-real-verdict"); got != 18 {
		t.Errorf("rank(unknown) = %d, want 18 (default, last)", got)
	}
}

func TestExternalOriginParseErrors(t *testing.T) {
	if externalOrigin("://bad", "https://api.example.test/v1/me") {
		t.Fatalf("unparseable origin must not be external")
	}
	if externalOrigin("https://other.example.test", "://bad") {
		t.Fatalf("unparseable URL must not be external")
	}
	if externalOrigin("https://other.example.test", "https://api.example.test/v1/me") != true {
		t.Fatalf("different host must be external")
	}
	if externalOrigin("https://api.example.test", "https://api.example.test/v1/me") {
		t.Fatalf("same host must not be external")
	}
}

func TestCacheDirectivesEmptyParts(t *testing.T) {
	d := cacheDirectives("public, , no-store,, max-age=60")
	if len(d) != 3 {
		t.Fatalf("directives = %v, want 3 (empty parts skipped)", d)
	}
	if d["max-age"] != "60" {
		t.Fatalf("max-age = %q", d["max-age"])
	}
}

func TestCoverageOfCORSOnly(t *testing.T) {
	ex := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/me", Status: 200,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "access-control-allow-origin", Present: true, Value: "https://app.example.test"},
		},
	}
	c := CoverageOf([]models.Exchange{ex})
	if c.CORSJudged != 1 || c.CacheJudged != 0 {
		t.Fatalf("coverage = %+v", c)
	}
	if c.Unjudgeable != 0 {
		t.Fatalf("CORS-judged exchange must not be unjudgeable: %+v", c)
	}
}

func TestHardeningVerdictsNoneNoSecDedupe(t *testing.T) {
	// Two session cookies on one exchange: one
	// SameSite=None without Secure, one plain without
	// Secure. Both verdicts are added, then the generic
	// NoSecure is filtered out as the specific form.
	ex := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: "https://api.example.test/v1/me", Status: 200,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "content-security-policy", Present: true, Value: "default-src 'self'"},
			{Name: "x-frame-options", Present: true, Value: "DENY"},
			{Name: "x-content-type-options", Present: true, Value: "nosniff"},
			{Name: "referrer-policy", Present: true, Value: "strict-origin-when-cross-origin"},
			{Name: "permissions-policy", Present: true, Value: "camera=()"},
			{Name: "strict-transport-security", Present: true, Value: "max-age=31536000"},
			{Name: "set-cookie", Present: true, Cookies: []models.CookieFlags{
				{SessionLike: true, Secure: false, HTTPOnly: true, SameSite: "none"},
				{SessionLike: true, Secure: false, HTTPOnly: true, SameSite: "lax"},
			}},
		},
	}
	got := hardeningVerdicts(ex)
	seen := map[string]bool{}
	for _, v := range got {
		seen[v] = true
	}
	if !seen[VerdictSessionCookieNoneNoSec] {
		t.Fatalf("NoneNoSec missing: %v", got)
	}
	if seen[VerdictSessionCookieNoSecure] {
		t.Fatalf("generic NoSecure must be filtered when NoneNoSec is present: %v", got)
	}
}

func TestAnalyzeSortMethodTiebreak(t *testing.T) {
	// Two exchanges, same verdict (HSTS missing over
	// https), different methods: the sort must order by
	// method after rank.
	mk := func(method string) models.Exchange {
		return models.Exchange{
			IdentityLabel: "alice", Method: method, URL: "https://api.example.test/v1/me", Status: 200,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "x-content-type-options", Present: true, Value: "nosniff"},
				{Name: "content-security-policy", Present: true, Value: "default-src 'self'"},
				{Name: "referrer-policy", Present: true, Value: "strict-origin-when-cross-origin"},
				{Name: "permissions-policy", Present: true, Value: "camera=()"},
			},
		}
	}
	entries := Analyze([]models.Exchange{mk("POST"), mk("GET")})
	var hsts []Entry
	for _, e := range entries {
		if e.Verdict == VerdictHSTSMissing {
			hsts = append(hsts, e)
		}
	}
	if len(hsts) != 2 {
		t.Fatalf("HSTS entries = %+v", entries)
	}
	if hsts[0].Method != "GET" || hsts[1].Method != "POST" {
		t.Fatalf("method tiebreak order = %v", hsts)
	}
}
