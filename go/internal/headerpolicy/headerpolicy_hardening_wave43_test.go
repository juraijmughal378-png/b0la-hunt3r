package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 43: method/identity padding must not hide a cache
// verdict, split aggregation or inject Detail lines.
func TestWave43MethodIdentityNormalisation(t *testing.T) {
	ex1 := exchange(" get ", "https://api.example.test/account", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	ex1.IdentityLabel = " alice "
	ex2 := exchange("G ET", "https://api.example.test/account", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	ex2.IdentityLabel = "alice\nFAKE"
	got := Analyze([]models.Exchange{ex1, ex2})
	if len(got) != 1 || got[0].Verdict != VerdictPrivatePublicCache {
		t.Fatalf("got %+v", got)
	}
	if got[0].Method != "GET" || got[0].Hits != 2 ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("entry = %+v", got[0])
	}
	if strings.Contains(got[0].Detail(), "\n") {
		t.Fatalf("detail injection: %q", got[0].Detail())
	}
}

// Field-qualified private/no-cache (private="Set-Cookie")
// restricts only those fields; the rest of the response
// is still shared-cacheable, so public beside it is
// loud. An overflowing s-maxage is still > 0.
func TestWave43FieldQualifiedCacheDirectives(t *testing.T) {
	for _, cc := range []string{
		`public, private="Set-Cookie"`,
		`public, no-cache="Set-Cookie"`,
	} {
		got := Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test/account", 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", cc)}),
		})
		if len(got) != 1 || got[0].Verdict != VerdictPrivatePublicCache {
			t.Fatalf("cache-control %q: got %+v", cc, got)
		}
	}
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control",
				"s-maxage=99999999999999999999999")}),
	})
	if len(got) != 1 || got[0].Verdict != VerdictPrivateSharedCache {
		t.Fatalf("huge s-maxage: got %+v", got)
	}
}

// Origin/target host spellings of one authority (default
// port, trailing dot, percent-encoded, loopback forms)
// are not an external origin.
func TestWave43ExternalOriginCanonicalHost(t *testing.T) {
	cases := []struct{ origin, url string }{
		{"https://app.example.test", "https://app.example.test:443/account"},
		{"https://app.example.test.", "https://app.example.test/account"},
		{"https://%61pp.example.test", "https://app.example.test/account"},
		{"http://127.0.0.1:8080", "http://localhost:8080/account"},
		{"http://[::1]:8080", "http://127.1:8080/account"},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{
			exchange("GET", c.url, 200,
				[]models.HeaderRecord{hdr("origin", c.origin)},
				[]models.HeaderRecord{
					hdr("access-control-allow-origin", c.origin),
					hdr("access-control-allow-credentials", "true"),
				}),
		})
		if verdictSet(got)[VerdictCORSCredentialedExt] {
			t.Fatalf("origin %q vs %q judged external: %+v", c.origin, c.url, got)
		}
	}
	// A genuinely external origin still counts.
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200,
			[]models.HeaderRecord{hdr("origin", "https://evil.example.test")},
			[]models.HeaderRecord{
				hdr("access-control-allow-origin", "https://evil.example.test"),
				hdr("access-control-allow-credentials", "true"),
			}),
	})
	if !verdictSet(got)[VerdictCORSCredentialedExt] {
		t.Fatalf("external origin missed: %+v", got)
	}
}

// An overflowing or zero-padded HSTS max-age at/above one
// year is strong, not weak.
func TestWave43HSTSHugeMaxAge(t *testing.T) {
	for _, value := range []string{
		"max-age=99999999999999999999",
		"max-age=031536000",
		"max-age=31536000; includeSubDomains",
	} {
		resp := append([]models.HeaderRecord{
			hdr("strict-transport-security", value)}, strongHardening[1:]...)
		got := verdictSet(Analyze([]models.Exchange{captured(resp)}))
		if got[VerdictHSTSWeak] || got[VerdictHSTSMissing] {
			t.Fatalf("HSTS %q judged weak/missing", value)
		}
	}
}

// Encoded separators/controls in a path segment must not
// forge template segments or Detail lines, and a
// SameSite flag recorded in any case still judges.
func TestWave43TemplateControlsAndSameSiteCase(t *testing.T) {
	ex := rawExchange("GET", "https://api.example.test/a%2Fb/%0aFAKE", 200,
		nil, []models.HeaderRecord{hdr("content-type", "text/html")})
	got := Analyze([]models.Exchange{ex})
	if len(got) == 0 {
		t.Fatal("hardening verdicts missing")
	}
	for _, e := range got {
		if strings.Contains(e.Endpoint, "\n") ||
			strings.Count(e.Endpoint, "/") != 2 {
			t.Fatalf("endpoint forged: %q", e.Endpoint)
		}
		if strings.Contains(e.Detail(), "\n") {
			t.Fatalf("detail injection: %q", e.Detail())
		}
	}
	resp := append([]models.HeaderRecord{{
		Name: "set-cookie", Present: true,
		Cookies: []models.CookieFlags{
			{SessionLike: true, Secure: false, HTTPOnly: true, SameSite: "None"},
		},
	}}, strongHardening...)
	gotSet := verdictSet(Analyze([]models.Exchange{captured(resp)}))
	if !gotSet[VerdictSessionCookieNoneNoSec] {
		t.Fatalf("SameSite=None (capitalised) missed: %v", gotSet)
	}
}
