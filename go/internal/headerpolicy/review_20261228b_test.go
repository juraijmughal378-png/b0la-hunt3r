package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AK second pass (2026-12-28): must-understand
// cache semantics, disguised header values, HTML-entity
// segment/identity leaks, and WHATWG backslash URLs.

func TestReview28bMustUnderstandOverridesNoStore(t *testing.T) {
	// RFC 9111 section 5.2.2.3: a cache that understands
	// the status code SHOULD ignore the accompanying
	// no-store. With public/s-maxage also present, a
	// shared cache may therefore store an authorised
	// response: no-store must not suppress the verdict.
	for _, cc := range []string{
		"must-understand, no-store, public",
		"no-store, must-understand, s-maxage=300",
	} {
		got := Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test/account", 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", cc)}),
		})
		if len(got) != 1 {
			t.Fatalf("%q evaded cache verdict: %+v", cc, got)
		}
	}
	// Positive controls: plain no-store still suppresses,
	// and must-understand+no-store alone authorises no
	// shared storage of an authorised response.
	for _, cc := range []string{
		"no-store, public",
		"must-understand, no-store",
		"must-understand, no-store, private, public",
	} {
		got := Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test/account", 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", cc)}),
		})
		if len(got) != 0 {
			t.Fatalf("%q fabricated cache verdict: %+v", cc, got)
		}
	}
}

func TestReview28bDisguisedHeaderValues(t *testing.T) {
	// Header names and SameSite values already fold
	// disguised spellings; the judged values must too:
	// fullwidth/homoglyph/zero-width public, credentials
	// true and unsafe-url evade, while fullwidth nosniff,
	// DENY and HSTS digits fabricate weak/invalid verdicts.
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "ｐub\u200blic, max-age=60")}),
	})
	if len(got) != 1 || got[0].Verdict != VerdictPrivatePublicCache {
		t.Fatalf("disguised public evaded: %+v", got)
	}
	got = Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/data", 200, nil,
			[]models.HeaderRecord{
				hdr("access-control-allow-origin", "＊"),
				hdr("access-control-allow-credentials", "ｔrue"),
			}),
	})
	if len(got) != 1 || got[0].Verdict != VerdictCORSWildcardCreds {
		t.Fatalf("disguised CORS values evaded: %+v", got)
	}
	resp := []models.HeaderRecord{
		hdr("strict-transport-security", "max-age=３１５３６０００"),
		hdr("x-content-type-options", "ｎosniff"),
		hdr("x-frame-options", "ＤＥＮＹ"),
		hdr("referrer-policy", "unsafe-ｕrl"),
		hdr("permissions-policy", "camera=()"),
	}
	got = Analyze([]models.Exchange{
		rawExchange("GET", "https://api.example.test/", 200, nil, resp),
	})
	if len(got) != 1 || got[0].Verdict != VerdictReferrerWeak {
		t.Fatalf("disguised hardening values misjudged: %+v", got)
	}
	// Positive controls: near-miss values stay near-miss.
	got = Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "publicx, max-age=60")}),
	})
	if len(got) != 0 {
		t.Fatalf("publicx fabricated cache verdict: %+v", got)
	}
	resp[0] = hdr("strict-transport-security", "max-age=６０")
	resp[1] = hdr("x-content-type-options", "nosniffx")
	resp[3] = hdr("referrer-policy", "strict-origin")
	got = Analyze([]models.Exchange{
		rawExchange("GET", "https://api.example.test/", 200, nil, resp),
	})
	seen := map[string]bool{}
	for _, e := range got {
		seen[e.Verdict] = true
	}
	if !seen[VerdictHSTSWeak] || !seen[VerdictXCTOInvalid] || seen[VerdictReferrerWeak] {
		t.Fatalf("near-miss hardening values misjudged: %+v", got)
	}
}

func TestReview28bHTMLEntitySegmentAndIdentityLeaks(t *testing.T) {
	// piileak already folds HTML entities; an entity
	// spelling of a credential pair or address is the
	// same readable leak in an endpoint or identity.
	fake := "hunterx"
	// Percent-encoded in the recorded URL, as a literal
	// # would be a fragment delimiter, not path data.
	for _, path := range []string{
		"/x/token%26%2361%3B" + fake,
		"/x/alice%26%2364%3Bexample.test",
		"/x/alice%26%23x40%3Bexample.test",
	} {
		got := Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test"+path, 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", "public")}),
		})
		if len(got) != 1 {
			t.Fatalf("%s: got %+v", path, got)
		}
		if strings.Contains(got[0].Endpoint, fake) ||
			strings.Contains(got[0].Endpoint, "alice") ||
			strings.Contains(got[0].Detail(), fake) {
			t.Fatalf("%s: entity segment leaked: %s", path, got[0].Endpoint)
		}
	}
	e := exchange("GET", "https://api.example.test/account", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	e.IdentityLabel = "alice&#64;example.test"
	got := Analyze([]models.Exchange{e})
	if len(got) != 1 || len(got[0].Identities) != 1 ||
		strings.Contains(got[0].Identities[0], "example") {
		t.Fatalf("entity identity label leaked: %+v", got)
	}
	// Positive control: ordinary route words survive.
	got = Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/password-reset", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "public")}),
	})
	if len(got) != 1 || got[0].Endpoint != "/password-reset" {
		t.Fatalf("route word folded: %+v", got)
	}
}

func TestReview28bBackslashURLJudgedAsBrowser(t *testing.T) {
	// WHATWG URL parsing treats backslashes as slashes
	// for special schemes: the recorded target is the
	// https origin a browser navigated to, so HSTS,
	// endpoint templating and CORS externality judge it.
	resp := []models.HeaderRecord{
		hdr("x-content-type-options", "nosniff"),
		hdr("x-frame-options", "DENY"),
		hdr("referrer-policy", "strict-origin"),
		hdr("permissions-policy", "camera=()"),
	}
	got := Analyze([]models.Exchange{
		rawExchange("GET", `https:\\api.example.test\account\42`, 200, nil, resp),
	})
	found := false
	for _, e := range got {
		found = found || e.Verdict == VerdictHSTSMissing &&
			e.Endpoint == "/account/{id}"
	}
	if !found {
		t.Fatalf("backslash https URL misjudged: %+v", got)
	}
	// Same-origin reflection over a backslash target is
	// not an external trust; a real external origin is.
	mk := func(origin string) []Entry {
		return Analyze([]models.Exchange{
			exchange("GET", `https:\\api.example.test\data`, 200,
				[]models.HeaderRecord{hdr("origin", origin)},
				[]models.HeaderRecord{
					hdr("access-control-allow-origin", origin),
					hdr("access-control-allow-credentials", "true"),
				}),
		})
	}
	for _, e := range mk("https://api.example.test") {
		if e.Verdict == VerdictCORSCredentialedExt {
			t.Fatalf("backslash same-origin fabricated external: %+v", e)
		}
	}
	found = false
	for _, e := range mk("https://evil.example.test") {
		found = found || e.Verdict == VerdictCORSCredentialedExt
	}
	if !found {
		t.Fatal("backslash target hid external origin")
	}
	// Positive control: backslash http still gets no HSTS
	// verdict.
	got = Analyze([]models.Exchange{
		rawExchange("GET", `http:\\api.example.test\account`, 200, nil, resp),
	})
	for _, e := range got {
		if e.Verdict == VerdictHSTSMissing {
			t.Fatalf("http backslash URL fabricated HSTS verdict: %+v", got)
		}
	}
}
