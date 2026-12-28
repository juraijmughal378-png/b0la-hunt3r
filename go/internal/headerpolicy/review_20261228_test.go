package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave J review (2026-12-28): homoglyph method/header
// spellings, disguised segment leaks, ws/wss default-port
// origin identity, and identity pooling honesty.

func TestReview28HomoglyphMethodAndHeaderName(t *testing.T) {
	// Greek capital epsilon imitates E in the method, and
	// Greek omicron imitates o in the header name: both
	// judge like the plain spelling, as identity labels
	// and Cyrillic header names already do.
	got := Analyze([]models.Exchange{
		exchange("G\u0395T", "https://api.example.test/account/42", 200, authReq,
			[]models.HeaderRecord{hdr("cache-contr\u03bfl", "public, max-age=60")}),
	})
	if len(got) != 1 || got[0].Verdict != VerdictPrivatePublicCache || got[0].Method != "GET" {
		t.Fatalf("homoglyph method/header evaded: %+v", got)
	}
	// Positive control: a genuinely different method stays
	// unjudged for cache.
	got = Analyze([]models.Exchange{
		exchange("POST", "https://api.example.test/account/42", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "public, max-age=60")}),
	})
	if len(got) != 0 {
		t.Fatalf("POST cache verdict fabricated: %+v", got)
	}
}

func TestReview28DisguisedSegmentLeaks(t *testing.T) {
	// A credential pair or address dressed in fullwidth
	// letters, a double-percent-encoded pair, and a
	// math-digit ID segment must not print in the
	// endpoint: each is readable once rendered/decoded.
	fake := "abcd" + "1234"
	paths := []string{
		"/x/\uff54oken=" + fake,      // fullwidth t
		"/x/token%253D" + fake,       // double-encoded =
		"/x/alice\uff20example.test", // fullwidth @
		"/users/usr_\U0001d7d2\U0001d7cf",
		"/users/\uff14\uff12", // fullwidth 42
	}
	for _, path := range paths {
		got := Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test"+path, 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", "public")}),
		})
		if len(got) != 1 {
			t.Fatalf("%s: got %+v", path, got)
		}
		ep := got[0].Endpoint
		if strings.Contains(ep, fake) || strings.Contains(ep, "alice") ||
			strings.Contains(ep, "\U0001d7d2") || strings.Contains(ep, "\uff14") {
			t.Fatalf("%s: endpoint leaked disguised segment: %s", path, ep)
		}
		if strings.Contains(got[0].Detail(), fake) || strings.Contains(got[0].Detail(), "alice") {
			t.Fatalf("%s: detail leaked disguised segment: %s", path, got[0].Detail())
		}
	}
	// Positive control: ordinary route words survive.
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/password-reset", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "public")}),
	})
	if len(got) != 1 || got[0].Endpoint != "/password-reset" {
		t.Fatalf("route word folded: %+v", got)
	}
	// Hand-built Detail endpoint with a disguised pair.
	d := Entry{Verdict: VerdictPrivatePublicCache, Method: "GET",
		Endpoint: "/x/\uff54oken=" + fake}.Detail()
	if strings.Contains(d, fake) {
		t.Fatalf("hand-built detail leaked disguised pair: %q", d)
	}
}

func TestReview28WSDefaultPortNotExternal(t *testing.T) {
	// ws/wss name the http/https origin: an explicit
	// default port on the ws target is the same origin
	// as the portless http origin, not an external trust.
	for _, tc := range []struct{ target, origin string }{
		{"ws://api.example.test:80/account", "http://api.example.test"},
		{"wss://api.example.test:443/account", "https://api.example.test"},
	} {
		got := Analyze([]models.Exchange{
			exchange("GET", tc.target, 200,
				[]models.HeaderRecord{hdr("origin", tc.origin)},
				[]models.HeaderRecord{
					hdr("access-control-allow-origin", tc.origin),
					hdr("access-control-allow-credentials", "true"),
				}),
		})
		for _, e := range got {
			if e.Verdict == VerdictCORSCredentialedExt {
				t.Fatalf("%s vs %s fabricated external origin: %+v", tc.target, tc.origin, got)
			}
		}
	}
	// Positive control: a non-default ws port is a
	// different origin and still fires.
	got := Analyze([]models.Exchange{
		exchange("GET", "ws://api.example.test:8080/account", 200,
			[]models.HeaderRecord{hdr("origin", "http://api.example.test")},
			[]models.HeaderRecord{
				hdr("access-control-allow-origin", "http://api.example.test"),
				hdr("access-control-allow-credentials", "true"),
			}),
	})
	found := false
	for _, e := range got {
		found = found || e.Verdict == VerdictCORSCredentialedExt
	}
	if !found {
		t.Fatalf("non-default-port origin no longer fires: %+v", got)
	}
}

func TestReview28IdentityPoolingHonesty(t *testing.T) {
	// Two distinct over-long labels sharing a 128-rune
	// prefix are two identities, not one pooled label;
	// a percent-encoded address label must not print.
	mk := func(label string) models.Exchange {
		e := exchange("GET", "https://api.example.test/account/42", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "public")})
		e.IdentityLabel = label
		return e
	}
	long := strings.Repeat("a", 130)
	got := Analyze([]models.Exchange{mk(long + "x"), mk(long + "y"), mk(long + "x")})
	if len(got) != 1 || len(got[0].Identities) != 2 {
		t.Fatalf("distinct long labels pooled: %+v", got)
	}
	got = Analyze([]models.Exchange{mk("alice%40example.test"), mk("%61lice")})
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	for _, id := range got[0].Identities {
		if strings.Contains(id, "example") || strings.Contains(id, "%40") {
			t.Fatalf("encoded address label printed: %v", got[0].Identities)
		}
	}
	found := false
	for _, id := range got[0].Identities {
		found = found || id == "alice"
	}
	if !found {
		t.Fatalf("percent-encoded alice did not aggregate plainly: %v", got[0].Identities)
	}
}

func TestReview28SameSiteDisguisedSpelling(t *testing.T) {
	// A foreign record's SameSite value dressed with a
	// zero-width / variation-selector spelling judges as
	// the value it imitates, not as an invalid category.
	resp := append([]models.HeaderRecord{}, strongHardening...)
	resp = append(resp, models.HeaderRecord{
		Name: "set-cookie", Present: true,
		Cookies: []models.CookieFlags{
			{SessionLike: true, Secure: false, HTTPOnly: true, SameSite: "no\u200bne"},
		},
	})
	got := Analyze([]models.Exchange{
		rawExchange("GET", "https://api.example.test/", 200, nil, resp),
	})
	seen := map[string]bool{}
	for _, e := range got {
		seen[e.Verdict] = true
	}
	if !seen[VerdictSessionCookieNoneNoSec] || seen[VerdictSessionCookieBadSame] {
		t.Fatalf("disguised SameSite=None misjudged: %+v", got)
	}
	// Positive control: disguised Lax is valid, no verdict.
	resp[len(resp)-1].Cookies[0].SameSite = "Lax\ufe0f"
	resp[len(resp)-1].Cookies[0].Secure = true
	got = Analyze([]models.Exchange{
		rawExchange("GET", "https://api.example.test/", 200, nil, resp),
	})
	for _, e := range got {
		if e.Verdict == VerdictSessionCookieBadSame {
			t.Fatalf("disguised Lax fabricated invalid verdict: %+v", got)
		}
	}
}
