package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-7 review (2026-12-26): disguised spellings must
// judge and aggregate like the plain ones, hand-built
// entries must not fabricate a verdict, and ID-shaped
// segments must not print.

func TestReviewMathMethodAndIdentityTwin(t *testing.T) {
	// Math-bold GET is still GET for the cache verdict;
	// small-cap / Cyrillic identity twins are one identity.
	a := exchange("𝐆𝐄𝐓", "https://api.example.test/account/42", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public, max-age=60")})
	b := exchange("GET", "https://api.example.test/account/42", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public, max-age=60")})
	b.IdentityLabel = "ᴀlice"
	c := exchange("GET", "https://api.example.test/account/42", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public, max-age=60")})
	c.IdentityLabel = "аlice" // Cyrillic а
	got := Analyze([]models.Exchange{a, b, c})
	if len(got) != 1 || got[0].Verdict != VerdictPrivatePublicCache {
		t.Fatalf("got %+v", got)
	}
	if got[0].Method != "GET" || got[0].Hits != 3 {
		t.Fatalf("method/hits = %q/%d", got[0].Method, got[0].Hits)
	}
	if len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("identities = %v, want one alice", got[0].Identities)
	}
	// A whsec_ label is a credential, never an identity.
	d := exchange("GET", "https://api.example.test/account/42", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	d.IdentityLabel = "whsec_" + strings.Repeat("z", 24)
	got = Analyze([]models.Exchange{d})
	if len(got) != 1 || len(got[0].Identities) != 1 ||
		strings.Contains(got[0].Identities[0], "whsec") {
		t.Fatalf("whsec label leaked: %+v", got)
	}
}

func TestReviewDisguisedHeaderNames(t *testing.T) {
	// Fullwidth cache-control / authorization names judge
	// like the plain names.
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account/42", 200,
			[]models.HeaderRecord{hdr("ａuthorization", "")},
			[]models.HeaderRecord{hdr("ｃache-control", "public, max-age=60")}),
	})
	if len(got) != 1 || got[0].Verdict != VerdictPrivatePublicCache {
		t.Fatalf("disguised cache headers evaded: %+v", got)
	}
	// A strong HSTS under a fullwidth name is present, not
	// missing: no fabricated hsts_missing.
	resp := []models.HeaderRecord{
		hdr("ｓtrict-transport-security", "max-age=31536000"),
		hdr("x-content-type-options", "nosniff"),
		hdr("x-frame-options", "DENY"),
		hdr("referrer-policy", "strict-origin-when-cross-origin"),
		hdr("permissions-policy", "camera=()"),
	}
	got = Analyze([]models.Exchange{
		rawExchange("GET", "https://api.example.test/", 200, nil, resp),
	})
	for _, e := range got {
		if e.Verdict == VerdictHSTSMissing || e.Verdict == VerdictHSTSWeak {
			t.Fatalf("disguised HSTS name fabricated %s", e.Verdict)
		}
	}
	// Positive control: genuinely absent HSTS still fires.
	got = Analyze([]models.Exchange{
		rawExchange("GET", "https://api.example.test/", 200, nil, resp[1:]),
	})
	found := false
	for _, e := range got {
		found = found || e.Verdict == VerdictHSTSMissing
	}
	if !found {
		t.Fatalf("absent HSTS no longer fires: %+v", got)
	}
}

func TestReviewIDSegmentLeaks(t *testing.T) {
	for _, path := range []string{
		"/users/usr_41", "/files/42.json", "/doc-9", "/things/-42",
	} {
		got := Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test"+path, 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", "public")}),
		})
		if len(got) != 1 {
			t.Fatalf("%s: got %+v", path, got)
		}
		if strings.Contains(got[0].Endpoint, "41") ||
			strings.Contains(got[0].Endpoint, "42") ||
			strings.Contains(got[0].Endpoint, "doc-9") {
			t.Fatalf("%s: endpoint leaked ID: %s", path, got[0].Endpoint)
		}
	}
	// Ordinary route words survive.
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/password-reset", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "public")}),
	})
	if len(got) != 1 || got[0].Endpoint != "/password-reset" {
		t.Fatalf("route word folded: %+v", got)
	}
}

func TestReviewDetailUnknownVerdict(t *testing.T) {
	d := Entry{Verdict: "bogus_verdict", Method: "GET", Endpoint: "/x"}.Detail()
	if strings.Contains(d, "credentialed CORS") {
		t.Fatalf("unknown verdict fabricated CORS claim: %q", d)
	}
	// Positive control: the real external-origin verdict
	// still explains itself.
	d = Entry{Verdict: VerdictCORSCredentialedExt, Method: "GET", Endpoint: "/x"}.Detail()
	if !strings.Contains(d, "credentialed CORS") {
		t.Fatalf("real verdict lost its detail: %q", d)
	}
}

func TestReviewPunycodeOriginNotExternal(t *testing.T) {
	// Punycode and unicode spellings of one host are one
	// origin: reflecting it is not an external trust.
	got := Analyze([]models.Exchange{
		exchange("GET", "https://münchen.de/account", 200,
			[]models.HeaderRecord{hdr("origin", "https://xn--mnchen-3ya.de")},
			[]models.HeaderRecord{
				hdr("access-control-allow-origin", "https://xn--mnchen-3ya.de"),
				hdr("access-control-allow-credentials", "true"),
			}),
	})
	for _, e := range got {
		if e.Verdict == VerdictCORSCredentialedExt {
			t.Fatalf("punycode spelling fabricated external origin: %+v", got)
		}
	}
	// Positive control: a genuinely external origin fires.
	got = Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200,
			[]models.HeaderRecord{hdr("origin", "https://evil.example")},
			[]models.HeaderRecord{
				hdr("access-control-allow-origin", "https://evil.example"),
				hdr("access-control-allow-credentials", "true"),
			}),
	})
	found := false
	for _, e := range got {
		found = found || e.Verdict == VerdictCORSCredentialedExt
	}
	if !found {
		t.Fatalf("external origin no longer fires: %+v", got)
	}
}
