package existoracle

// Hardening 2026-12-19: secret-shaped identity labels and
// methods, token subdomains, loopback/fullwidth authority
// spellings, colon/dotted/fullwidth ID segments, dynamic
// email/IP/short-code body values, error-code body variants,
// evidence volume, and unparseable-URL grouping.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestH19IdentityLabelLeakageAndFolding(t *testing.T) {
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "GET", "/orders/1", 403, "x"),
		ex("alice@example.com", "GET", "/orders/2", 404, "y"),
		ex("ａｌｉｃｅ", "GET", "/orders/3", 404, "y"),
		ex("alice", "GET", "/orders/4", 404, "y"),
		ex("alice\u00ad", "GET", "/orders/5", 404, "y"),
		ex("аlice", "GET", "/orders/6", 404, "y"), // Cyrillic а
	}))
	blob := strings.Join(a.Identities, "|")
	for _, leak := range []string{"ghp_", "alice@example.com", "ａｌｉｃｅ", "\u00ad"} {
		if strings.Contains(blob, leak) {
			t.Fatalf("identities %q leak %q", a.Identities, leak)
		}
	}
	// alice spellings aggregate to one; the two secret-shaped
	// labels display redacted.
	alice := 0
	for _, id := range a.Identities {
		if id == "alice" {
			alice++
		}
	}
	if alice != 1 {
		t.Fatalf("identities = %q, want one aggregated alice", a.Identities)
	}
}

func TestH19MethodLeakageAndFullwidth(t *testing.T) {
	// A token-shaped method must not print; a fullwidth GET
	// is GET, so its 403 meets the plain GET 404.
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "ＧＥＴ", "/orders/1", 403, "x"),
		ex("alice", "GET", "/orders/2", 404, "y"),
	}))
	if a.Verdict != VerdictStatusSplit || a.Method != "GET" {
		t.Fatalf("analysis = %+v, want GET status_split", a)
	}
	b := Analyze([]models.Exchange{
		ex("alice", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123", "/orders/1", 403, "x"),
		ex("alice", "sk-live-abcdefgh12345678", "/orders/2", 404, "y"),
	})
	for _, an := range b {
		if strings.Contains(an.Template+an.Method, "GHP") ||
			strings.Contains(an.Template+an.Method, "SK-LIVE") {
			t.Fatalf("token method leaked: %+v", an)
		}
		if an.Verdict == VerdictStatusSplit {
			t.Fatalf("distinct token methods grouped into a split: %+v", an)
		}
	}
	// Ordinary custom methods stay readable and distinct.
	if got := normalizeMethod("PROPFIND"); got != "PROPFIND" {
		t.Fatalf("normalizeMethod(PROPFIND) = %q", got)
	}
	if got := normalizeMethod("M-SEARCH"); got != "M-SEARCH" {
		t.Fatalf("normalizeMethod(M-SEARCH) = %q", got)
	}
}

func TestH19HostLeakageAndAuthoritySpellings(t *testing.T) {
	// Token subdomain must not print, and two different
	// token subdomains must not group into one split.
	analyses := Analyze([]models.Exchange{
		ex("alice", "GET", "https://sk-live-abcdefgh12345678.example.test/orders/1", 403, "x"),
		ex("alice", "GET", "https://sk-live-zyxwvuts87654321.example.test/orders/2", 404, "y"),
	})
	if len(analyses) != 2 {
		t.Fatalf("analyses = %+v, want one per token host", analyses)
	}
	for _, a := range analyses {
		if strings.Contains(a.Host, "sk-live") || a.Verdict == VerdictStatusSplit {
			t.Fatalf("token host leaked/grouped: %+v", a)
		}
	}
	// Loopback IPv4-mapped hex, double trailing dot and
	// fullwidth host spellings are the same authority.
	for _, pair := range [][2]string{
		{"https://[::ffff:7f00:1]/orders/1", "https://localhost/orders/2"},
		{"https://[0:0:0:0:0:ffff:127.0.0.1]/orders/1", "https://127.0.0.1/orders/2"},
		{"https://example.test../orders/1", "https://example.test/orders/2"},
		{"https://ｅｘａｍｐｌｅ.test/orders/1", "https://example.test/orders/2"},
	} {
		a := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 403, "x"),
			ex("alice", "GET", pair[1], 404, "y"),
		}))
		if a.Verdict != VerdictStatusSplit {
			t.Fatalf("%q vs %q: %+v, want status_split", pair[0], pair[1], a)
		}
	}
}

func TestH19TemplateIDSpellings(t *testing.T) {
	cases := map[string]string{
		"/orders/42:cancel":  "GET /orders/{id}:cancel",
		"/orders/43:cancel":  "GET /orders/{id}:cancel",
		"/orders/42.json":    "GET /orders/{id}.json",
		"/orders/１００１":       "GET /orders/{id}",
		"/orders/-42":        "GET /orders/{id}",
		"/orders/0x2a":       "GET /orders/{id}",
		"/оrders/1":          "GET /orders/{id}", // Cyrillic о
		"/api/v1.2/orders/1": "GET /api/v1.2/orders/{id}",
		"/orders/42":         "GET /orders/{id}",
	}
	for in, want := range cases {
		if got := EndpointTemplate("GET", in); got != want {
			t.Errorf("EndpointTemplate(%q) = %q, want %q", in, got, want)
		}
	}
	// Credential colon pair never prints its value; plain
	// word pairs stay structure.
	if got := EndpointTemplate("GET", "/x/user:hunter2secret"); strings.Contains(got, "hunter2secret") {
		t.Fatalf("colon credential leaked: %q", got)
	}
	if got := EndpointTemplate("GET", "/x/en:us"); got != "GET /x/en:us" {
		t.Fatalf("word pair folded: %q", got)
	}
	// A very long path templates bounded, not verbatim.
	long := "/" + strings.Repeat("segment/", 500) + "1"
	if got := EndpointTemplate("GET", long); len(got) > 600 {
		t.Fatalf("long template = %d chars, want bounded", len(got))
	}
}

func TestH19BodyDynamicValuesAndErrorCodes(t *testing.T) {
	// Bodies differing only in a dynamic email / IP / short
	// mixed-case code are one error variant, and none of
	// those values lands in evidence.
	for _, pair := range [][2]string{
		{"denied for alice@example.com", "denied for bob@example.com"},
		{"denied from 10.0.0.1", "denied from 192.168.1.20"},
		{"denied code Xk9mQ2wZ", "denied code Qw8eR5tY"},
	} {
		a := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "/orders/1", 403, pair[0]),
			ex("alice", "GET", "/orders/2", 403, pair[1]),
		}))
		if a.BodySplit || a.Verdict != VerdictNoSplit {
			t.Fatalf("%q vs %q: %+v, want no split for dynamic-only difference", pair[0], pair[1], a)
		}
		blob := strings.Join(a.Bodies403, "|")
		for _, leak := range []string{"alice@example.com", "bob@example.com", "10.0.0.1", "Xk9mQ2wZ"} {
			if strings.Contains(blob, leak) {
				t.Fatalf("evidence %q leaks %q", blob, leak)
			}
		}
	}
	// Uppercase canary spelling is still a canary marker.
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/orders/1", 403, "error B0LA-CANARY-0123456789ABCDEF0123456789ABCDEF"),
		ex("alice", "GET", "/orders/2", 404, "missing"),
	}))
	if blob := strings.Join(a.Bodies403, "|"); strings.Contains(strings.ToLower(blob), "b0la-canary") {
		t.Fatalf("uppercase canary leaked: %q", blob)
	}
	// ALL_CAPS_SNAKE error codes are variant words, not
	// opaque tokens: owner-only vs stranger codes split.
	a = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/orders/1", 403, `{"error":"ERR_403_OWNER_ONLY"}`),
		ex("alice", "GET", "/orders/2", 403, `{"error":"ERR_403_STRANGER_X"}`),
	}))
	if !a.BodySplit {
		t.Fatalf("analysis = %+v, want body split for error-code variants", a)
	}
}

func TestH19EvidenceVolumeAndUnparseableGrouping(t *testing.T) {
	// Distinct evidence rows are capped; the verdict still
	// judges every distinct body.
	exchanges := []models.Exchange{}
	for i := 0; i < 50; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", "/orders/1", 403, fmt.Sprintf("error variant word%d", i)))
	}
	a := hardeningOnly(t, Analyze(exchanges))
	if a.Verdict != VerdictBodySplit {
		t.Fatalf("verdict = %s, want body_split", a.Verdict)
	}
	if len(a.Bodies403) > 20 {
		t.Fatalf("evidence rows = %d, want capped at 20", len(a.Bodies403))
	}
	// Two different unparseable URLs are not one endpoint:
	// no fabricated status split on "GET /". The same
	// unparseable URL repeated still groups with itself.
	analyses := Analyze([]models.Exchange{
		ex("alice", "GET", "://bad url one", 403, "x"),
		ex("alice", "GET", "://other garbage", 404, "y"),
	})
	for _, an := range analyses {
		if an.Verdict == VerdictStatusSplit {
			t.Fatalf("unparseable URLs fabricated a split: %+v", analyses)
		}
	}
	a = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "://bad url one", 403, "x"),
		ex("alice", "GET", "://bad url one", 404, "y"),
	}))
	if a.Verdict != VerdictStatusSplit {
		t.Fatalf("same unparseable URL = %+v, want status_split", a)
	}
}
