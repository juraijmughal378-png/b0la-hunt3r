package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-26 adversarial review: cross-origin pooling,
// disguised labels, secret leakage, count inflation.
func TestReview20261226(t *testing.T) {
	ex := func(id, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, URL: url, Status: 204}
	}
	// A homograph / math-letter host is a different origin:
	// pooling it with the Latin host fabricated the
	// multi-identity verdict and misattributed the endpoint.
	for _, twin := range []string{"https://\u0430.test/x", "https://\U0001d41a.test/x"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "OPTIONS", "https://a.test/x"), ex("bob", "OPTIONS", twin)})
		if len(entries) != 2 {
			t.Fatalf("host twin %q pooled: %+v", twin, entries)
		}
		for _, e := range entries {
			if e.Verdict != VerdictPreflightServed || len(e.Identities) != 1 {
				t.Errorf("host twin %q fabricated multi-identity: %+v", twin, e)
			}
		}
	}
	// Positive control: punycode and unicode spellings are
	// one origin, so a genuine multi-identity still fires.
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://xn--bcher-kva.test/x"),
		ex("bob", "OPTIONS", "https://bücher.test/x")})
	if len(entries) != 1 || entries[0].Verdict != VerdictPreflightServedMultiIdentity {
		t.Errorf("punycode/unicode origin split: %+v", entries)
	}
	// Small-cap / modifier-letter identity twins are alice,
	// not a second identity.
	for _, twin := range []string{
		"\u1d00\u029f\u026a\u1d04\u1d07", // small caps
		"\u1d2c\u02e1\u1d35\u1d9c\u1d31", // modifier letters
		"\u0251\u2113\u026a\u1d04\u212f", // letterlike
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "OPTIONS", "https://a.test/x"), ex(twin, "OPTIONS", "https://a.test/x")})
		if len(entries) != 1 || entries[0].Verdict != VerdictPreflightServed ||
			len(entries[0].Identities) != 1 {
			t.Errorf("disguised twin %q fabricated multi-identity: %+v", twin, entries)
		}
	}
	// Provider-secret labels beyond the old prefix list
	// never print.
	for _, secret := range []string{
		"whsec_abcdefghij", "sk_live_abcdefghij",
		"rk_live_abcdefghij", "npm_abcdefghij", "hf_abcdefghij",
	} {
		entries := Analyze([]models.Exchange{ex(secret, "OPTIONS", "https://a.test/x")})
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}~") ||
			strings.Contains(entries[0].Detail(), "abcdefghij") {
			t.Errorf("secret label %q leaked: %+v", secret, entries)
		}
	}
	// A small-cap origin parameter name still judges, and
	// duplicate parameters in one exchange count once.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://a.test/x?\u1d0f\u0280\u026a\u0262\u026a\u0274=https://evil.test" +
			"&origin=https://evil.test",
		ResponseBody: "see https://evil.test ok"}})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected ||
		entries[0].Hits != 1 {
		t.Errorf("small-cap origin param evaded / inflated: %+v", entries)
	}
	// A small-cap XML origin element name still judges.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "https://a.test/x", RequestBody: "<root><\u1d0f\u0280\u026a\u0262\u026a\u0274>https://evil.test</\u1d0f\u0280\u026a\u0262\u026a\u0274></root>",
		ResponseBody: "see https://evil.test ok"}})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Errorf("small-cap XML origin element evaded: %+v", entries)
	}
	// Secret-shaped and credential-prefixed path segments
	// never print in the endpoint template.
	for _, seg := range []string{"whsec_abcdefghij", "token-abcdefghij"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "OPTIONS", "https://a.test/reset/"+seg)})
		if len(entries) != 1 || strings.Contains(entries[0].Endpoint, "abcdefghij") {
			t.Errorf("segment %q leaked: %+v", seg, entries)
		}
	}
	// Positive control: an ordinary credential-named route
	// word is route structure and survives.
	entries = Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://a.test/password-reset")})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "password-reset") {
		t.Errorf("ordinary route redacted: %+v", entries)
	}
}
