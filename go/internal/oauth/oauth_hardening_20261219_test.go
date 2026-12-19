package oauth

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening: secret-shaped identity labels and
// recorded methods, host-label leakage, backslash/matrix
// path spellings, malformed-parameter and BOM parameter
// loss, scope/grant secret glue, plain PKCE, body cap.

const h19Secret = "sk-live-9f3ac21e77b04d2aa91c55e0deadbeef"

func h19AssertNoSecret(t *testing.T, what, s string) {
	t.Helper()
	if strings.Contains(s, h19Secret) || strings.Contains(s, "9f3ac21e") {
		t.Fatalf("%s leaks the secret: %q", what, s)
	}
}

func TestH19SecretShapedIdentityAndMethodNeverPrint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(h19Secret, "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice "+h19Secret, "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice", "Bearer "+h19Secret, "https://auth.example.test/oauth/token", 200),
	})
	// The two secret-shaped labels stay distinct records
	// under GET, the secret-carrying method is its own
	// redacted-method entry, and the benign label
	// survives verbatim.
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		h19AssertNoSecret(t, "identities", strings.Join(e.Identities, ","))
		h19AssertNoSecret(t, "method", e.Method)
		h19AssertNoSecret(t, "detail", e.Detail())
		for _, id := range e.Identities {
			seen[id] = true
		}
	}
	if len(seen) != 3 || !seen["alice"] {
		t.Fatalf("identities = %v, want alice + 2 distinct redacted", seen)
	}
	// The secret-carrying method must not print either,
	// in any entry.
	entries = Analyze([]models.Exchange{
		ex("alice", "Bearer "+h19Secret, "https://auth.example.test/oauth/token", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	h19AssertNoSecret(t, "method", entries[0].Method)
	h19AssertNoSecret(t, "method detail", entries[0].Detail())
	// Fullwidth / format-char spellings of one identity
	// aggregate instead of minting twins; bidi never rides
	// into a label.
	e := only(t, Analyze([]models.Exchange{
		ex("ａｌｉｃｅ", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice\u200b", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice\u202e", "GET", "https://auth.example.test/oauth/token", 200),
	}))
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
}

func TestH19MethodFoldingAndCaps(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "ＧＥＴ", "https://auth.example.test/oauth/token", 200),
		ex("alice", "GET", "https://auth.example.test/oauth/token", 200),
	}))
	if e.Method != "GET" || e.Hits != 2 {
		t.Fatalf("fullwidth method entry = %+v", e)
	}
	// GET2 is a different recorded verb, not GET.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice", "GET2", "https://auth.example.test/oauth/token", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("GET/GET2 merged: %+v", entries)
	}
	// An unbounded recorded method prints bounded.
	long := strings.Repeat("A", 500)
	e = only(t, Analyze([]models.Exchange{
		ex("alice", long, "https://auth.example.test/oauth/token", 200),
	}))
	if len(e.Method) > 40 || strings.Contains(e.Detail(), long) {
		t.Fatalf("long method printed verbatim: %q", e.Method)
	}
}

func TestH19EndpointHostRedactionAndPortGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://ab3d-ef6h-ijkl-mnop-qrst-uvwx.example.test/oauth/token", 200),
	}))
	if strings.Contains(e.Endpoint, "ab3d-ef6h") {
		t.Fatalf("token subdomain printed: %q", e.Endpoint)
	}
	// Leading-zero port spellings are the same endpoint.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice", "GET", "https://auth.example.test:0443/oauth/token", 200),
	}))
	if e.Hits != 2 {
		t.Fatalf("default-port spelling split: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test:8443/oauth/token", 200),
		ex("alice", "GET", "https://auth.example.test:08443/oauth/token", 200),
	}))
	if e.Hits != 2 || !strings.Contains(e.Endpoint, ":8443") {
		t.Fatalf("leading-zero port split: %+v", e)
	}
}

func TestH19RedirectBackslashAuthorityAndUnicodeDots(t *testing.T) {
	cases := map[string]string{
		// A browser treats the backslash as the path
		// separator, so the authority ends there and the
		// @-tail is path, not userinfo.
		`https://evil.example\@127.0.0.1/cb`: RedirectExternal,
		`https://127.0.0.1\@evil.example/cb`: RedirectLoopback,
		// Ideographic / fullwidth full stops are host
		// label separators to a browser, not a
		// single-label intranet name.
		"https://evil。example。com/cb": RedirectExternal,
		"https://evil．example．com/cb": RedirectExternal,
		// IPv4-mapped and expanded IPv6 loopback.
		"http://[::ffff:7f00:1]/cb":    RedirectLoopback,
		"http://[0:0:0:0:0:0:0:1]/cb":  RedirectLoopback,
		"http://[::ffff:127.0.0.1]/cb": RedirectLoopback,
		"https://sub.localhost./cb":    RedirectLoopback,
		"https://example.com./cb":      RedirectExternal,
	}
	for value, want := range cases {
		if got := redirectCategory(value); got != want {
			t.Errorf("redirectCategory(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestH19MalformedParamDoesNotKillFlowParams(t *testing.T) {
	// One malformed pair must not discard the well-formed
	// flow parameters beside it.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token&x=%zz", 200),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("malformed neighbour killed implicit detection: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			"grant_type=password&x=%zz", ""),
	}))
	if len(e.GrantTypes) != 1 || e.GrantTypes[0] != "password" {
		t.Fatalf("malformed neighbour killed grant_type: %+v", e)
	}
	// A UTF-8 BOM before a JSON or form body is a
	// transport artefact, not a different body.
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/authorize", 200,
			"\ufeff{\"response_type\":\"token\"}", ""),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("BOM JSON body not read: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/authorize", 200,
			"\ufeffresponse_type=token", ""),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("BOM form body not read: %+v", e)
	}
}

func TestH19ScopeAndGrantSecretGlueDropped(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://auth.example.test/oauth/authorize?response_type=code&code_challenge=x"+
				"&scope=openid%20sk-live-abc123%20read:"+h19Secret, 200),
	}))
	joined := strings.Join(e.Scopes, " ") + e.Detail()
	h19AssertNoSecret(t, "scopes", joined)
	if strings.Contains(joined, "sk-live-abc123") {
		t.Fatalf("short secret-shaped scope kept: %v", e.Scopes)
	}
	if len(e.Scopes) != 1 || e.Scopes[0] != "openid" {
		t.Fatalf("scopes = %v, want [openid]", e.Scopes)
	}
	// The IETF grant URN namespace is not a licence to
	// print a secret as its suffix.
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			"grant_type=urn:ietf:params:oauth:grant-type:"+h19Secret, ""),
	}))
	h19AssertNoSecret(t, "grant types", strings.Join(e.GrantTypes, ",")+e.Detail())
	if len(e.GrantTypes) != 0 {
		t.Fatalf("secret-suffixed grant kept: %v", e.GrantTypes)
	}
}

func TestH19BackslashAndMatrixPathDetection(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", `https://auth.example.test\oauth\authorize?response_type=token`, 200),
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token", 200),
	}))
	if e.Verdict != VerdictImplicitFlowServed || e.Hits != 2 {
		t.Fatalf("backslash path spelling missed/split: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://auth.example.test/oauth;jsessionid=zzz999secret/authorize?response_type=token", 200),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("matrix-param path missed: %+v", e)
	}
	if strings.Contains(e.Endpoint, "zzz999secret") || strings.Contains(e.Endpoint, "jsessionid") {
		t.Fatalf("matrix parameter leaked into endpoint: %q", e.Endpoint)
	}
}

func TestH19PlainPKCEChallengeMethodNoted(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&code_challenge_method=plain", 200),
	}))
	if e.Verdict == VerdictPKCEMissingServed {
		t.Fatalf("challenge present but judged missing: %+v", e)
	}
	if !strings.Contains(e.Detail(), "plain") {
		t.Fatalf("plain PKCE method not noted: %s", e.Detail())
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&code_challenge_method=S256", 200),
	}))
	if strings.Contains(e.Detail(), "plain") {
		t.Fatalf("S256 judged plain: %s", e.Detail())
	}
	// A method with no challenge is still PKCE-missing.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://auth.example.test/oauth/authorize?response_type=code&code_challenge_method=plain", 200),
	}))
	if e.Verdict != VerdictPKCEMissingServed {
		t.Fatalf("method-only verdict = %s", e.Verdict)
	}
}

func TestH19OversizedBodyNotParsed(t *testing.T) {
	body := `{"response_type":"token","pad":"` + strings.Repeat("a", 1<<20) + `"}`
	e := only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/authorize", 200, body, ""),
	}))
	if e.Verdict == VerdictImplicitFlowServed {
		t.Fatalf("oversized body was parsed for flow params: %+v", e)
	}
}
