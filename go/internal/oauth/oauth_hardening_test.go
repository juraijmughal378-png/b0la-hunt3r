package oauth

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. These encode the correct
// behaviour for adversarial spellings; where production
// disagrees the test fails and pins the bug.

func TestHardeningIdentityNormalisation(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex(" alice ", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice", "GET", "https://auth.example.test/oauth/token", 200),
		ex("", "GET", "https://auth.example.test/oauth/token", 200),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice] (trimmed, empty dropped)", e.Identities)
	}
}

func TestHardeningMethodSanitisation(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET\n# forged", "https://auth.example.test/oauth/authorize?response_type=token", 200),
	}))
	if strings.ContainsAny(e.Method, " \t\n\r") || strings.Contains(e.Detail(), "\n") {
		t.Fatalf("method %q / detail %q carry control characters", e.Method, e.Detail())
	}
	// An empty method is not a method: it must not mint an
	// entry with a blank Method.
	entries := Analyze([]models.Exchange{
		ex("alice", "  ", "https://auth.example.test/oauth/token", 200),
	})
	for _, en := range entries {
		if strings.TrimSpace(en.Method) == "" {
			t.Fatalf("blank-method entry minted: %+v", en)
		}
	}
}

func TestHardeningEndpointHostNormalisationGrouping(t *testing.T) {
	// Default port and trailing dot are spellings of the
	// same endpoint, not three endpoints.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice", "GET", "https://auth.example.test:443/oauth/token", 200),
		ex("alice", "GET", "https://auth.example.test./oauth/token", 200),
	}))
	if e.Hits != 3 {
		t.Fatalf("hits = %d, want 3 grouped", e.Hits)
	}
}

func TestHardeningTemplateShortAndObjectIDs(t *testing.T) {
	for _, seg := range []string{
		"507f1f77bcf86cd799439011", // 24-hex ObjectId
		"abc123", "cust_42", "-123", "42.json", "u12345",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test/oauth/token/"+seg, 200),
		}))
		if strings.Contains(e.Endpoint, seg) {
			t.Errorf("endpoint %q prints ID segment %q verbatim", e.Endpoint, seg)
		}
	}
}

func TestHardeningTemplateMatrixParamNotLeaked(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/token;jsessionid=zzz999secret", 200),
	}))
	if strings.Contains(e.Endpoint, "zzz999secret") || strings.Contains(e.Endpoint, "jsessionid") {
		t.Fatalf("endpoint %q leaks matrix parameter", e.Endpoint)
	}
}

func TestHardeningTemplateDotAndCaseGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice", "GET", "https://auth.example.test/OAUTH/TOKEN", 200),
		ex("alice", "GET", "https://auth.example.test/oauth/./token", 200),
		ex("alice", "GET", "https://auth.example.test/oauth/x/../token", 200),
	}))
	if e.Hits != 4 {
		t.Fatalf("hits = %d, want 4 grouped (case/dot-segment spellings)", e.Hits)
	}
}

func TestHardeningEncodedPathGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice", "GET", "https://auth.example.test/%6f%61uth/token", 200),
		ex("alice", "GET", "https://auth.example.test/oauth%2ftoken", 200),
	}))
	if e.Hits != 3 {
		t.Fatalf("hits = %d, want 3 grouped (percent-encoded spellings)", e.Hits)
	}
}

func TestHardeningRedirectURISpellings(t *testing.T) {
	cases := []struct {
		redirectURI string
		category    string
	}{
		// WHATWG URL parsing: special scheme without
		// slashes, backslash authority, extra slashes,
		// tab/newline stripping, leading C0 controls.
		{"https:evil.example.test/cb", RedirectExternal},
		{`https:/\evil.example.test/cb`, RedirectExternal},
		{`https:\\evil.example.test/cb`, RedirectExternal},
		{"////evil.example.test/cb", RedirectExternal},
		{"ht\ttps://evil.example.test/cb", RedirectExternal},
		{"https://evil.example.test\t/cb", RedirectExternal},
		{"\x01https://evil.example.test/cb", RedirectExternal},
		// inet_aton / WHATWG IPv4 spellings of loopback.
		{"http://127.1/cb", RedirectLoopback},
		{"http://0177.0.0.1/cb", RedirectLoopback},
		{"http://2130706433/cb", RedirectLoopback},
		{"http://0x7f000001/cb", RedirectLoopback},
	}
	for _, tc := range cases {
		if got := redirectCategory(tc.redirectURI); got != tc.category {
			t.Errorf("redirectCategory(%q) = %q, want %q", tc.redirectURI, got, tc.category)
		}
	}
}

func TestHardeningRedirectParamNameVariants(t *testing.T) {
	// post_logout_redirect_uri is the OIDC RP-initiated
	// logout parameter; redirect_url is the alias several
	// providers accept. Both carry a redirect target.
	for _, param := range []string{"post_logout_redirect_uri", "redirect_url"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&"+param+"=https%3A%2F%2Fevil.example.test%2Fcb", 302),
		}))
		if !e.RedirectURIPresent || e.Verdict != VerdictExternalRedirectURIServed {
			t.Errorf("%s: present=%v verdict=%s, want external redirect served", param, e.RedirectURIPresent, e.Verdict)
		}
	}
}

func TestHardeningPKCEPresenceShapes(t *testing.T) {
	// Falsy JSON shapes are not a code_challenge.
	for _, body := range []string{
		`{"response_type":"code","code_challenge":0}`,
		`{"response_type":"code","code_challenge":{}}`,
		`{"response_type":"code","code_challenge":[]}`,
		`{"response_type":"code","code_challenge":"   "}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://auth.example.test/oauth/authorize", 200, body, ""),
		}))
		if e.Verdict != VerdictPKCEMissingServed || e.CodeChallengePresent {
			t.Errorf("body %s: verdict=%s challengePresent=%v, want pkce_missing_served/false",
				body, e.Verdict, e.CodeChallengePresent)
		}
	}
	// A code_challenge echoed in the RESPONSE body does
	// not prove the request carried one.
	e := only(t, Analyze([]models.Exchange{
		exBody("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code", 200,
			"", `{"code_challenge":"echoed-value"}`),
	}))
	if e.Verdict != VerdictPKCEMissingServed {
		t.Errorf("response-echoed challenge suppressed PKCE signal: verdict=%s", e.Verdict)
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	// Implicit: 199/300 are not a 2xx serve, 299 is.
	for status, want := range map[int]string{
		199: VerdictOAuthRefused,
		299: VerdictImplicitFlowServed,
		300: VerdictOAuthServed,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token", status),
		}))
		if e.Verdict != want {
			t.Errorf("implicit status %d verdict=%s, want %s", status, e.Verdict, want)
		}
	}
	// 304 carries no Location and serves nothing: an
	// external redirect_uri answered 304 is not "served".
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&redirect_uri=https%3A%2F%2Fevil.example.test%2Fcb", 304),
	}))
	if e.Verdict == VerdictExternalRedirectURIServed {
		t.Errorf("304 counted as external redirect served")
	}
	// A real redirect status still fires.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&redirect_uri=https%3A%2F%2Fevil.example.test%2Fcb", 301),
	}))
	if e.Verdict != VerdictExternalRedirectURIServed {
		t.Errorf("301 verdict=%s, want external redirect served", e.Verdict)
	}
}

func TestHardeningSemicolonQuerySeparator(t *testing.T) {
	// Several servers accept ';' as a query separator; the
	// implicit signal must not vanish because of it.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token;client_id=web", 200),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("verdict=%s, want implicit_flow_served", e.Verdict)
	}
}

func TestHardeningSecretValuesNeverPrint(t *testing.T) {
	const secret = "hardening-secret-31337"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token&state="+secret+"&nonce="+secret, 200),
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			"grant_type=authorization_code&code="+secret+"&code_verifier="+secret+"&client_secret="+secret,
			`{"access_token":"`+secret+`","refresh_token":"`+secret+`","id_token":"`+secret+`"}`),
		// Free-text / oversized scope and unrecognised
		// grant values are dropped, never recorded.
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&scope=openid%20"+secret+"%3Dvalue&grant_type="+secret, 200),
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&scope="+strings.Repeat("a", 200), 200),
	})
	if len(entries) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range entries {
		rendered := e.Endpoint + " " + e.Detail() + " " +
			strings.Join(e.ResponseTypes, " ") + strings.Join(e.GrantTypes, " ") +
			strings.Join(e.Scopes, " ") + strings.Join(e.RedirectCategories, " ") +
			strings.Join(e.Identities, " ")
		if strings.Contains(rendered, secret) {
			t.Fatalf("secret leaked in %+v / %s", e, e.Detail())
		}
	}
}

func TestHardeningCrossHostNotMerged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/oauth/authorize?response_type=token", 200),
		ex("alice", "GET", "https://b.example.test/oauth/authorize?response_type=token", 403),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 (one per host)", entries)
	}
	if entries[0].Verdict != VerdictImplicitFlowServed ||
		entries[1].Verdict != VerdictOAuthRefused {
		t.Fatalf("verdicts = %s/%s", entries[0].Verdict, entries[1].Verdict)
	}
}

func TestHardeningResponseTypeShapes(t *testing.T) {
	for _, query := range []string{
		"response_type=CODE",                        // case
		"response_type=code%09id_token",             // tab separator (hybrid)
		"response_type=code&response_type=id_token", // duplicate params
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test/oauth/authorize?"+query, 200),
		}))
		want := VerdictPKCEMissingServed
		if strings.Contains(query, "id_token") {
			want = VerdictImplicitFlowServed
		}
		if e.Verdict != want {
			t.Errorf("%s verdict=%s, want %s", query, e.Verdict, want)
		}
	}
}

func TestHardeningFragmentStripped(t *testing.T) {
	const secret = "fragment-token-999"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/callback#access_token="+secret+"&token_type=Bearer", 200),
	}))
	if strings.Contains(e.Endpoint, secret) || strings.Contains(e.Detail(), secret) {
		t.Fatalf("fragment leaked: %s / %s", e.Endpoint, e.Detail())
	}
}

func TestHardeningDeterminismAndImmutability(t *testing.T) {
	input := []models.Exchange{
		exBody("bob", "POST", "https://auth.example.test/oauth/token", 200,
			"grant_type=refresh_token&scope=openid+profile", `{"scope":"email"}`),
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&scope=openid", 200),
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token", 403),
	}
	snapshot := append([]models.Exchange(nil), input...)
	first := Analyze(input)
	for i := 0; i < 20; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated: %+v", input)
	}
	// Mutating a returned slice must not poison later calls.
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mallory"
		again := Analyze(input)
		for _, e := range again {
			for _, id := range e.Identities {
				if id == "mallory" {
					t.Fatal("returned slices alias internal state")
				}
			}
		}
	}
}
