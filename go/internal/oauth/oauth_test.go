package oauth

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
	}
}

func exBody(identity, method, url string, status int, requestBody, responseBody string) models.Exchange {
	e := ex(identity, method, url, status)
	e.RequestBody = requestBody
	e.ResponseBody = responseBody
	return e
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestImplicitFlowServed(t *testing.T) {
	for _, responseType := range []string{"token", "id_token", "code+id_token", "id_token%20token"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type="+responseType+"&client_id=web", 200),
		}))
		if e.Verdict != VerdictImplicitFlowServed {
			t.Fatalf("response_type %s verdict = %s", responseType, e.Verdict)
		}
		if e.Method != "GET" || e.Endpoint != "https://auth.example.test/oauth/authorize" || e.Hits != 1 {
			t.Fatalf("entry = %+v", e)
		}
		if !strings.Contains(e.Detail(), "signal only") {
			t.Fatalf("detail must stay a signal, not a finding: %s", e.Detail())
		}
	}
}

func TestImplicitNotServedIsRefused(t *testing.T) {
	// Implicit asked for but refused, and implicit only
	// redirected (3xx): neither is implicit_flow_served,
	// which requires a 2xx serve.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token", 403),
	}))
	if e.Verdict != VerdictOAuthRefused {
		t.Fatalf("403 verdict = %s", e.Verdict)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token", 302),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("302 verdict = %s", e.Verdict)
	}
}

func TestPKCEMissingServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth2/authorize?response_type=code&scope=openid+profile", 200),
	}))
	if e.Verdict != VerdictPKCEMissingServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.CodeChallengePresent {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.ResponseTypes, []string{"code"}) ||
		!reflect.DeepEqual(e.Scopes, []string{"openid", "profile"}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestPKCEPresentServedIsOAuthServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&code_challenge_method=S256", 200),
	}))
	if e.Verdict != VerdictOAuthServed || !e.CodeChallengePresent {
		t.Fatalf("entry = %+v", e)
	}
	// code_challenge_method alone is not a challenge, and
	// an empty code_challenge is no challenge either.
	for _, query := range []string{
		"response_type=code&code_challenge_method=S256",
		"response_type=code&code_challenge=",
	} {
		e = only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test/oauth/authorize?"+query, 200),
		}))
		if e.Verdict != VerdictPKCEMissingServed {
			t.Fatalf("%s verdict = %s", query, e.Verdict)
		}
	}
	// Review 2026-12-27: 302 is issuance, so a code
	// flow redirected without PKCE is pkce_missing.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code", 302),
	}))
	if e.Verdict != VerdictPKCEMissingServed {
		t.Fatalf("302 verdict = %s", e.Verdict)
	}
}

func TestExternalRedirectURIServed(t *testing.T) {
	for _, status := range []int{200, 302} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&redirect_uri=https%3A%2F%2Fevil.example.test%2Fcb", status),
		}))
		if e.Verdict != VerdictExternalRedirectURIServed {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
		if !reflect.DeepEqual(e.RedirectCategories, []string{RedirectExternal}) || !e.RedirectURIPresent {
			t.Fatalf("entry = %+v", e)
		}
	}
	// External redirect_uri but refused: no serve, no flag.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&redirect_uri=https%3A%2F%2Fevil.example.test%2Fcb", 400),
	}))
	if e.Verdict != VerdictOAuthRefused {
		t.Fatalf("400 verdict = %s", e.Verdict)
	}
}

func TestRedirectHostCategories(t *testing.T) {
	cases := []struct {
		redirectURI string
		category    string // "" means presence only, no category
	}{
		{"http://localhost:3000/cb", RedirectLoopback},
		{"http://dev.localhost/cb", RedirectLoopback},
		{"http://127.0.0.1:8080/cb", RedirectLoopback},
		{"http://[::1]/cb", RedirectLoopback},
		{"http://192.168.1.20/cb", RedirectPrivate},
		{"http://10.0.0.5/cb", RedirectPrivate},
		{"http://172.16.0.9/cb", RedirectPrivate},
		{"http://[fd00::1]/cb", RedirectPrivate},
		{"http://169.254.1.1/cb", RedirectPrivate},
		{"https://app.internal/cb", RedirectPrivate},
		{"https://intranet/cb", RedirectPrivate},
		{"https://app.example.test/cb", RedirectExternal},
		{"https://8.8.8.8/cb", RedirectExternal},
		{"//evil.example.test/cb", RedirectExternal},
		{`/\evil.example.test/cb`, RedirectExternal},
		{"https://expected.example.test@evil.example.test/cb", RedirectExternal},
		{"/callback", ""},
		{"com.example.app:/oauth2redirect", ""},
	}
	for _, tc := range cases {
		if got := redirectCategory(tc.redirectURI); got != tc.category {
			t.Fatalf("redirectCategory(%q) = %q, want %q", tc.redirectURI, got, tc.category)
		}
	}
	// A loopback redirect_uri served is ordinary native-app
	// flow: inventoried, not flagged external.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb", 200),
	}))
	if e.Verdict != VerdictOAuthServed ||
		!reflect.DeepEqual(e.RedirectCategories, []string{RedirectLoopback}) {
		t.Fatalf("entry = %+v", e)
	}
	// A relative redirect_uri records presence, no category.
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			"grant_type=authorization_code&redirect_uri=%2Fcallback", ""),
	}))
	if !e.RedirectURIPresent || len(e.RedirectCategories) != 0 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestOAuthServedTokenEndpointFormBody(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			"grant_type=authorization_code&code=secret-code-value&scope=openid+email",
			`{"access_token":"secret-token-value","token_type":"Bearer","scope":"openid email"}`),
	}))
	if e.Verdict != VerdictOAuthServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.GrantTypes, []string{"authorization_code"}) ||
		!reflect.DeepEqual(e.Scopes, []string{"email", "openid"}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestOAuthRefused(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://auth.example.test/oauth/token", 401),
		ex("bob", "POST", "https://auth.example.test/oauth/token", 403),
	}))
	if e.Verdict != VerdictOAuthRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.Statuses, []int{401, 403}) || e.Hits != 2 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestJSONBodyParams(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			`{"grant_type":"client_credentials","scope":["read:things","write:things"],"client_secret":"secret-value"}`,
			""),
	}))
	if !reflect.DeepEqual(e.GrantTypes, []string{"client_credentials"}) ||
		!reflect.DeepEqual(e.Scopes, []string{"read:things", "write:things"}) {
		t.Fatalf("entry = %+v", e)
	}
	// Nested JSON flow object, URN extension grant.
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			`{"oauth":{"grant_type":"urn:ietf:params:oauth:grant-type:device_code"}}`, ""),
	}))
	if !reflect.DeepEqual(e.GrantTypes, []string{"urn:ietf:params:oauth:grant-type:device_code"}) {
		t.Fatalf("entry = %+v", e)
	}
	// Unrecognised grant/response values are dropped, never
	// recorded verbatim.
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			"grant_type=not-a-real-grant&response_type=banana", ""),
	}))
	if len(e.GrantTypes) != 0 || len(e.ResponseTypes) != 0 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestValuesAbsentEverywhere(t *testing.T) {
	const (
		redirectSecret = "evil-secret-host.example.test"
		codeSecret     = "secret-code-value-12345"
		tokenSecret    = "secret-token-value-67890"
		challengeValue = "challenge-value-abcde"
	)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token&redirect_uri=https%3A%2F%2F"+redirectSecret+"%2Fcb%3Fx%3D"+codeSecret, 200),
		exBody("alice", "POST", "https://auth.example.test/oauth/token", 200,
			"grant_type=authorization_code&code="+codeSecret+"&code_verifier="+tokenSecret,
			`{"access_token":"`+tokenSecret+`","id_token":"`+tokenSecret+`","refresh_token":"`+tokenSecret+`"}`),
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge="+challengeValue, 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		rendered := e.Endpoint + " " + e.Detail() + " " +
			strings.Join(e.ResponseTypes, " ") + strings.Join(e.GrantTypes, " ") +
			strings.Join(e.Scopes, " ") + strings.Join(e.RedirectCategories, " ")
		for _, secret := range []string{redirectSecret, codeSecret, tokenSecret, challengeValue, "redirect_uri=https"} {
			if strings.Contains(rendered, secret) {
				t.Fatalf("value %q leaked in %+v / %s", secret, e, e.Detail())
			}
		}
	}
}

func TestEndpointDetection(t *testing.T) {
	for _, path := range []string{
		"/oauth/authorize", "/oauth2/token", "/authorize",
		"/api/token", "/openid/userinfo",
		"/.well-known/openid-configuration",
		"/oauth/token.json", "/OAUTH/AUTHORIZE",
		"/auth/oauth_token", "/api/access-token",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test"+path, 200),
		}))
		if e.Verdict != VerdictOAuthServed {
			t.Fatalf("path %s verdict = %s", path, e.Verdict)
		}
	}
	// Relative recorded URLs group by path template alone.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/oauth/authorize?response_type=code&code_challenge=abc123", 200),
	}))
	if e.Endpoint != "/oauth/authorize" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
}

func TestNonOAuthTrafficIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/users/42", 200),
		ex("alice", "GET", "https://api.example.test/authorizer", 200),      // substring only
		ex("alice", "GET", "https://api.example.test/tokenize", 200),        // substring only
		ex("alice", "GET", "https://auth.example.test/oauth/logo.png", 200), // consent-page asset
		ex("alice", "GET", "ftp://auth.example.test/oauth/token", 200),      // other scheme
		ex("alice", "GET", "://not a url", 200),                             // malformed
		ex("alice", "GET", "", 0),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGroupingAndDedup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "get", "https://AUTH.example.test/oauth/authorize/42?response_type=code&scope=openid", 200),
		ex("alice", "GET", "https://auth.example.test/oauth/authorize/7?response_type=code&code_challenge=abc123&scope=profile+openid", 302),
		ex("alice", "GET", "https://auth.example.test/oauth/authorize/550e8400-e29b-41d4-a716-446655440000/", 403),
		ex("bob", "GET", "https://auth.example.test/oauth/authorize/42?response_type=code&scope=openid", 200),
	}))
	if e.Endpoint != "https://auth.example.test/oauth/authorize/{id}" || e.Method != "GET" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Hits != 4 {
		t.Fatalf("hits = %d", e.Hits)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 302, 403}) ||
		!reflect.DeepEqual(e.Scopes, []string{"openid", "profile"}) {
		t.Fatalf("entry = %+v", e)
	}
	// One exchange had a challenge, another served code flow
	// had none: the PKCE signal still fires, and the entry
	// keeps both facts visible.
	if e.Verdict != VerdictPKCEMissingServed || !e.CodeChallengePresent {
		t.Fatalf("entry = %+v", e)
	}
	// Method is part of the group key.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/token", 200),
		ex("alice", "POST", "https://auth.example.test/oauth/token", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestVerdictPrecedence(t *testing.T) {
	// Implicit outranks external redirect on the same group.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token&redirect_uri=https%3A%2F%2Fevil.example.test%2Fcb", 200),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	// PKCE-missing outranks external redirect.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&redirect_uri=https%3A%2F%2Fevil.example.test%2Fcb", 200),
	}))
	if e.Verdict != VerdictPKCEMissingServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestUserinfoAndQueryStrippedFromEndpoint(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://alice:hunter2@auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123#fragment", 200),
	}))
	if e.Endpoint != "https://auth.example.test/oauth/authorize" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if strings.Contains(e.Detail(), "hunter2") {
		t.Fatalf("detail leaks userinfo: %s", e.Detail())
	}
}

func TestSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://z.example.test/oauth/token", 401), // refused
		ex("alice", "POST", "https://m.example.test/oauth/token", 200), // served
		ex("alice", "GET", "https://c.example.test/oauth/authorize?response_type=code&code_challenge=abc123&redirect_uri=https%3A%2F%2Fevil.example.test%2Fcb", 302), // external
		ex("alice", "GET", "https://b.example.test/oauth/authorize?response_type=code", 200),                                                                         // pkce missing
		ex("alice", "GET", "https://d.example.test/oauth/authorize?response_type=token", 200),                                                                        // implicit
		ex("alice", "GET", "https://a.example.test/oauth/authorize?response_type=token", 200),                                                                        // implicit, earlier endpoint
	})
	want := []struct{ verdict, endpoint string }{
		{VerdictImplicitFlowServed, "https://a.example.test/oauth/authorize"},
		{VerdictImplicitFlowServed, "https://d.example.test/oauth/authorize"},
		{VerdictPKCEMissingServed, "https://b.example.test/oauth/authorize"},
		{VerdictExternalRedirectURIServed, "https://c.example.test/oauth/authorize"},
		{VerdictOAuthServed, "https://m.example.test/oauth/token"},
		{VerdictOAuthRefused, "https://z.example.test/oauth/token"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Verdict != w.verdict || entries[i].Endpoint != w.endpoint {
			t.Fatalf("entries[%d] = %s %s, want %s %s",
				i, entries[i].Verdict, entries[i].Endpoint, w.verdict, w.endpoint)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailValueFreeForEveryVerdict(t *testing.T) {
	const secret = "never-print-me-98765"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/oauth/authorize?response_type=token&state="+secret, 200),
		ex("alice", "GET", "https://b.example.test/oauth/authorize?response_type=code&nonce="+secret, 200),
		ex("alice", "GET", "https://c.example.test/oauth/authorize?response_type=code&code_challenge=abc123&redirect_uri=https%3A%2F%2F"+secret+".example.test%2Fcb", 302),
		exBody("alice", "POST", "https://d.example.test/oauth/token", 200,
			"grant_type=refresh_token&refresh_token="+secret, ""),
		ex("alice", "POST", "https://e.example.test/oauth/token", 403),
	})
	if len(entries) != 5 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("secret leaked in %+v / %s", e, e.Detail())
		}
		if e.Detail() == "" {
			t.Fatalf("empty detail for %+v", e)
		}
	}
	for _, verdict := range []string{
		VerdictImplicitFlowServed, VerdictPKCEMissingServed,
		VerdictExternalRedirectURIServed, VerdictOAuthServed,
		VerdictOAuthRefused,
	} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
}
