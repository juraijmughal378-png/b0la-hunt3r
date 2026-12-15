package oauth

import (
	"net/url"
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were flowSummary's scopes and
// redirect-present-without-category lines, add's empty
// redirect_uri, addBodyParams' malformed JSON and its
// walk depth cap, addJSONValue's non-string
// code_challenge, pathSuggestsOAuth's dotted segment,
// endpointTemplate's scheme-less host form,
// hostOfAuthority's userinfo and parse failure, and
// hostCategory's empty host.
func TestFlowSummaryScopesAndBareRedirect(t *testing.T) {
	e := Entry{Scopes: []string{"openid", "profile"}, RedirectURIPresent: true}
	got := e.flowSummary()
	if !strings.Contains(got, "scopes=openid profile") {
		t.Fatalf("summary = %q", got)
	}
	if !strings.Contains(got, "redirect_uri present (no host category)") {
		t.Fatalf("summary = %q", got)
	}
}

func TestAddEmptyRedirectURI(t *testing.T) {
	p := newFlowParams()
	p.add("redirect_uri", "   ")
	if p.redirectPresent {
		t.Fatalf("empty redirect_uri must not mark presence")
	}
	p.add("redirect_uri", "myapp:/cb")
	if !p.redirectPresent || len(p.redirectCategories) != 0 {
		t.Fatalf("opaque redirect: present=%v categories=%v", p.redirectPresent, p.redirectCategories)
	}
}

func TestAddBodyParamsMalformedJSONAndDepth(t *testing.T) {
	p := newFlowParams()
	addBodyParams(p, "{not json")
	if len(p.scopes) != 0 {
		t.Fatalf("malformed JSON must add nothing: %+v", p)
	}
	// Seven nested objects: the walk bound (depth 6)
	// stops before the innermost scope.
	deep := strings.Repeat(`{"a":`, 7) + `{"scope": "openid"}` + strings.Repeat(`}`, 7)
	p = newFlowParams()
	addBodyParams(p, deep)
	if len(p.scopes) != 0 {
		t.Fatalf("over-deep scope = %v, want none", p.scopes)
	}
}

func TestAddJSONValueNonStringCodeChallenge(t *testing.T) {
	p := newFlowParams()
	addJSONValue(p, "code_challenge", float64(123))
	if p.codeChallenge {
		t.Fatalf("numeric code_challenge is not a challenge; must not mark presence")
	}
	p = newFlowParams()
	addJSONValue(p, "code_challenge", false)
	if p.codeChallenge {
		t.Fatalf("false code_challenge must not mark presence")
	}
	p = newFlowParams()
	addJSONValue(p, "code_challenge", nil)
	if p.codeChallenge {
		t.Fatalf("null code_challenge must not mark presence")
	}
	// A non-string grant_type is not a value: only
	// code_challenge gets the default-branch rule.
	p = newFlowParams()
	addJSONValue(p, "grant_type", float64(1))
	if len(p.grantTypes) != 0 {
		t.Fatalf("numeric grant_type = %v", p.grantTypes)
	}
}

func TestPathSuggestsOAuthDottedSegments(t *testing.T) {
	if !pathSuggestsOAuth("/oauth/authorize.php") {
		t.Fatalf("authorize.php must suggest OAuth")
	}
	if pathSuggestsOAuth("/oauth/logo.png") {
		t.Fatalf("trailing static asset must not suggest OAuth")
	}
}

func TestEndpointTemplateSchemeLessHost(t *testing.T) {
	parsed, err := url.Parse("//api.example.test/oauth/token")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := endpointTemplate(parsed); got != "//api.example.test/oauth/token" {
		t.Fatalf("template = %q", got)
	}
}

func TestHostOfAuthority(t *testing.T) {
	if got := hostOfAuthority("user:pass@evil.example.test:8080/path"); got != "evil.example.test" {
		t.Fatalf("userinfo host = %q", got)
	}
	// Userinfo after the first path separator is not
	// userinfo: the whole authority stays the host.
	if got := hostOfAuthority("evil.example.test/path@other.test"); got != "evil.example.test" {
		t.Fatalf("late @ host = %q", got)
	}
	if got := hostOfAuthority("ho\x7fst"); got != "" {
		t.Fatalf("unparseable authority = %q, want empty", got)
	}
}

func TestHostCategoryEmpty(t *testing.T) {
	if got := hostCategory(""); got != "" {
		t.Fatalf("empty host = %q", got)
	}
	if got := hostCategory("   "); got != "" {
		t.Fatalf("blank host = %q", got)
	}
}

// pathSuggestsOAuth edges: asset tails, dotted endpoint
// names, hyphenated segments (2026-12-12 extra).
func TestPathSuggestsOAuthEdges(t *testing.T) {
	cases := map[string]bool{
		"/oauth2/token.json":                true,
		"/auth/authorize.php":               true,
		"/login/oauth-callback":             true,
		"/assets/oauth-logo.png":            false,
		"/static/authorize.css":             false,
		"/api/users":                        false,
		"":                                  false,
		"/.well-known/openid-configuration": true,
	}
	for path, want := range cases {
		if got := pathSuggestsOAuth(path); got != want {
			t.Fatalf("pathSuggestsOAuth(%q) = %v, want %v", path, got, want)
		}
	}
}
