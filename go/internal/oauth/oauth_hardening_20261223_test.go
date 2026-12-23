package oauth

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane Q (2026-12-23): duplicate JSON keys are a parser
// differential. Unmarshal-into-map kept only the last
// spelling, so {"response_type":"token",...,"code"} hid
// the implicit duplicate a first-wins stack would serve.
func TestLaneQJSONDuplicateKeysWorstFirst(t *testing.T) {
	cases := []struct {
		name, url, body, verdict string
	}{
		{"implicit first", "https://auth.example.test/oauth/authorize",
			`{"response_type":"token","response_type":"code","code_challenge":"x"}`,
			VerdictImplicitFlowServed},
		{"implicit last", "https://auth.example.test/oauth/authorize",
			`{"response_type":"code","code_challenge":"x","response_type":"id_token"}`,
			VerdictImplicitFlowServed},
		{"implicit nested dup", "https://auth.example.test/oauth/authorize",
			`{"oauth":{"response_type":"id_token","response_type":"code","code_challenge":"x"}}`,
			VerdictImplicitFlowServed},
		{"external redirect first", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=x",
			`{"redirect_uri":"https://evil.example/cb","redirect_uri":"https://127.0.0.1/cb"}`,
			VerdictExternalRedirectURIServed},
		{"escaped dup key", "https://auth.example.test/oauth/authorize",
			`{"response_type":"token","response_typ\u0065":"code","code_challenge":"x"}`,
			VerdictImplicitFlowServed},
	}
	for _, c := range cases {
		e := only(t, Analyze([]models.Exchange{
			exBody("alice", "GET", c.url, 200, c.body, ""),
		}))
		if e.Verdict != c.verdict {
			t.Errorf("%s: verdict = %s, want %s (%+v)", c.name, e.Verdict, c.verdict, e)
		}
		if strings.Contains(e.Detail(), "evil.example") {
			t.Errorf("%s: detail leaks redirect value: %s", c.name, e.Detail())
		}
	}
	// Trailing garbage is still not one JSON body: no
	// parameters are read from it.
	e := only(t, Analyze([]models.Exchange{
		exBody("alice", "GET", "https://auth.example.test/oauth/authorize", 200,
			`{"response_type":"token"} garbage`, ""),
	}))
	if e.Verdict == VerdictImplicitFlowServed || len(e.ResponseTypes) != 0 {
		t.Fatalf("trailing garbage read as flow params: %+v", e)
	}
}

// Lane Q: response_type/scope separated by newline or CR
// reach whitespace-splitting stacks; the whole value
// used to be dropped, code included.
func TestLaneQWhitespaceSeparatedValues(t *testing.T) {
	for _, rt := range []string{"code%0Atoken", "code%0Dtoken", "code%09id_token"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type="+rt, 200),
		}))
		if e.Verdict != VerdictImplicitFlowServed {
			t.Errorf("response_type=%s verdict = %s", rt, e.Verdict)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=x&scope=openid%0Aadmin", 200),
	}))
	if len(e.Scopes) != 2 {
		t.Fatalf("newline scope = %v, want openid+admin", e.Scopes)
	}
}

// Lane Q: authorize.html/token.html carrying flow
// parameters are flow endpoints, not consent-page
// assets; a bare asset still does not count.
func TestLaneQAssetTailWithFlowParams(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize.html?response_type=token", 200),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("authorize.html verdict = %s", e.Verdict)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://auth.example.test/oauth/token.html?grant_type=password", 200),
	}))
	if len(e.GrantTypes) != 1 || e.GrantTypes[0] != "password" {
		t.Fatalf("token.html grant = %+v", e)
	}
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/logo.png", 200),
		ex("alice", "GET", "https://auth.example.test/oauth/help.html", 200),
	}); len(got) != 0 {
		t.Fatalf("bare assets inventoried: %+v", got)
	}
}

// Lane Q: a deeply nested JSON body is refused by the
// streaming parser without unbounded recursion damage,
// and shallow parameters beside deep nesting in a
// well-formed body still read.
func TestLaneQDeepJSONBody(t *testing.T) {
	p := newFlowParams()
	addBodyParams(p, strings.Repeat("[", 200000))
	if len(p.responseTypes) != 0 {
		t.Fatalf("deep malformed body read params: %+v", p)
	}
	p = newFlowParams()
	addBodyParams(p, `{"response_type":"token","deep":`+
		strings.Repeat("[", 500)+strings.Repeat("]", 500)+`}`)
	if !p.responseTypes["token"] {
		t.Fatalf("shallow param beside deep nesting missed: %+v", p)
	}
}

// Lane Q: reserved/benchmarking/broadcast redirect
// hosts are not external; public hosts still are.
func TestLaneQRedirectReservedRanges(t *testing.T) {
	for value, want := range map[string]string{
		"https://198.18.0.1/cb":       RedirectPrivate,
		"https://198.19.255.1/cb":     RedirectPrivate,
		"https://192.0.0.1/cb":        RedirectPrivate,
		"https://240.0.0.1/cb":        RedirectPrivate,
		"https://255.255.255.255/cb":  RedirectPrivate,
		"https://[::ffff:127.0.0.1]/": RedirectLoopback,
		"https://198.20.0.1/cb":       RedirectExternal,
		"https://8.8.8.8/cb":          RedirectExternal,
	} {
		if got := redirectCategory(value); got != want {
			t.Errorf("redirectCategory(%q) = %q, want %q", value, got, want)
		}
	}
}
