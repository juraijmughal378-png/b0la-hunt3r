package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Wave 44: flow validation shapes, token whitespace/
// control rejection, redirect credential carry, huge
// response + config type strictness, manager isolation.

func TestWave44FlowValidationShapes(t *testing.T) {
	base := LoginFlow{
		Label: "alice", LoginURL: "http://127.0.0.1:8080/login",
		TokenJSONPath: "token", HeaderName: "Authorization",
		BearerPrefix: true,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base flow rejected: %v", err)
	}
	bad := []LoginFlow{}
	for _, mutate := range []func(*LoginFlow){
		func(f *LoginFlow) { f.Label = " alice" },
		func(f *LoginFlow) { f.Label = "alice\nFAKE" },
		func(f *LoginFlow) { f.HeaderName = "Bad Header" },
		func(f *LoginFlow) { f.HeaderName = "Authorization\r\nX-Evil: 1" },
		func(f *LoginFlow) { f.CookieNames = []string{"a;b"} },
		func(f *LoginFlow) { f.CookieNames = []string{""} },
		func(f *LoginFlow) { f.CookieNames = []string{"token", "token"} },
		func(f *LoginFlow) { f.TokenJSONPath = "auth..token" },
		func(f *LoginFlow) { f.TokenJSONPath = ".token" },
		func(f *LoginFlow) { f.TokenJSONPath = "token." },
		func(f *LoginFlow) { f.TokenJSONPath = "auth. token" },
	} {
		f := base
		mutate(&f)
		bad = append(bad, f)
	}
	for i, f := range bad {
		if err := f.Validate(); err == nil {
			t.Errorf("bad flow %d accepted: %+v", i, f)
		}
	}
}

func TestWave44TokenWhitespaceAndControl(t *testing.T) {
	// Surrounding whitespace is trimmed before planting.
	f := newFakeLoginServer(t, "token")
	f.body = `{"token":"  jwt-alice-1  "}`
	defer f.server.Close()
	id, err := Login(f.server.Client(), crapiFlow(f.server),
		labCreds(), labScope(f.server))
	if err != nil {
		t.Fatal(err)
	}
	if got := id.AuthHeaders["Authorization"]; got != "Bearer jwt-alice-1" {
		t.Fatalf("header = %q, want trimmed token", got)
	}
	// Internal whitespace / separators / controls are
	// rejected, and the value never reaches the error.
	for _, token := range []string{"jwt alice", "jwt;evil", "jwt\nFAKE", "jwt,evil"} {
		g := newFakeLoginServer(t, "token")
		g.body = `{"token":` + strconvQuote(token) + `}`
		_, err := Login(g.server.Client(), crapiFlow(g.server),
			labCreds(), labScope(g.server))
		g.server.Close()
		if err == nil {
			t.Errorf("token %q accepted", token)
		} else if strings.Contains(err.Error(), token) {
			t.Errorf("error leaks token %q: %v", token, err)
		}
	}
}

func strconvQuote(s string) string {
	return `"` + strings.NewReplacer(
		`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func TestWave44RedirectDoesNotCarryCredentials(t *testing.T) {
	var secondHits atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			secondHits.Add(1)
			_, _ = w.Write([]byte(`{"token":"jwt-elsewhere"}`))
		}))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, second.URL+"/login",
				http.StatusTemporaryRedirect)
		}))
	defer first.Close()
	flow := LoginFlow{
		Label: "alice", LoginURL: first.URL + "/login",
		TokenJSONPath: "token", HeaderName: "Authorization",
		BearerPrefix: true,
	}
	// Nil client: the default must not follow a 307 with
	// the credential body to another origin.
	if _, err := Login(nil, flow, labCreds(),
		scope.NewScope("127.0.0.1")); err == nil {
		t.Fatal("redirected login accepted")
	}
	if n := secondHits.Load(); n != 0 {
		t.Fatalf("credentials carried to redirect target %d time(s)", n)
	}
}

func TestWave44HugeResponseAndConfigStrictness(t *testing.T) {
	f := newFakeLoginServer(t, "token")
	f.body = `{"pad":"` + strings.Repeat("x", 2<<20) +
		`","token":"jwt-alice-1"}`
	defer f.server.Close()
	if _, err := Login(f.server.Client(), crapiFlow(f.server),
		labCreds(), labScope(f.server)); err == nil {
		t.Fatal("oversized login response accepted")
	} else if strings.Contains(err.Error(), "jwt-alice-1") {
		t.Fatalf("error leaks token: %v", err)
	}
	good := map[string]any{
		"label": "alice", "login_url": "http://127.0.0.1/login",
		"token_json_path": "token", "header_name": "Authorization",
		"bearer_prefix": true,
	}
	for name, mutate := range map[string]func(map[string]any){
		"bearer as string": func(m map[string]any) { m["bearer_prefix"] = "true" },
		"header numeric":   func(m map[string]any) { m["header_name"] = 123 },
		"label numeric":    func(m map[string]any) { m["label"] = 123 },
		"unknown field":    func(m map[string]any) { m["bearer_prefx"] = true },
		"url numeric":      func(m map[string]any) { m["login_url"] = 123 },
	} {
		entry := map[string]any{}
		for k, v := range good {
			entry[k] = v
		}
		mutate(entry)
		if _, err := ParseLoginFlows(map[string]any{
			"flows": []any{entry}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseCredentials(map[string]any{
		"credentials": map[string]any{
			"alice": map[string]any{
				"email": "alice@lab.local", "password": "secret",
				"passwrod": "typo",
			},
		},
	}); err == nil {
		t.Fatal("credentials with unknown field accepted")
	}
}

func TestWave44ManagerIsolationCopies(t *testing.T) {
	f := newFakeLoginServer(t, "authentication.token", "jwt-alice-1")
	defer f.server.Close()
	m := NewSessionManager(f.server.Client(), labScope(f.server))
	flow := juiceFlow(f.server)
	cookies := []string{"token"}
	flow.CookieNames = cookies
	if err := m.Add(flow, labCreds()); err != nil {
		t.Fatal(err)
	}
	cookies[0] = "evil"
	id, err := m.Login("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := id.Cookies["evil"]; ok {
		t.Fatal("caller slice mutation reached stored flow")
	}
	id.AuthHeaders["Authorization"] = "Bearer poisoned"
	id.Cookies["token"] = "poisoned"
	stored, ok := m.Identity("alice")
	if !ok || stored.AuthHeaders["Authorization"] != "Bearer jwt-alice-1" ||
		stored.Cookies["token"] != "jwt-alice-1" {
		t.Fatalf("stored identity mutated via returned maps: %+v", stored)
	}
	stored.AuthHeaders["Authorization"] = "Bearer poisoned"
	again, _ := m.Identity("alice")
	if again.AuthHeaders["Authorization"] != "Bearer jwt-alice-1" {
		t.Fatalf("Identity returns shared maps: %+v", again)
	}
	if _, _, err := m.EnsureFresh("alice", nil); err == nil {
		t.Fatal("nil probe accepted")
	}
	empty := NewSessionManager(nil, labScope(f.server))
	if err := empty.Add(crapiFlow(f.server), Credentials{}); err == nil {
		t.Fatal("empty credentials accepted at Add")
	}
}
