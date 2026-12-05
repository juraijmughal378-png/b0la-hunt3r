package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// yamlUnmarshal is yaml.Unmarshal for test fixtures.
func yamlUnmarshal(data []byte, out *any) error {
	return yaml.Unmarshal(data, out)
}

// fakeLoginServer mimics a lab login endpoint: it checks the posted
// credentials, counts hits, and answers with token values from a
// queue (one per login) at the configured JSON path.
type fakeLoginServer struct {
	server   *httptest.Server
	hits     int
	tokens   []string
	path     string
	wantMail string
	wantPass string
	status   int
	body     string // when set, this exact body is returned instead
}

func newFakeLoginServer(t *testing.T, path string, tokens ...string) *fakeLoginServer {
	t.Helper()
	f := &fakeLoginServer{path: path, tokens: tokens, status: http.StatusOK, wantMail: "alice@lab.local", wantPass: "secret"}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits++
		raw, _ := io.ReadAll(r.Body)
		var creds map[string]string
		_ = json.Unmarshal(raw, &creds)
		if creds["email"] != f.wantMail || creds["password"] != f.wantPass {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad credentials"}`))
			return
		}
		if f.body != "" {
			w.WriteHeader(f.status)
			_, _ = w.Write([]byte(f.body))
			return
		}
		token := ""
		if len(f.tokens) > 0 {
			token = f.tokens[0]
			f.tokens = f.tokens[1:]
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.status)
		if f.path == "token" {
			fmt.Fprintf(w, `{"token": %q}`, token)
		} else {
			fmt.Fprintf(w, `{"authentication": {"token": %q}}`, token)
		}
	}))
	return f
}

func crapiFlow(server *httptest.Server) LoginFlow {
	return LoginFlow{
		Label:         "alice",
		LoginURL:      server.URL + "/identity/api/auth/login",
		TokenJSONPath: "token",
		HeaderName:    "Authorization",
		BearerPrefix:  true,
	}
}

func juiceFlow(server *httptest.Server) LoginFlow {
	return LoginFlow{
		Label:         "alice",
		LoginURL:      server.URL + "/rest/user/login",
		TokenJSONPath: "authentication.token",
		HeaderName:    "Authorization",
		BearerPrefix:  true,
		CookieNames:   []string{"token"},
	}
}

func labScope(server *httptest.Server) *scope.Scope {
	return scope.NewScope("127.0.0.1")
}

func labCreds() Credentials { return Credentials{Email: "alice@lab.local", Password: "secret"} }

func TestLoginCrapiStyle(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	defer f.server.Close()
	id, err := Login(f.server.Client(), crapiFlow(f.server), labCreds(), labScope(f.server))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id.Label != "alice" {
		t.Fatalf("label = %q, want alice", id.Label)
	}
	if id.AuthHeaders["Authorization"] != "Bearer jwt-alice-1" {
		t.Fatalf("Authorization = %q, want Bearer jwt-alice-1", id.AuthHeaders["Authorization"])
	}
	if len(id.Cookies) != 0 {
		t.Fatalf("cookies = %v, want none", id.Cookies)
	}
	if f.hits != 1 {
		t.Fatalf("login hits = %d, want 1", f.hits)
	}
}

func TestLoginJuiceStyleNestedTokenAndCookie(t *testing.T) {
	f := newFakeLoginServer(t, "authentication.token", "jwt-alice-1")
	defer f.server.Close()
	id, err := Login(f.server.Client(), juiceFlow(f.server), labCreds(), labScope(f.server))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id.AuthHeaders["Authorization"] != "Bearer jwt-alice-1" {
		t.Fatalf("Authorization = %q, want Bearer jwt-alice-1", id.AuthHeaders["Authorization"])
	}
	if id.Cookies["token"] != "jwt-alice-1" {
		t.Fatalf("token cookie = %q, want jwt-alice-1", id.Cookies["token"])
	}
}

func TestLoginOutOfScopeSendsNothing(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	defer f.server.Close()
	// Scope allows only example.local: the lab host is refused.
	_, err := Login(f.server.Client(), crapiFlow(f.server), labCreds(), scope.NewScope("example.local"))
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	var outOfScope *scope.OutOfScopeError
	if !errors.As(err, &outOfScope) {
		t.Fatalf("error = %T %v, want *scope.OutOfScopeError", err, err)
	}
	if f.hits != 0 {
		t.Fatalf("login hits = %d, want 0 (no traffic before scope check)", f.hits)
	}
}

func TestLoginBadCredentials(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	defer f.server.Close()
	_, err := Login(f.server.Client(), crapiFlow(f.server), Credentials{Email: "alice@lab.local", Password: "wrong"}, labScope(f.server))
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	var loginErr *LoginError
	if !errors.As(err, &loginErr) {
		t.Fatalf("error = %T %v, want *LoginError", err, err)
	}
	if loginErr.Status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", loginErr.Status)
	}
	if strings.Contains(err.Error(), "jwt-alice-1") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("error leaks material: %v", err)
	}
}

func TestLoginMissingToken(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	f.body = `{"something_else": "x"}`
	defer f.server.Close()
	_, err := Login(f.server.Client(), crapiFlow(f.server), labCreds(), labScope(f.server))
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "token missing") {
		t.Fatalf("error = %v, want a token-missing reason", err)
	}
}

func TestLoginInvalidJSON(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	f.body = `not json`
	defer f.server.Close()
	_, err := Login(f.server.Client(), crapiFlow(f.server), labCreds(), labScope(f.server))
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("error = %v, want a JSON reason", err)
	}
}

func TestLoginEmptyCredentialsSendNothing(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	defer f.server.Close()
	_, err := Login(f.server.Client(), crapiFlow(f.server), Credentials{Email: "", Password: "secret"}, labScope(f.server))
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if f.hits != 0 {
		t.Fatalf("login hits = %d, want 0", f.hits)
	}
}

func TestLoginFlowValidation(t *testing.T) {
	bad := []LoginFlow{
		{LoginURL: "http://127.0.0.1:8080/login", TokenJSONPath: "token", HeaderName: "Authorization"},
		{Label: "alice", TokenJSONPath: "token", HeaderName: "Authorization"},
		{Label: "alice", LoginURL: "http://127.0.0.1:8080/login", HeaderName: "Authorization"},
		{Label: "alice", LoginURL: "http://127.0.0.1:8080/login", TokenJSONPath: "token"},
	}
	for i, flow := range bad {
		if err := flow.Validate(); err == nil {
			t.Fatalf("flow %d: expected a validation error, got nil", i)
		}
	}
}

func TestSessionManagerLoginAndIsolation(t *testing.T) {
	alice := newFakeLoginServer(t, "token", "jwt-alice-1", "jwt-alice-2")
	defer alice.server.Close()
	bob := newFakeLoginServer(t, "token", "jwt-bob-1")
	defer bob.server.Close()
	bob.wantMail = "bob@lab.local"
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	aliceFlow := crapiFlow(alice.server)
	bobFlow := crapiFlow(bob.server)
	bobFlow.Label = "bob"
	if err := m.Add(aliceFlow, labCreds()); err != nil {
		t.Fatalf("Add alice: %v", err)
	}
	if err := m.Add(bobFlow, Credentials{Email: "bob@lab.local", Password: "secret"}); err != nil {
		t.Fatalf("Add bob: %v", err)
	}
	if err := m.Add(aliceFlow, labCreds()); err == nil {
		t.Fatal("duplicate label: expected an error, got nil")
	}
	if err := m.LoginAll(); err != nil {
		t.Fatalf("LoginAll: %v", err)
	}
	a, ok := m.Identity("alice")
	if !ok || a.AuthHeaders["Authorization"] != "Bearer jwt-alice-1" {
		t.Fatalf("alice identity = %v, ok=%v", a, ok)
	}
	b, ok := m.Identity("bob")
	if !ok || b.AuthHeaders["Authorization"] != "Bearer jwt-bob-1" {
		t.Fatalf("bob identity = %v, ok=%v", b, ok)
	}
	// Refreshing alice must not touch bob.
	fresh, err := m.Refresh("alice")
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if fresh.AuthHeaders["Authorization"] != "Bearer jwt-alice-2" {
		t.Fatalf("refreshed alice = %q, want Bearer jwt-alice-2", fresh.AuthHeaders["Authorization"])
	}
	b2, _ := m.Identity("bob")
	if b2.AuthHeaders["Authorization"] != "Bearer jwt-bob-1" {
		t.Fatalf("bob changed after alice refresh: %v", b2)
	}
	if _, ok := m.Identity("carol"); ok {
		t.Fatal("unknown label: expected no identity")
	}
	if _, err := m.Login("carol"); err == nil {
		t.Fatal("unknown label login: expected an error, got nil")
	}
}

func TestEnsureFreshRefreshesOnceOn401(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-old", "jwt-new")
	defer f.server.Close()
	m := NewSessionManager(f.server.Client(), scope.NewScope("127.0.0.1"))
	if err := m.Add(crapiFlow(f.server), labCreds()); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	probes := 0
	probe := func(id models.Identity) (int, error) {
		probes++
		if id.AuthHeaders["Authorization"] == "Bearer jwt-old" {
			return http.StatusUnauthorized, nil
		}
		return http.StatusOK, nil
	}
	fresh, refreshed, err := m.EnsureFresh("alice", probe)
	if err != nil {
		t.Fatalf("EnsureFresh: %v", err)
	}
	if !refreshed {
		t.Fatal("refreshed = false, want true after a 401 probe")
	}
	if fresh.AuthHeaders["Authorization"] != "Bearer jwt-new" {
		t.Fatalf("fresh token = %q, want Bearer jwt-new", fresh.AuthHeaders["Authorization"])
	}
	if probes != 1 {
		t.Fatalf("probes = %d, want 1 (the caller retries the probe itself)", probes)
	}
	if f.hits != 2 {
		t.Fatalf("login hits = %d, want 2 (initial + one refresh)", f.hits)
	}
}

func TestEnsureFreshPassesThroughOn200(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	defer f.server.Close()
	m := NewSessionManager(f.server.Client(), scope.NewScope("127.0.0.1"))
	if err := m.Add(crapiFlow(f.server), labCreds()); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	_, refreshed, err := m.EnsureFresh("alice", func(id models.Identity) (int, error) {
		return http.StatusOK, nil
	})
	if err != nil {
		t.Fatalf("EnsureFresh: %v", err)
	}
	if refreshed {
		t.Fatal("refreshed = true, want false when the probe is 200")
	}
	if f.hits != 1 {
		t.Fatalf("login hits = %d, want 1 (no refresh)", f.hits)
	}
}

func TestEnsureFreshUnknownLabel(t *testing.T) {
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	_, _, err := m.EnsureFresh("alice", func(id models.Identity) (int, error) {
		return http.StatusOK, nil
	})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
}

const validFlowsYAML = `
flows:
  - label: alice
    login_url: http://127.0.0.1:8080/identity/api/auth/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
  - label: bob
    login_url: http://127.0.0.1:3000/rest/user/login
    token_json_path: authentication.token
    header_name: Authorization
    bearer_prefix: true
    cookie_names: [token]
`

const validCredsYAML = `
credentials:
  alice:
    email: alice@lab.local
    password: secret
  bob:
    email: bob@lab.local
    password: secret
`

func TestParseLoginFlows(t *testing.T) {
	var data any
	if err := yamlUnmarshal([]byte(validFlowsYAML), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	flows, err := ParseLoginFlows(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(flows) != 2 {
		t.Fatalf("flows = %d, want 2", len(flows))
	}
	if flows[0].Label != "alice" || flows[0].TokenJSONPath != "token" || !flows[0].BearerPrefix {
		t.Fatalf("alice flow = %+v", flows[0])
	}
	if flows[1].TokenJSONPath != "authentication.token" || len(flows[1].CookieNames) != 1 || flows[1].CookieNames[0] != "token" {
		t.Fatalf("bob flow = %+v", flows[1])
	}
}

func TestParseLoginFlowsRejected(t *testing.T) {
	cases := []string{
		`flows: "not a list"`,
		"flows:\n  - label: alice\n    login_url: http://127.0.0.1:8080/login\n    token_json_path: token\n  - label: alice\n    login_url: http://127.0.0.1:8080/login\n    token_json_path: token\n    header_name: Authorization\n",
		"flows:\n  - label: alice\n    login_url: http://127.0.0.1:8080/login\n    token_json_path: token\n",
	}
	for i, text := range cases {
		var data any
		if err := yamlUnmarshal([]byte(text), &data); err != nil {
			t.Fatalf("case %d: yaml: %v", i, err)
		}
		if _, err := ParseLoginFlows(data); err == nil {
			t.Fatalf("case %d: expected an error, got nil", i)
		}
	}
}

func TestParseCredentials(t *testing.T) {
	var data any
	if err := yamlUnmarshal([]byte(validCredsYAML), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	creds, err := ParseCredentials(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if creds["alice"] != (Credentials{Email: "alice@lab.local", Password: "secret"}) {
		t.Fatalf("alice creds = %+v", creds["alice"])
	}
	if creds["bob"].Email != "bob@lab.local" {
		t.Fatalf("bob creds = %+v", creds["bob"])
	}
}

func TestParseCredentialsRejected(t *testing.T) {
	cases := []string{
		`credentials: "not a mapping"`,
		"credentials:\n  alice:\n    email: alice@lab.local\n",
		"credentials:\n  alice:\n    email: alice@lab.local\n    password: ''\n",
	}
	for i, text := range cases {
		var data any
		if err := yamlUnmarshal([]byte(text), &data); err != nil {
			t.Fatalf("case %d: yaml: %v", i, err)
		}
		if _, err := ParseCredentials(data); err == nil {
			t.Fatalf("case %d: expected an error, got nil", i)
		}
	}
}

func TestLoadFlowsAndCredentialsFromFiles(t *testing.T) {
	flowsPath := filepath.Join(t.TempDir(), "flows.yaml")
	credsPath := filepath.Join(t.TempDir(), "creds.yaml")
	if err := os.WriteFile(flowsPath, []byte(validFlowsYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credsPath, []byte(validCredsYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	flows, err := LoadLoginFlows(flowsPath)
	if err != nil {
		t.Fatalf("LoadLoginFlows: %v", err)
	}
	if len(flows) != 2 {
		t.Fatalf("flows = %d, want 2", len(flows))
	}
	creds, err := LoadCredentials(credsPath)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if len(creds) != 2 {
		t.Fatalf("creds = %d, want 2", len(creds))
	}
	if _, err := LoadLoginFlows(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing flows file: expected an error, got nil")
	}
	if _, err := LoadCredentials(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing creds file: expected an error, got nil")
	}
}
