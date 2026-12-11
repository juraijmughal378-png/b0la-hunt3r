package session

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"gopkg.in/yaml.v3"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Login's error paths
// (invalid flow, nil client + dead server, non-200,
// token-path failures) and the config loaders'
// rejections (missing file, bad YAML, duplicate
// labels, malformed cookie/credential entries).
//
// Two branches stay uncovered by design and are noted
// here, not faked: json.Marshal of a string map and
// http.NewRequest with a hardcoded method and a
// scope-checked URL cannot fail in practice, and
// io.ReadAll on a live HTTP response body has no
// testable failure in this harness.
func TestLoginInvalidFlowSendsNothing(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	defer f.server.Close()
	flow := crapiFlow(f.server)
	flow.Label = "" // fails Validate
	_, err := Login(f.server.Client(), flow, labCreds(), labScope(f.server))
	if err == nil {
		t.Fatal("expected a validation error")
	}
	if f.hits != 0 {
		t.Fatalf("login hits = %d, want 0", f.hits)
	}
}

func TestLoginNilClientDeadServer(t *testing.T) {
	// Nil client takes the default-client branch; the
	// server is closed first, so Do fails.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL + "/identity/api/auth/login"
	srv.Close()
	flow := LoginFlow{Label: "alice", LoginURL: url, TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
	_, err := Login(nil, flow, labCreds(), labScope(srv))
	if err == nil {
		t.Fatal("expected a request-failed error")
	}
	var loginErr *LoginError
	if !errors.As(err, &loginErr) || !strings.Contains(loginErr.Reason, "login request failed") {
		t.Fatalf("error = %v, want login request failed", err)
	}
}

func TestLoginNon200Status(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	f.status = http.StatusServiceUnavailable
	f.body = `{"message":"down"}`
	defer f.server.Close()
	_, err := Login(f.server.Client(), crapiFlow(f.server), labCreds(), labScope(f.server))
	if err == nil {
		t.Fatal("expected a status error")
	}
	var loginErr *LoginError
	if !errors.As(err, &loginErr) || loginErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("error = %v, want status 503", err)
	}
}

func TestExtractTokenPaths(t *testing.T) {
	cases := []struct {
		body, path, want string
	}{
		{`{"a": "not-a-map"}`, "a.b", "token missing"},
		{`{"a": {"b": 42}}`, "a.b", "token missing"},
		{`{"a": {"b": "   "}}`, "a.b", "token missing"},
		{`{"a": {"b": "tok-1"}}`, "a.b", ""},
	}
	for _, tc := range cases {
		got, err := extractToken([]byte(tc.body), tc.path)
		if tc.want == "" {
			if err != nil || got != "tok-1" {
				t.Errorf("extractToken(%s, %s) = %q, %v", tc.body, tc.path, got, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("extractToken(%s, %s) = %q, %v, want %q", tc.body, tc.path, got, err, tc.want)
		}
	}
	if _, err := extractToken([]byte(`[1,2]`), "a"); err == nil {
		t.Fatalf("non-object document must fail")
	}
}

func TestLoadLoginFlowsRejections(t *testing.T) {
	if _, err := LoadLoginFlows("/definitely/not/here/flows.yaml"); err == nil {
		t.Fatalf("missing file must be rejected")
	}
	dir := t.TempDir()
	badYAML := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("flows: [unclosed"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadLoginFlows(badYAML); err == nil {
		t.Fatalf("invalid YAML must be rejected")
	}
	var data any
	if err := yaml.Unmarshal([]byte("just a string"), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	if _, err := ParseLoginFlows(data); err == nil {
		t.Fatalf("non-mapping config must be rejected")
	}
	if err := yaml.Unmarshal([]byte("flows:\n  - \"not a mapping\"\n"), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	if _, err := ParseLoginFlows(data); err == nil {
		t.Fatalf("non-mapping entry must be rejected")
	}
	dup := "flows:\n" +
		"  - label: alice\n    login_url: http://127.0.0.1:1/login\n    token_json_path: token\n    header_name: Authorization\n" +
		"  - label: alice\n    login_url: http://127.0.0.1:1/login\n    token_json_path: token\n    header_name: Authorization\n"
	if err := yaml.Unmarshal([]byte(dup), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	if _, err := ParseLoginFlows(data); err == nil {
		t.Fatalf("duplicate label must be rejected")
	}
	badCookie := "flows:\n" +
		"  - label: alice\n    login_url: http://127.0.0.1:1/login\n    token_json_path: token\n    header_name: Authorization\n    cookie_names: [123]\n"
	if err := yaml.Unmarshal([]byte(badCookie), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	if _, err := ParseLoginFlows(data); err == nil {
		t.Fatalf("non-string cookie name must be rejected")
	}
	notList := "flows:\n" +
		"  - label: alice\n    login_url: http://127.0.0.1:1/login\n    token_json_path: token\n    header_name: Authorization\n    cookie_names: token\n"
	if err := yaml.Unmarshal([]byte(notList), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	if _, err := ParseLoginFlows(data); err == nil {
		t.Fatalf("non-list cookie_names must be rejected")
	}
}

func TestLoadCredentialsRejections(t *testing.T) {
	if _, err := LoadCredentials("/definitely/not/here/creds.yaml"); err == nil {
		t.Fatalf("missing file must be rejected")
	}
	dir := t.TempDir()
	badYAML := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("credentials: [unclosed"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadCredentials(badYAML); err == nil {
		t.Fatalf("invalid YAML must be rejected")
	}
	var data any
	if err := yaml.Unmarshal([]byte("just a string"), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	if _, err := ParseCredentials(data); err == nil {
		t.Fatalf("non-mapping config must be rejected")
	}
	if err := yaml.Unmarshal([]byte("credentials:\n  alice: \"not a mapping\"\n"), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	if _, err := ParseCredentials(data); err == nil {
		t.Fatalf("non-mapping entry must be rejected")
	}
	if err := yaml.Unmarshal([]byte("credentials:\n  alice:\n    email: \"\"\n    password: secret\n"), &data); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	if _, err := ParseCredentials(data); err == nil {
		t.Fatalf("empty email must be rejected")
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were Login's body-read error
// and EnsureFresh's refresh-failure error. The
// earlier note that ReadAll has no testable failure
// was wrong: a server that promises 100 bytes and
// closes after 5 makes ReadAll fail with
// "unexpected EOF".
func TestLoginTruncatedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijacker unavailable")
			return
		}
		conn, buf, _ := hj.Hijack()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"tok")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer srv.Close()
	flow := LoginFlow{Label: "alice", LoginURL: srv.URL + "/identity/api/auth/login", TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
	_, err := Login(nil, flow, labCreds(), labScope(srv))
	if err == nil {
		t.Fatal("expected a body-read error")
	}
	var loginErr *LoginError
	if !errors.As(err, &loginErr) || !strings.Contains(loginErr.Reason, "could not read login response") {
		t.Fatalf("error = %v, want could not read login response", err)
	}
}

func TestEnsureFreshRefreshFails(t *testing.T) {
	f := newFakeLoginServer(t, "token", "jwt-alice-1")
	m := NewSessionManager(nil, labScope(nil))
	if err := m.Add(crapiFlow(f.server), labCreds()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatal(err)
	}
	// Kill the login server: the 401 probe's refresh
	// now fails.
	f.server.Close()
	if _, _, err := m.EnsureFresh("alice", func(models.Identity) (int, error) { return http.StatusUnauthorized, nil }); err == nil {
		t.Fatal("expected a refresh error")
	}
}
