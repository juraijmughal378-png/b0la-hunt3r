package session

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Wave31-BZ reviewer second pass. Fake values only.

// A caller-supplied client must not follow a 307 carrying
// the credential body to an unapproved origin, and its
// cookie jar must not carry cookies into the login.
func TestWave31BZCustomClientContained(t *testing.T) {
	var secondHits atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			secondHits.Add(1)
			_, _ = w.Write([]byte(`{"token":"tok-second"}`))
		}))
	defer second.Close()
	var sawCookie atomic.Value
	first := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			sawCookie.Store(r.Header.Get("Cookie"))
			http.Redirect(w, r, second.URL+"/login",
				http.StatusTemporaryRedirect)
		}))
	defer first.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(first.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "fake-jar-cookie"}})
	client := &http.Client{Jar: jar} // default: follows redirects
	flow := LoginFlow{Label: "alice", LoginURL: first.URL + "/login",
		TokenJSONPath: "token", HeaderName: "Authorization",
		BearerPrefix: true}
	if _, err := Login(client, flow, labCreds(),
		scope.NewScope("127.0.0.1")); err == nil {
		t.Fatal("redirected login accepted")
	}
	if secondHits.Load() != 0 {
		t.Fatal("307 carried credentials to second origin")
	}
	if client.Jar == nil || client.CheckRedirect != nil {
		t.Fatal("caller's client was mutated")
	}
	if c, _ := sawCookie.Load().(string); c != "" {
		t.Fatalf("jar cookie rode into login: %q", c)
	}
}

// Userinfo/fragment login URLs are refused at Validate
// (config load), not only at scope-check time; transport-
// spoofing header names cannot plant the token.
func TestWave31BZValidateShapes(t *testing.T) {
	base := LoginFlow{Label: "alice",
		LoginURL:      "http://127.0.0.1:8080/login",
		TokenJSONPath: "token", HeaderName: "Authorization"}
	for name, mutate := range map[string]func(*LoginFlow){
		"userinfo": func(f *LoginFlow) {
			f.LoginURL = "http://alice:fake-pass@127.0.0.1:8080/login"
		},
		"fragment": func(f *LoginFlow) { f.LoginURL += "#/login" },
		"content-type header": func(f *LoginFlow) {
			f.HeaderName = "Content-Type"
		},
		"forwarded header": func(f *LoginFlow) {
			f.HeaderName = "X-Forwarded-For"
		},
	} {
		flow := base
		mutate(&flow)
		err := flow.Validate()
		if err == nil {
			t.Fatalf("%s accepted", name)
		}
		if strings.Contains(err.Error(), "fake-pass") {
			t.Fatalf("%s error leaks password: %v", name, err)
		}
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base flow rejected: %v", err)
	}
}

// The same account via loopback spellings (127.0.0.1 vs
// localhost vs 127.1) or a fullwidth/trailing-dot email
// spelling is one principal: masquerade refused at Add.
func TestWave31BZLoopbackMasquerade(t *testing.T) {
	mk := func(label, url string) LoginFlow {
		return LoginFlow{Label: label, LoginURL: url,
			TokenJSONPath: "token", HeaderName: "Authorization"}
	}
	for _, other := range []string{
		"http://localhost:8080/login",
		"http://127.1:8080/login",
		"http://[::1]:8080/login",
		"http://2130706433:8080/login",
	} {
		m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
		if err := m.Add(mk("alice", "http://127.0.0.1:8080/login"),
			Credentials{Email: "alice@lab.local", Password: "pw-a"}); err != nil {
			t.Fatal(err)
		}
		if err := m.Add(mk("bob", other),
			Credentials{Email: "alice@lab.local.", Password: "pw-b"}); err == nil {
			t.Fatalf("same account via %s accepted", other)
		}
	}
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	if err := m.Add(mk("alice", "http://127.0.0.1/login"),
		Credentials{Email: "alice@lab.local", Password: "pw-a"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(mk("bob", "http://127.0.0.1/login"),
		Credentials{Email: "alice＠lab.local", Password: "pw-b"}); err == nil {
		t.Fatal("fullwidth-@ same account accepted")
	}
}

// Config caps and unknown-field redaction: oversized
// configs are refused, a secret-shaped unknown key is
// never reflected, a misspelled field still prints.
func TestWave31BZConfigCapsAndRedaction(t *testing.T) {
	flows := make([]any, 0, maxConfigEntries+1)
	for i := 0; i <= maxConfigEntries; i++ {
		flows = append(flows, map[string]any{
			"label":           fmt.Sprintf("id%d", i),
			"login_url":       "http://127.0.0.1/login",
			"token_json_path": "token",
			"header_name":     "Authorization",
		})
	}
	if _, err := ParseLoginFlows(map[string]any{"flows": flows}); err == nil {
		t.Fatal("oversized flows config accepted")
	}
	secretKey := "sk-live-fakefakefake"
	_, err := ParseCredentials(map[string]any{
		"credentials": map[string]any{
			"alice": map[string]any{
				"email": "alice@lab.local", "password": "pw",
				secretKey: "x",
			},
		},
	})
	if err == nil || strings.Contains(err.Error(), secretKey) {
		t.Fatalf("secret-shaped key reflected: %v", err)
	}
	_, err = ParseLoginFlows(map[string]any{"flowz": []any{}})
	if err == nil || !strings.Contains(err.Error(), "flowz") {
		t.Fatalf("misspelled field not named: %v", err)
	}
	long := strings.Repeat("a", 129)
	if _, err := ParseCredentials(map[string]any{
		"credentials": map[string]any{
			long: map[string]any{
				"email": "alice@lab.local", "password": "pw"},
		},
	}); err == nil {
		t.Fatal("oversized credentials label accepted")
	}
}

// Concurrent EnsureFresh callers that all probe 401 share
// one refresh login instead of invalidating each other.
func TestWave31BZEnsureFreshCoalesces(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			n := logins.Add(1)
			_, _ = fmt.Fprintf(w, `{"token":"tok-%d"}`, n)
		}))
	defer srv.Close()
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	flow := LoginFlow{Label: "alice", LoginURL: srv.URL + "/login",
		TokenJSONPath: "token", HeaderName: "Authorization",
		BearerPrefix: true}
	if err := m.Add(flow, labCreds()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatal(err)
	}
	probe := func(id models.Identity) (int, error) {
		if strings.HasSuffix(id.AuthHeaders["Authorization"], "tok-1") {
			return http.StatusUnauthorized, nil
		}
		return http.StatusOK, nil
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, _, err := m.EnsureFresh("alice", probe)
			if err == nil &&
				strings.HasSuffix(id.AuthHeaders["Authorization"], "tok-1") {
				err = fmt.Errorf("stale identity returned")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := logins.Load(); got != 2 {
		t.Fatalf("logins = %d, want initial + one coalesced refresh", got)
	}
}
