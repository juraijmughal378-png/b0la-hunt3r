package session

// Hardening tests for the session package's documented
// secret-handling contract (see the package comment in
// session.go): credentials and tokens are never written
// to disk, never exported, and never appear in an error
// or a log line — errors carry a status code and a fixed
// reason, never a body, token or password.
//
// The servers below deliberately echo canary secrets back
// in their response bodies (the worst case: a lab or a
// misbehaving target reflecting what it was sent, or
// returning a token alongside an error). Every error the
// package returns must still be free of those canaries.
// Canaries are assembled at runtime from plain parts so
// no complete credential-shaped string sits in the repo,
// and failure messages never print a canary either: a
// leak is reported by name, not by value.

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
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// hardeningCanary assembles a distinctive marker value at
// runtime. The parts are too plain to look like a real
// credential on their own; the joined value is unique
// enough that finding it in an error string can only
// mean a leak.
func hardeningCanary(parts ...string) string {
	return strings.Join(parts, "-")
}

// hardeningAssertNoLeak fails if s contains any of the
// named secrets. Secrets are identified by name only, so
// the test output itself never prints a secret value.
func hardeningAssertNoLeak(t *testing.T, what, s string, secrets map[string]string) {
	t.Helper()
	for name, secret := range secrets {
		if secret != "" && strings.Contains(s, secret) {
			t.Errorf("%s leaks the %s", what, name)
		}
	}
}

// hardeningAssertErrorClean checks every string form a
// caller might reasonably log for err: %v, %s, %+v, %#v
// and %q of the message, plus the LoginError fields
// themselves when err is one.
func hardeningAssertErrorClean(t *testing.T, what string, err error, secrets map[string]string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected an error, got nil", what)
	}
	forms := map[string]string{
		"Error()":    err.Error(),
		"%v":         fmt.Sprintf("%v", err),
		"%s":         fmt.Sprintf("%s", err),
		"%+v":        fmt.Sprintf("%+v", err),
		"%#v":        fmt.Sprintf("%#v", err),
		"%q":         fmt.Sprintf("%q", err.Error()),
		"wrapped":    fmt.Sprintf("%v", fmt.Errorf("login step: %w", err)),
		"error type": fmt.Sprintf("%T", err),
	}
	for form, s := range forms {
		hardeningAssertNoLeak(t, what+" ("+form+")", s, secrets)
	}
	var loginErr *LoginError
	if errors.As(err, &loginErr) {
		hardeningAssertNoLeak(t, what+" (LoginError.Label)", loginErr.Label, secrets)
		hardeningAssertNoLeak(t, what+" (LoginError.Reason)", loginErr.Reason, secrets)
	}
}

// hardeningServer is an httptest login endpoint with an
// atomic hit counter (handlers run on server goroutines)
// and a record of the last request it received.
type hardeningServer struct {
	server *httptest.Server
	hits   atomic.Int32
	method atomic.Value // string
	ctype  atomic.Value // string
	email  atomic.Value // string
	pass   atomic.Value // string
}

func newHardeningServer(t *testing.T, respond func(hit int32, w http.ResponseWriter, r *http.Request)) *hardeningServer {
	t.Helper()
	h := &hardeningServer{}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit := h.hits.Add(1)
		h.method.Store(r.Method)
		h.ctype.Store(r.Header.Get("Content-Type"))
		raw, _ := io.ReadAll(r.Body)
		var creds map[string]string
		_ = json.Unmarshal(raw, &creds)
		h.email.Store(creds["email"])
		h.pass.Store(creds["password"])
		respond(hit, w, r)
	}))
	t.Cleanup(h.server.Close)
	return h
}

func (h *hardeningServer) url() string { return h.server.URL + "/login" }

// hardeningJSON writes body as a JSON response.
func hardeningJSON(w http.ResponseWriter, status int, body any) {
	raw, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// TestHardeningLoginTokenExtractionShapes covers every
// token placement the package claims to support: the
// crAPI flat {"token": ...} shape, the Juice Shop nested
// {"authentication": {"token": ...}} shape, a deeper
// dotted path, a non-Bearer custom header, and a
// cookie-only flow planting the token in several
// cookies. A decoy token at a different path must never
// be picked up instead of the configured one.
func TestHardeningLoginTokenExtractionShapes(t *testing.T) {
	token := hardeningCanary("hardening", "token", "canary", "shape")
	decoy := hardeningCanary("hardening", "decoy", "canary", "shape")
	password := hardeningCanary("hardening", "password", "canary", "shape")
	creds := Credentials{Email: "alice@lab.local", Password: password}

	cases := []struct {
		name        string
		body        map[string]any
		flow        func(url string) LoginFlow
		wantHeaders map[string]string
		wantCookies map[string]string
	}{
		{
			name: "crapi flat token, bearer header",
			body: map[string]any{"token": token, "message": "ok"},
			flow: func(url string) LoginFlow {
				return LoginFlow{Label: "alice", LoginURL: url, TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
			},
			wantHeaders: map[string]string{"Authorization": "Bearer " + token},
			wantCookies: map[string]string{},
		},
		{
			name: "juice nested token, bearer header and cookie",
			body: map[string]any{"authentication": map[string]any{"token": token, "umail": "alice@lab.local"}},
			flow: func(url string) LoginFlow {
				return LoginFlow{Label: "alice", LoginURL: url, TokenJSONPath: "authentication.token", HeaderName: "Authorization", BearerPrefix: true, CookieNames: []string{"token"}}
			},
			wantHeaders: map[string]string{"Authorization": "Bearer " + token},
			wantCookies: map[string]string{"token": token},
		},
		{
			name: "deep dotted path, custom header without bearer prefix",
			body: map[string]any{"data": map[string]any{"session": map[string]any{"access_token": token}}},
			flow: func(url string) LoginFlow {
				return LoginFlow{Label: "alice", LoginURL: url, TokenJSONPath: "data.session.access_token", HeaderName: "X-Auth-Token"}
			},
			wantHeaders: map[string]string{"X-Auth-Token": token},
			wantCookies: map[string]string{},
		},
		{
			name: "cookie-only flow plants every named cookie",
			body: map[string]any{"token": token},
			flow: func(url string) LoginFlow {
				return LoginFlow{Label: "alice", LoginURL: url, TokenJSONPath: "token", CookieNames: []string{"token", "session"}}
			},
			wantHeaders: map[string]string{},
			wantCookies: map[string]string{"token": token, "session": token},
		},
		{
			name: "decoy token at another path is ignored",
			body: map[string]any{
				"token":          decoy,
				"authentication": map[string]any{"token": token},
				"refresh_token":  decoy,
			},
			flow: func(url string) LoginFlow {
				return LoginFlow{Label: "alice", LoginURL: url, TokenJSONPath: "authentication.token", HeaderName: "Authorization", BearerPrefix: true, CookieNames: []string{"token"}}
			},
			wantHeaders: map[string]string{"Authorization": "Bearer " + token},
			wantCookies: map[string]string{"token": token},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHardeningServer(t, func(hit int32, w http.ResponseWriter, r *http.Request) {
				hardeningJSON(w, http.StatusOK, tc.body)
			})
			id, err := Login(h.server.Client(), tc.flow(h.url()), creds, scope.NewScope("127.0.0.1"))
			if err != nil {
				t.Fatalf("Login: unexpected error: %v", err)
			}
			if id.Label != "alice" {
				t.Errorf("label = %q, want alice", id.Label)
			}
			if len(id.AuthHeaders) != len(tc.wantHeaders) {
				t.Errorf("auth headers = %d entries, want %d", len(id.AuthHeaders), len(tc.wantHeaders))
			}
			for name, want := range tc.wantHeaders {
				if id.AuthHeaders[name] != want {
					t.Errorf("header %s does not hold the extracted token in the expected form", name)
				}
			}
			if len(id.Cookies) != len(tc.wantCookies) {
				t.Errorf("cookies = %d entries, want %d", len(id.Cookies), len(tc.wantCookies))
			}
			for name, want := range tc.wantCookies {
				if id.Cookies[name] != want {
					t.Errorf("cookie %s does not hold the extracted token", name)
				}
			}
			// The decoy and the password must not end up
			// anywhere in the returned identity.
			for name, value := range id.AuthHeaders {
				hardeningAssertNoLeak(t, "header "+name, value, map[string]string{"decoy token": decoy, "password": password})
			}
			for name, value := range id.Cookies {
				hardeningAssertNoLeak(t, "cookie "+name, value, map[string]string{"decoy token": decoy, "password": password})
			}
			hardeningAssertNoLeak(t, "identity label", id.Label, map[string]string{"token": token, "password": password})
			// Exactly one POST, JSON, carrying the
			// credentials the caller supplied.
			if h.hits.Load() != 1 {
				t.Errorf("login hits = %d, want 1", h.hits.Load())
			}
			if got, _ := h.method.Load().(string); got != http.MethodPost {
				t.Errorf("method = %q, want POST", got)
			}
			if got, _ := h.ctype.Load().(string); got != "application/json" {
				t.Errorf("content type = %q, want application/json", got)
			}
			if got, _ := h.email.Load().(string); got != creds.Email {
				t.Errorf("posted email does not match the supplied credentials")
			}
			if got, _ := h.pass.Load().(string); got != password {
				t.Errorf("posted password does not match the supplied credentials")
			}
		})
	}
}

// TestHardeningLoginRejectsBadTokenShapesWithoutLeaking
// feeds 200 responses whose token is missing or of the
// wrong shape, with canary secrets elsewhere in the
// body. Login must fail with a LoginError and the error
// must not echo any part of the body.
func TestHardeningLoginRejectsBadTokenShapesWithoutLeaking(t *testing.T) {
	token := hardeningCanary("hardening", "token", "canary", "badshape")
	password := hardeningCanary("hardening", "password", "canary", "badshape")
	creds := Credentials{Email: "alice@lab.local", Password: password}
	secrets := map[string]string{"token": token, "password": password}

	bodies := map[string]string{
		"token key absent, canaries elsewhere": fmt.Sprintf(`{"detail": %q, "echo": %q}`, token, password),
		"token null":                           fmt.Sprintf(`{"token": null, "detail": %q}`, token),
		"token number":                         fmt.Sprintf(`{"token": 12345, "detail": %q}`, token),
		"token boolean":                        fmt.Sprintf(`{"token": true, "detail": %q}`, token),
		"token object":                         fmt.Sprintf(`{"token": {"value": %q}}`, token),
		"token array":                          fmt.Sprintf(`{"token": [%q]}`, token),
		"token empty string":                   fmt.Sprintf(`{"token": "", "detail": %q}`, token),
		"token whitespace only":                fmt.Sprintf(`{"token": "   ", "detail": %q}`, token),
		"nested parent is a string":            fmt.Sprintf(`{"authentication": %q}`, token),
		"nested parent is null":                fmt.Sprintf(`{"authentication": null, "detail": %q}`, token),
		"top level array":                      fmt.Sprintf(`[%q, %q]`, token, password),
		"top level string":                     fmt.Sprintf(`%q`, token),
		"invalid JSON carrying canaries":       "not json " + token + " " + password,
		"empty body":                           "",
	}

	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			h := newHardeningServer(t, func(hit int32, w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			})
			flow := LoginFlow{Label: "alice", LoginURL: h.url(), TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
			if strings.HasPrefix(name, "nested") {
				flow.TokenJSONPath = "authentication.token"
			}
			id, err := Login(h.server.Client(), flow, creds, scope.NewScope("127.0.0.1"))
			hardeningAssertErrorClean(t, "Login error", err, secrets)
			var loginErr *LoginError
			if !errors.As(err, &loginErr) {
				t.Fatalf("error = %T, want *LoginError", err)
			}
			if loginErr.Status != http.StatusOK {
				t.Errorf("status = %d, want 200 (the response was 200; the token shape was the problem)", loginErr.Status)
			}
			if id.Label != "" || len(id.AuthHeaders) != 0 || len(id.Cookies) != 0 {
				t.Errorf("failed login returned a non-empty identity")
			}
			if h.hits.Load() != 1 {
				t.Errorf("login hits = %d, want 1 (no silent retry)", h.hits.Load())
			}
		})
	}
}

// TestHardeningWrongCredentialsErrorDoesNotLeak is the
// core wrong-password case: the server rejects the login
// and echoes the submitted password, the real password
// and a token in its error body. The returned error must
// carry the label and status and nothing else — in
// particular not the wrong password the caller typed.
func TestHardeningWrongCredentialsErrorDoesNotLeak(t *testing.T) {
	token := hardeningCanary("hardening", "token", "canary", "wrongcreds")
	realPassword := hardeningCanary("hardening", "real", "password", "canary")
	wrongPassword := hardeningCanary("hardening", "wrong", "password", "canary")
	secrets := map[string]string{
		"token":          token,
		"real password":  realPassword,
		"wrong password": wrongPassword,
		"email":          "alice@lab.local",
	}

	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("status %d", status), func(t *testing.T) {
			h := newHardeningServer(t, func(hit int32, w http.ResponseWriter, r *http.Request) {
				// Worst case: the target reflects the
				// credentials and a token in its reply.
				hardeningJSON(w, status, map[string]any{
					"message":  "bad credentials for alice@lab.local",
					"password": wrongPassword,
					"expected": realPassword,
					"token":    token,
				})
			})
			flow := LoginFlow{Label: "alice", LoginURL: h.url(), TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
			id, err := Login(h.server.Client(), flow, Credentials{Email: "alice@lab.local", Password: wrongPassword}, scope.NewScope("127.0.0.1"))
			hardeningAssertErrorClean(t, "wrong-credentials error", err, secrets)
			var loginErr *LoginError
			if !errors.As(err, &loginErr) {
				t.Fatalf("error = %T, want *LoginError", err)
			}
			if loginErr.Status != status {
				t.Errorf("status = %d, want %d", loginErr.Status, status)
			}
			if loginErr.Label != "alice" {
				t.Errorf("label = %q, want alice", loginErr.Label)
			}
			if id.Label != "" || len(id.AuthHeaders) != 0 || len(id.Cookies) != 0 {
				t.Errorf("rejected login returned a non-empty identity")
			}
			if h.hits.Load() != 1 {
				t.Errorf("login hits = %d, want 1 (no credential retry loop)", h.hits.Load())
			}
		})
	}

	// Same guarantee through the SessionManager, and a
	// failed manager login stores no session.
	h := newHardeningServer(t, func(hit int32, w http.ResponseWriter, r *http.Request) {
		hardeningJSON(w, http.StatusUnauthorized, map[string]any{"password": wrongPassword, "token": token})
	})
	m := NewSessionManager(h.server.Client(), scope.NewScope("127.0.0.1"))
	flow := LoginFlow{Label: "alice", LoginURL: h.url(), TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
	if err := m.Add(flow, Credentials{Email: "alice@lab.local", Password: wrongPassword}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	_, err := m.Login("alice")
	hardeningAssertErrorClean(t, "manager wrong-credentials error", err, secrets)
	if _, ok := m.Identity("alice"); ok {
		t.Errorf("failed manager login stored a session")
	}
}

// TestHardeningEnsureFresh401RefreshesExactlyOnce pins
// the refresh-once contract: a 401 probe triggers
// exactly one re-login per EnsureFresh call — never a
// loop, even if the fresh token would also probe 401 —
// and a later call may refresh again. Non-401 probe
// results and probe errors trigger no refresh at all.
func TestHardeningEnsureFresh401RefreshesExactlyOnce(t *testing.T) {
	oldToken := hardeningCanary("hardening", "old", "token", "canary")
	newToken := hardeningCanary("hardening", "new", "token", "canary")
	thirdToken := hardeningCanary("hardening", "third", "token", "canary")
	tokens := []string{oldToken, newToken, thirdToken}
	password := hardeningCanary("hardening", "password", "canary", "refresh")

	h := newHardeningServer(t, func(hit int32, w http.ResponseWriter, r *http.Request) {
		token := ""
		if int(hit) <= len(tokens) {
			token = tokens[hit-1]
		}
		hardeningJSON(w, http.StatusOK, map[string]any{"token": token})
	})
	m := NewSessionManager(h.server.Client(), scope.NewScope("127.0.0.1"))
	flow := LoginFlow{Label: "alice", LoginURL: h.url(), TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
	if err := m.Add(flow, Credentials{Email: "alice@lab.local", Password: password}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if h.hits.Load() != 1 {
		t.Fatalf("login hits = %d, want 1 after initial login", h.hits.Load())
	}

	// Probe always says 401, even for the fresh token:
	// EnsureFresh must probe once, refresh once, and
	// return — not loop until the probe passes.
	probes := 0
	always401 := func(id models.Identity) (int, error) {
		probes++
		return http.StatusUnauthorized, nil
	}
	fresh, refreshed, err := m.EnsureFresh("alice", always401)
	if err != nil {
		t.Fatalf("EnsureFresh: %v", err)
	}
	if !refreshed {
		t.Errorf("refreshed = false, want true after a 401 probe")
	}
	if probes != 1 {
		t.Errorf("probes = %d, want 1 (caller retries the probe itself)", probes)
	}
	if h.hits.Load() != 2 {
		t.Errorf("login hits = %d, want 2 (initial + exactly one refresh)", h.hits.Load())
	}
	if fresh.AuthHeaders["Authorization"] != "Bearer "+newToken {
		t.Errorf("fresh identity does not carry the refreshed token")
	}
	if stored, ok := m.Identity("alice"); !ok || stored.AuthHeaders["Authorization"] != "Bearer "+newToken {
		t.Errorf("stored identity was not replaced by the refreshed one")
	}

	// A second call whose probe passes refreshes nothing.
	probes = 0
	_, refreshed, err = m.EnsureFresh("alice", func(id models.Identity) (int, error) {
		probes++
		return http.StatusOK, nil
	})
	if err != nil {
		t.Fatalf("EnsureFresh (200 probe): %v", err)
	}
	if refreshed || probes != 1 || h.hits.Load() != 2 {
		t.Errorf("200 probe: refreshed=%v probes=%d hits=%d, want false/1/2", refreshed, probes, h.hits.Load())
	}

	// Refresh-once is per call, not once ever: another
	// 401 on a later call refreshes exactly once more.
	probes = 0
	fresh, refreshed, err = m.EnsureFresh("alice", always401)
	if err != nil {
		t.Fatalf("EnsureFresh (second 401): %v", err)
	}
	if !refreshed || probes != 1 || h.hits.Load() != 3 {
		t.Errorf("second 401: refreshed=%v probes=%d hits=%d, want true/1/3", refreshed, probes, h.hits.Load())
	}
	if fresh.AuthHeaders["Authorization"] != "Bearer "+thirdToken {
		t.Errorf("second refresh did not return the newest token")
	}

	// Every non-401 status passes through with no
	// refresh, including 403 (forbidden is not an
	// expired session) and 5xx.
	for _, status := range []int{200, 201, 204, 301, 400, 403, 404, 429, 500, 503} {
		_, refreshed, err := m.EnsureFresh("alice", func(id models.Identity) (int, error) {
			return status, nil
		})
		if err != nil {
			t.Errorf("probe status %d: unexpected error %v", status, err)
		}
		if refreshed {
			t.Errorf("probe status %d: refreshed = true, want false (only 401 refreshes)", status)
		}
	}
	if h.hits.Load() != 3 {
		t.Errorf("login hits = %d, want 3 (non-401 probes must not refresh)", h.hits.Load())
	}

	// A probe error propagates and refreshes nothing.
	probeErr := errors.New("probe transport down")
	if _, refreshed, err := m.EnsureFresh("alice", func(id models.Identity) (int, error) {
		return 0, probeErr
	}); !errors.Is(err, probeErr) || refreshed {
		t.Errorf("probe error: refreshed=%v err=%v, want false and the probe error", refreshed, err)
	}
	if h.hits.Load() != 3 {
		t.Errorf("login hits = %d, want 3 (probe error must not refresh)", h.hits.Load())
	}
}

// TestHardeningEnsureFreshRefreshFailureOnceAndClean:
// when the single refresh attempt itself fails (here a
// 401 whose body echoes the password and a token),
// EnsureFresh makes no second attempt, returns a clean
// error, and keeps the previous stored session.
func TestHardeningEnsureFreshRefreshFailureOnceAndClean(t *testing.T) {
	oldToken := hardeningCanary("hardening", "old", "token", "canary", "fail")
	leakedToken := hardeningCanary("hardening", "leaked", "token", "canary", "fail")
	password := hardeningCanary("hardening", "password", "canary", "fail")
	secrets := map[string]string{"old token": oldToken, "leaked token": leakedToken, "password": password}

	h := newHardeningServer(t, func(hit int32, w http.ResponseWriter, r *http.Request) {
		if hit == 1 {
			hardeningJSON(w, http.StatusOK, map[string]any{"token": oldToken})
			return
		}
		hardeningJSON(w, http.StatusUnauthorized, map[string]any{
			"message":  "session revoked",
			"password": password,
			"token":    leakedToken,
		})
	})
	m := NewSessionManager(h.server.Client(), scope.NewScope("127.0.0.1"))
	flow := LoginFlow{Label: "alice", LoginURL: h.url(), TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
	if err := m.Add(flow, Credentials{Email: "alice@lab.local", Password: password}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatalf("Login: %v", err)
	}

	probes := 0
	_, refreshed, err := m.EnsureFresh("alice", func(id models.Identity) (int, error) {
		probes++
		return http.StatusUnauthorized, nil
	})
	hardeningAssertErrorClean(t, "refresh-failure error", err, secrets)
	if refreshed {
		t.Errorf("refreshed = true, want false when the refresh failed")
	}
	if probes != 1 {
		t.Errorf("probes = %d, want 1", probes)
	}
	if h.hits.Load() != 2 {
		t.Errorf("login hits = %d, want 2 (initial + exactly one failed refresh, no retry)", h.hits.Load())
	}
	var loginErr *LoginError
	if !errors.As(err, &loginErr) || loginErr.Status != http.StatusUnauthorized {
		t.Errorf("error = %v, want *LoginError with status 401", err)
	}
	if stored, ok := m.Identity("alice"); !ok || stored.AuthHeaders["Authorization"] != "Bearer "+oldToken {
		t.Errorf("failed refresh replaced or dropped the previous stored session")
	}
}

// TestHardeningTokenNeverInAnyReturnedError sweeps the
// remaining error paths that run while the manager or
// the config holds canary secrets: validation, duplicate
// and unknown labels, missing sessions, empty
// credentials, out-of-scope refusal, and the YAML
// loaders/parsers fed canary-bearing input.
func TestHardeningTokenNeverInAnyReturnedError(t *testing.T) {
	token := hardeningCanary("hardening", "token", "canary", "sweep")
	password := hardeningCanary("hardening", "password", "canary", "sweep")
	secrets := map[string]string{"token": token, "password": password}
	creds := Credentials{Email: "alice@lab.local", Password: password}

	h := newHardeningServer(t, func(hit int32, w http.ResponseWriter, r *http.Request) {
		hardeningJSON(w, http.StatusOK, map[string]any{"token": token})
	})
	flow := LoginFlow{Label: "alice", LoginURL: h.url(), TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}

	m := NewSessionManager(h.server.Client(), scope.NewScope("127.0.0.1"))
	if err := m.Add(flow, creds); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatalf("Login: %v", err)
	}

	errs := map[string]error{}
	// Duplicate label while a live token is stored.
	errs["duplicate Add"] = m.Add(flow, creds)
	// Unknown label login / refresh.
	_, errs["unknown Login"] = m.Login("ghost")
	_, errs["unknown Refresh"] = m.Refresh("ghost")
	// EnsureFresh with no live session for the label.
	_, _, errs["EnsureFresh unknown label"] = m.EnsureFresh("ghost", func(models.Identity) (int, error) { return 200, nil })
	// Invalid flows.
	badFlow := flow
	badFlow.TokenJSONPath = ""
	errs["Validate empty token path"] = badFlow.Validate()
	badFlow = flow
	badFlow.HeaderName = ""
	badFlow.CookieNames = nil
	errs["Validate no header or cookie"] = badFlow.Validate()
	// Empty credentials send nothing and leak nothing.
	_, errs["empty password"] = Login(h.server.Client(), flow, Credentials{Email: "alice@lab.local", Password: ""}, scope.NewScope("127.0.0.1"))
	// Out-of-scope refusal happens before any traffic.
	_, errs["out of scope"] = Login(h.server.Client(), flow, creds, scope.NewScope("example.local"))
	// Config parsers fed canary-bearing input: a
	// credentials entry missing its email, and a flows
	// entry with a duplicate label.
	_, errs["ParseCredentials missing email"] = ParseCredentials(map[string]any{
		"credentials": map[string]any{"alice": map[string]any{"password": password}},
	})
	_, errs["ParseCredentials not a mapping"] = ParseCredentials(map[string]any{
		"credentials": password,
	})
	flowEntry := map[string]any{
		"label": "alice", "login_url": h.url(), "token_json_path": "token", "header_name": "Authorization",
	}
	_, errs["ParseLoginFlows duplicate label"] = ParseLoginFlows(map[string]any{
		"flows": []any{flowEntry, flowEntry},
	})
	// extractToken directly, canaries in the body.
	_, errs["extractToken missing"] = extractToken([]byte(fmt.Sprintf(`{"detail": %q}`, token)), "token")
	_, errs["extractToken invalid JSON"] = extractToken([]byte("nope "+token+" "+password), "token")

	for what, err := range errs {
		hardeningAssertErrorClean(t, what, err, secrets)
	}
	// Only the initial successful login reached the
	// server: validation, scope and label errors are
	// all decided before any traffic.
	if h.hits.Load() != 1 {
		t.Errorf("login hits = %d, want 1 (error paths must send no traffic)", h.hits.Load())
	}

	// File loaders: invalid YAML carrying canaries must
	// not echo the file contents in the error.
	dir := t.TempDir()
	for name, load := range map[string]func(string) error{
		"LoadCredentials bad YAML": func(p string) error { _, err := LoadCredentials(p); return err },
		"LoadLoginFlows bad YAML":  func(p string) error { _, err := LoadLoginFlows(p); return err },
	} {
		path := filepath.Join(dir, "bad.yaml")
		content := "credentials: [unclosed " + token + " " + password + "\n"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		hardeningAssertErrorClean(t, name, load(path), secrets)
	}
}
