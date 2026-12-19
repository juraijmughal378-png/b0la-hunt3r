package session

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Adversarial hardening, 2026-12-19: token/cookie leakage,
// identity confusion, expiry handling. Every rejection must
// also keep the offending value out of the returned error.

func loginWithBody(t *testing.T, body string) (models.Identity, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
	t.Cleanup(srv.Close)
	return Login(srv.Client(), crapiFlow(srv), labCreds(),
		scope.NewScope("127.0.0.1"))
}

func tokenBody(t *testing.T, token string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestHardening20261219UnsafeTokenBytesRejected(t *testing.T) {
	// A token is planted verbatim in a header and possibly a
	// cookie. Anything outside printable ASCII cookie-octets
	// (controls, DEL, quote, backslash, non-ASCII format or
	// space characters) can break out of that planting or
	// spoof logs, so it must never be accepted.
	for _, token := range []string{
		"tok\x01en", "tok\x1b[31men", "tok\x7fen",
		"tok\x0ben", "tok\x0cen", "tok\x85en",
		`tok"en`, `tok\en`, "tok\u00a0en", "tok\u202een",
		"tok\u200ben",
	} {
		_, err := loginWithBody(t, tokenBody(t, token))
		if err == nil {
			t.Errorf("unsafe token %q accepted", token)
		} else if strings.Contains(err.Error(), token) {
			t.Errorf("error leaks unsafe token %q: %v", token, err)
		}
	}
	// Ordinary opaque-token punctuation stays accepted: the
	// fix must not over-tighten to JWT-only characters.
	id, err := loginWithBody(t,
		tokenBody(t, "abcDEF123-._~+/=:@!$&*()"))
	if err != nil {
		t.Fatalf("punctuated opaque token rejected: %v", err)
	}
	if got := id.AuthHeaders["Authorization"]; !strings.HasSuffix(
		got, "abcDEF123-._~+/=:@!$&*()") {
		t.Fatalf("header does not hold token: %q", got)
	}
}

func TestHardening20261219OversizedTokenRejected(t *testing.T) {
	// The body cap is 1MiB; without a token cap a hostile or
	// broken login endpoint can plant a near-1MiB value into
	// every later header/cookie.
	token := strings.Repeat("a", 16<<10)
	_, err := loginWithBody(t, tokenBody(t, token))
	if err == nil {
		t.Fatal("16KiB token accepted")
	}
	if strings.Contains(err.Error(), token[:64]) {
		t.Fatalf("error leaks oversized token: %v", err)
	}
}

func fakeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	return enc(map[string]string{"alg": "none", "typ": "JWT"}) +
		"." + enc(claims) + ".fakesig"
}

func TestHardening20261219ExpiredJWTRejectedAtLogin(t *testing.T) {
	now := time.Now().Unix()
	// Already-expired or not-yet-valid JWTs must fail at login,
	// not be planted and silently 401 every later request.
	for name, claims := range map[string]map[string]any{
		"expired": {"sub": "alice", "exp": now - 3600},
		"not yet valid": {"sub": "alice", "nbf": now + 3600,
			"exp": now + 7200},
	} {
		token := fakeJWT(t, claims)
		_, err := loginWithBody(t, tokenBody(t, token))
		if err == nil {
			t.Errorf("%s JWT accepted at login", name)
		} else if strings.Contains(err.Error(), token) {
			t.Errorf("%s: error leaks token: %v", name, err)
		}
	}
	// Live JWT, JWT without time claims, and an opaque dotted
	// token (payload is not JSON claims) all stay accepted:
	// only a parseable, provably dead JWT is refused.
	for name, token := range map[string]string{
		"live":   fakeJWT(t, map[string]any{"exp": now + 3600}),
		"no exp": fakeJWT(t, map[string]any{"sub": "alice"}),
		"opaque": "aaa.bbb.ccc",
		"plain":  "tok-plain-1",
	} {
		if _, err := loginWithBody(t, tokenBody(t, token)); err != nil {
			t.Errorf("%s token rejected: %v", name, err)
		}
	}
}

func TestHardening20261219DangerousHeaderNamesRejected(t *testing.T) {
	// Planting the token in a transport/cookie header is
	// request-smuggling or cookie confusion, not auth.
	base := LoginFlow{
		Label: "alice", LoginURL: "http://127.0.0.1/login",
		TokenJSONPath: "token", HeaderName: "Authorization",
	}
	for _, name := range []string{
		"Cookie", "cookie", "Set-Cookie", "Host",
		"Content-Length", "Transfer-Encoding", "Connection",
		"TE", "Trailer", "Upgrade", "Proxy-Authorization",
	} {
		f := base
		f.HeaderName = name
		if err := f.Validate(); err == nil {
			t.Errorf("dangerous header name %q accepted", name)
		}
	}
}

func TestHardening20261219LabelAndEmailShapesRejected(t *testing.T) {
	// Labels are identity keys printed in reports: control,
	// ANSI or bidi-format characters are log spoofing and
	// lookalike-identity confusion.
	base := LoginFlow{
		Label: "alice", LoginURL: "http://127.0.0.1/login",
		TokenJSONPath: "token", HeaderName: "Authorization",
	}
	for _, label := range []string{
		"al\tice", "alice\x1b[31m", "alice\x7f",
		"alice\u202e", "alice\u0085", "alice\u200b",
	} {
		f := base
		f.Label = label
		err := f.Validate()
		if err == nil {
			t.Errorf("label %q accepted", label)
		} else if strings.ContainsAny(err.Error(), "\x1b\x7f") {
			t.Errorf("error echoes control bytes: %q", err.Error())
		}
	}
	// Credentials labels get the same shape rules as flow
	// labels; a padded/control label can never match a flow
	// and only invites mispairing.
	for _, label := range []string{"", " alice", "alice ", "al\tice"} {
		_, err := ParseCredentials(map[string]any{
			"credentials": map[string]any{
				label: map[string]any{
					"email":    "alice@lab.local",
					"password": "fake-pass-1",
				},
			},
		})
		if err == nil {
			t.Errorf("credentials label %q accepted", label)
		}
	}
	// An email carrying whitespace/controls is not an email;
	// reject before it reaches a request or a log. The
	// password must not ride along in the error.
	_, err := ParseCredentials(map[string]any{
		"credentials": map[string]any{
			"alice": map[string]any{
				"email":    "alice@lab.local\r\nBcc: x@y.z",
				"password": "fake-pass-1",
			},
		},
	})
	if err == nil {
		t.Fatal("credentials email with CRLF accepted")
	}
	if strings.Contains(err.Error(), "fake-pass-1") {
		t.Fatalf("error leaks password: %v", err)
	}
}

func TestHardening20261219ErrorTextCannotInjectLogLines(t *testing.T) {
	// Whatever label/reason a caller or config supplies, the
	// rendered error stays one printable line.
	err := &LoginError{
		Label:  "alice\nFAKE LOG\x1b[31m",
		Reason: "bad\r\nFAKE LOG",
		Status: 401,
	}
	got := err.Error()
	if strings.ContainsAny(got, "\r\n\x1b") {
		t.Fatalf("error contains raw control bytes: %q", got)
	}
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	_, err2 := m.Login("ghost\nFAKE LOG")
	if err2 == nil || strings.Contains(err2.Error(), "\n") {
		t.Fatalf("unknown-label error injects a line: %v", err2)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestHardening20261219StaleConcurrentLoginDoesNotOverwrite(t *testing.T) {
	// A slow login that started first but finishes after a
	// newer login must not overwrite the newer token (the
	// newer login may already have invalidated the old one
	// server-side), and its caller must get the live token.
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	client := &http.Client{Transport: roundTripFunc(
		func(r *http.Request) (*http.Response, error) {
			token := "tok-new"
			if calls.Add(1) == 1 {
				close(started)
				<-release
				token = "tok-old"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body: io.NopCloser(strings.NewReader(
					`{"token":"` + token + `"}`)),
				Request: r,
			}, nil
		})}
	m := NewSessionManager(client, scope.NewScope("127.0.0.1"))
	flow := LoginFlow{
		Label: "alice", LoginURL: "http://127.0.0.1/login",
		TokenJSONPath: "token", HeaderName: "Authorization",
		BearerPrefix: true,
	}
	if err := m.Add(flow, labCreds()); err != nil {
		t.Fatal(err)
	}
	type result struct {
		id  models.Identity
		err error
	}
	first := make(chan result, 1)
	go func() {
		id, err := m.Login("alice")
		first <- result{id, err}
	}()
	<-started
	if _, err := m.Login("alice"); err != nil {
		t.Fatal(err)
	}
	close(release)
	got := <-first
	if got.err != nil {
		t.Fatal(got.err)
	}
	if !strings.HasSuffix(got.id.AuthHeaders["Authorization"], "tok-new") {
		t.Fatalf("stale login caller got %q, want live tok-new",
			got.id.AuthHeaders["Authorization"])
	}
	stored, ok := m.Identity("alice")
	if !ok || !strings.HasSuffix(
		stored.AuthHeaders["Authorization"], "tok-new") {
		t.Fatalf("stored identity overwritten by stale login: %+v", stored)
	}
}

func TestHardening20261219LeakagePins(t *testing.T) {
	// Password never renders, under any fmt verb or nesting.
	creds := Credentials{
		Email: "alice@lab.local", Password: "fake-pass-9",
	}
	for _, rendered := range []string{
		fmt.Sprintf("%v", creds), fmt.Sprintf("%+v", creds),
		fmt.Sprintf("%#v", creds), fmt.Sprintf("%s", creds),
		fmt.Sprintf("%q", creds), fmt.Sprintf("%v", &creds),
		fmt.Sprintf("%v", map[string]Credentials{"alice": creds}),
		fmt.Sprintf("%v", []Credentials{creds}),
	} {
		if strings.Contains(rendered, "fake-pass-9") {
			t.Fatalf("credentials render leaks password: %s", rendered)
		}
	}

	// Login request carries no pre-existing auth material and
	// exactly the two credential fields; a Set-Cookie on the
	// response is ignored (only the JSON token is planted,
	// only where the flow says).
	var seenAuth, seenCookie string
	var seenKeys []string
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			seenAuth = r.Header.Get("Authorization")
			seenCookie = r.Header.Get("Cookie")
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			for k := range body {
				seenKeys = append(seenKeys, k)
			}
			w.Header().Add("Set-Cookie", "token=tok-evil; Path=/")
			w.Header().Add("Set-Cookie", "session=tok-evil2; Path=/")
			_, _ = w.Write([]byte(`{"token":"tok-real-1"}`))
		}))
	defer srv.Close()
	id, err := Login(srv.Client(), crapiFlow(srv), labCreds(),
		scope.NewScope("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if seenAuth != "" || seenCookie != "" {
		t.Fatalf("login request carried auth material: auth=%q cookie=%q",
			seenAuth, seenCookie)
	}
	if len(seenKeys) != 2 {
		t.Fatalf("login body keys = %v, want email+password only", seenKeys)
	}
	if len(id.Cookies) != 0 {
		t.Fatalf("response Set-Cookie planted into identity: %v", id.Cookies)
	}
	if !strings.HasSuffix(id.AuthHeaders["Authorization"], "tok-real-1") {
		t.Fatalf("identity holds wrong token: %+v", id)
	}

	// Userinfo in the login URL: refused before traffic, and
	// the embedded password never reaches the error.
	var hits atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(`{"token":"tok-x"}`))
		}))
	defer srv2.Close()
	flow := crapiFlow(srv2)
	flow.LoginURL = strings.Replace(srv2.URL, "http://",
		"http://alice:fake-pass-9@", 1) + "/login"
	_, err = Login(srv2.Client(), flow, labCreds(),
		scope.NewScope("127.0.0.1"))
	if err == nil {
		t.Fatal("login URL with userinfo accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("userinfo login sent traffic")
	}
	if strings.Contains(err.Error(), "fake-pass-9") {
		t.Fatalf("error leaks URL password: %v", err)
	}
}

func TestHardening20261219EnsureFreshExpiryPins(t *testing.T) {
	f := newFakeLoginServer(t, "token", "tok-1", "tok-2")
	defer f.server.Close()
	m := NewSessionManager(f.server.Client(), labScope(f.server))
	if err := m.Add(crapiFlow(f.server), labCreds()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatal(err)
	}
	// A redirect-to-login (302) or forbidden (403) probe is
	// not proof of expiry in a BOLA tool — 403 is the
	// defended answer — so neither triggers a refresh that
	// would mask it. A probe mutating its copy must not
	// poison the stored session either.
	for _, status := range []int{http.StatusFound, http.StatusForbidden} {
		id, refreshed, err := m.EnsureFresh("alice",
			func(probeID models.Identity) (int, error) {
				probeID.AuthHeaders["Authorization"] = "poisoned"
				return status, nil
			})
		if err != nil || refreshed {
			t.Fatalf("status %d: refreshed=%v err=%v", status, refreshed, err)
		}
		if !strings.HasSuffix(id.AuthHeaders["Authorization"], "tok-1") {
			t.Fatalf("status %d: identity changed: %+v", status, id)
		}
	}
	stored, _ := m.Identity("alice")
	if !strings.HasSuffix(stored.AuthHeaders["Authorization"], "tok-1") {
		t.Fatalf("probe mutation poisoned stored session: %+v", stored)
	}
	if f.hits != 1 {
		t.Fatalf("non-401 probes caused %d logins, want 1", f.hits)
	}
	// 401 still refreshes exactly once to the rotated token.
	id, refreshed, err := m.EnsureFresh("alice",
		func(models.Identity) (int, error) {
			return http.StatusUnauthorized, nil
		})
	if err != nil || !refreshed ||
		!strings.HasSuffix(id.AuthHeaders["Authorization"], "tok-2") {
		t.Fatalf("401 refresh: id=%+v refreshed=%v err=%v", id, refreshed, err)
	}
}

func TestH19IdenticalTokenTwoLabelsRefused(t *testing.T) {
	// Server returns the same token for every login: the
	// second label's login must be refused, not stored.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"same-token-for-all"}`))
	}))
	defer srv.Close()
	m := NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	for _, label := range []string{"alice", "bob"} {
		flow := LoginFlow{Label: label, LoginURL: srv.URL + "/login",
			TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
		if err := m.Add(flow, Credentials{Email: label + "@lab.local", Password: "secret"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Login("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("bob"); err == nil {
		t.Fatal("identical token for bob accepted")
	}
	if _, ok := m.Identity("bob"); ok {
		t.Fatal("masquerade session stored")
	}
}
