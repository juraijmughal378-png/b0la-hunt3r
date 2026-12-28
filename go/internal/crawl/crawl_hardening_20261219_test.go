package crawl

// Adversarial hardening (2026-12-19): scope-parser tricks,
// redirect-matrix escapes, auth/Referer leakage across
// origins, caller-supplied client hazards (shared cookie
// jar mixing identities, unbounded timeout), error-text
// secret leakage, and the crawl's caps (redirect hops,
// response body, worker concurrency, 401 refreshes).
// Zero hits on a counting server is the proof of "no
// traffic"; captured headers are the proof of "no leak".

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/session"
)

// cookieKeyManager logs alice/bob in with the token carried
// as a custom X-Api-Key header AND a session cookie: the
// auth shapes Go's own redirect stripping does not cover
// (it only knows its sensitive-header list), so the crawl
// layer itself must keep them on-origin.
func cookieKeyManager(t *testing.T, loginURL string) *session.SessionManager {
	t.Helper()
	m := session.NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	for _, label := range []string{"alice", "bob"} {
		flow := session.LoginFlow{
			Label:         label,
			LoginURL:      loginURL,
			TokenJSONPath: "token",
			HeaderName:    "X-Api-Key",
			CookieNames:   []string{"session"},
		}
		if err := m.Add(flow, session.Credentials{Email: label + "@lab.local", Password: "secret"}); err != nil {
			t.Fatalf("Add %s: %v", label, err)
		}
	}
	if err := m.LoginAll(); err != nil {
		t.Fatalf("LoginAll: %v", err)
	}
	return m
}

// Scope is an exact-host allowlist: alternate IP spellings
// of loopback, trailing dots, userinfo, non-http schemes,
// protocol-relative and scheme-less seeds must all be
// refused before traffic, even though several of them
// would reach the same loopback server if sent. A
// fragment is the one benign case: it is never sent and
// never recorded.
func TestHardening20261219ScopeTricksRefusedBeforeTraffic(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	var requestURIs []string
	var mu sync.Mutex
	app := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requestURIs = append(requestURIs, r.RequestURI)
		mu.Unlock()
		fmt.Fprintf(w, `{"ok":true}`)
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	port := strings.TrimPrefix(app.server.URL, "http://127.0.0.1")
	secret := "SECRET-SCOPE-1912"
	tricks := []string{
		"http://2130706433" + port + "/x",                 // decimal loopback
		"http://0177.0.0.1" + port + "/x",                 // octal loopback
		"http://0x7f.0.0.1" + port + "/x",                 // hex loopback
		"http://127.1" + port + "/x",                      // short loopback
		"http://127.0.0.1." + port + "/x",                 // trailing dot
		"http://[0:0:0:0:0:ffff:127.0.0.1]" + port + "/x", // v4-mapped v6
		"http://%31%32%37.0.0.1" + port + "/x",            // percent-encoded host
		"http://user:" + secret + "@127.0.0.1" + port + "/x",
		"http://127.0.0.1@" + "127.0.0.1" + port + "/x", // userinfo even if host matches
		"ftp://127.0.0.1" + port + "/x",
		"gopher://127.0.0.1" + port + "/x",
		"//127.0.0.1" + port + "/x", // protocol-relative
		"127.0.0.1" + port + "/x",   // scheme-less
		"http://127.0.0.1:99999/x",
		"http://127.0.0.1:0/x",
		"http:///x",
		"",
		"   ",
		"http://127.0.0.1" + port + "/x?token=" + secret + "\n", // control char
	}
	for _, seed := range tricks {
		for _, run := range []func() error{
			func() error { _, err := c.Record("alice", []string{seed}); return err },
			func() error { _, err := c.RecordParallel("alice", []string{seed, seed}, 2); return err },
		} {
			err := run()
			if err == nil {
				t.Fatalf("seed %q: want refusal, got nil", seed)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("seed %q: error leaks secret: %v", seed, err)
			}
		}
	}
	if got := app.hits.Load(); got != 0 {
		t.Fatalf("scope-trick seeds sent %d requests, want 0", got)
	}

	// Positive controls: the plain in-scope seed works, an
	// uppercase scheme is normalisation (same host), and a
	// fragment secret is neither sent nor recorded.
	exchanges, err := c.Record("alice", []string{
		app.server.URL + "/ok#" + secret,
		"HTTP://127.0.0.1" + port + "/ok2",
	})
	if err != nil {
		t.Fatalf("positive-control Record: %v", err)
	}
	if len(exchanges) != 2 {
		t.Fatalf("exchanges = %d, want 2", len(exchanges))
	}
	for _, ex := range exchanges {
		if strings.Contains(ex.URL, secret) || strings.Contains(ex.URL, "#") {
			t.Fatalf("recorded URL carries fragment secret: %q", ex.URL)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for _, uri := range requestURIs {
		if strings.Contains(uri, secret) {
			t.Fatalf("fragment secret reached the wire: %q", uri)
		}
	}
}

// Every redirect shape that would leave the allowlist (or
// HTTP) is recorded as the unfollowed 3xx with zero
// traffic to the target; malformed Locations error
// without echoing the server-controlled Location value
// (which can carry a token) into the crawl error.
func TestHardening20261219RedirectMatrixNotFollowedOutOfScope(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	outside := newCountingServer(t, nil)
	outPort := strings.TrimPrefix(outside.server.URL, "http://127.0.0.1")
	secret := "SECRET-LOCATION-1912"
	notFollowed := map[string]string{
		"/proto-rel":  "//localhost" + outPort + "/secret",
		"/userinfo":   "http://user:" + secret + "@127.0.0.1" + outPort + "/secret",
		"/ftp":        "ftp://127.0.0.1" + outPort + "/secret",
		"/at-trick":   "http://127.0.0.1@localhost" + outPort + "/secret",
		"/badport":    "http://127.0.0.1:99999/secret?token=" + secret,
		"/javascript": "javascript:alert(1)",
		"/data":       "data:text/plain,hi",
		"/empty":      "",
	}
	malformed := map[string]string{
		"/badpct":    "http://127.0.0.1" + outPort + "/%zz" + secret,
		"/backslash": `\\localhost` + outPort + `\` + secret,
	}
	inside := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		for _, table := range []map[string]string{notFollowed, malformed} {
			if loc, ok := table[r.URL.Path]; ok {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
				return
			}
		}
		fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	for path := range notFollowed {
		exchanges, err := c.Record("alice", []string{inside.server.URL + path})
		if err != nil {
			t.Fatalf("%s: err = %v, want the unfollowed 302 recorded", path, err)
		}
		if len(exchanges) != 1 || exchanges[0].Status != http.StatusFound {
			t.Fatalf("%s: exchanges = %+v, want one 302", path, exchanges)
		}
		if strings.Contains(exchanges[0].URL, secret) ||
			strings.Contains(exchanges[0].ResponseBody, secret) {
			t.Fatalf("%s: recorded exchange leaks Location secret: %+v", path, exchanges[0])
		}
	}
	for path := range malformed {
		_, err := c.Record("alice", []string{inside.server.URL + path})
		if err == nil {
			t.Fatalf("%s: want a redirect-parse error, got nil", path)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("%s: error echoes server-controlled Location secret: %v", path, err)
		}
		if !strings.Contains(err.Error(), "alice") {
			t.Fatalf("%s: error must still name the identity: %v", path, err)
		}
	}
	if got := outside.hits.Load(); got != 0 {
		t.Fatalf("redirect targets received %d requests, want 0", got)
	}
}

// scriptedTransport answers requests from a script keyed
// by URL, capturing every request's headers. It lets the
// tests drive scheme downgrades/upgrades and multi-origin
// chains that real loopback servers cannot (same host,
// different scheme).
type scriptedTransport struct {
	mu       sync.Mutex
	seen     map[string]http.Header
	redirect map[string]string // URL -> Location
}

func (s *scriptedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	if s.seen == nil {
		s.seen = make(map[string]http.Header)
	}
	s.seen[req.URL.String()] = req.Header.Clone()
	s.mu.Unlock()
	resp := &http.Response{
		Header:  make(http.Header),
		Request: req,
	}
	if loc, ok := s.redirect[req.URL.String()]; ok {
		resp.StatusCode = http.StatusFound
		resp.Header.Set("Location", loc)
		resp.Body = io.NopCloser(strings.NewReader(""))
		return resp, nil
	}
	resp.StatusCode = http.StatusOK
	resp.Body = io.NopCloser(strings.NewReader(`{"ok":true}`))
	return resp, nil
}

func (s *scriptedTransport) header(url, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[url].Get(name)
}

// Auth material (custom header + cookie, not just
// Authorization) and the seed URL's query must not ride a
// redirect to a different origin — different port, or
// https downgraded to http on the same host — and must
// stay stripped at the third origin of a chain. The same
// material is retained on same-origin redirects and on
// http->https upgrade, so the strip is origin-scoped,
// not a blanket removal.
func TestHardening20261219CrossOriginRedirectStripsAuthAndReferer(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	secret := "SECRET-QUERY-1912"

	// Real servers, cross-port (different origin, both in
	// scope), then back to the first origin.
	var mu sync.Mutex
	seen := map[string]http.Header{}
	capture := func(name string, h http.Header) {
		mu.Lock()
		seen[name] = h.Clone()
		mu.Unlock()
	}
	var backURL string
	other := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		capture("other", r.Header)
		http.Redirect(w, r, backURL, http.StatusFound)
	})
	origin := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, other.server.URL+"/mid", http.StatusFound)
		case "/same":
			http.Redirect(w, r, "/final", http.StatusFound)
		default:
			capture("final", r.Header)
			fmt.Fprintf(w, `{"final":true}`)
		}
	})
	backURL = origin.server.URL + "/final"
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), cookieKeyManager(t, login.URL+"/login"))

	if _, err := c.Record("alice", []string{origin.server.URL + "/start?ref=" + secret}); err != nil {
		t.Fatalf("cross-port Record: %v", err)
	}
	mu.Lock()
	otherH, finalH := seen["other"], seen["final"]
	mu.Unlock()
	for _, name := range []string{"X-Api-Key", "Cookie", "Authorization"} {
		if got := otherH.Get(name); got != "" {
			t.Fatalf("cross-origin redirect leaked %s to the other origin", name)
		}
	}
	if ref := otherH.Get("Referer"); strings.Contains(ref, secret) {
		t.Fatalf("cross-origin redirect leaked seed query via Referer")
	}
	// Back on the origin the identity's own material may
	// be presented again (it is that origin's credential),
	// but the Referer chain must not carry the seed query.
	if finalH.Get("X-Api-Key") == "" {
		t.Fatal("return to origin lost the identity header entirely")
	}
	if ref := finalH.Get("Referer"); strings.Contains(ref, secret) {
		t.Fatalf("Referer chain leaked seed query back to origin")
	}

	// Same-origin redirect retains auth (positive control).
	mu.Lock()
	seen = map[string]http.Header{}
	mu.Unlock()
	if _, err := c.Record("alice", []string{origin.server.URL + "/same"}); err != nil {
		t.Fatalf("same-origin Record: %v", err)
	}
	mu.Lock()
	sameFinal := seen["final"]
	mu.Unlock()
	if sameFinal.Get("X-Api-Key") == "" || !strings.Contains(sameFinal.Get("Cookie"), "session=") {
		t.Fatal("same-origin redirect stripped auth it should retain")
	}

	// Scripted scheme/chain cases.
	transport := &scriptedTransport{redirect: map[string]string{
		"https://127.0.0.1/start": "http://127.0.0.1/final",  // downgrade, same host
		"http://127.0.0.1/up":     "https://127.0.0.1/final", // upgrade, same host
		"http://127.0.0.1/a":      "http://127.0.0.1:8443/b", // chain hop 1
		"http://127.0.0.1:8443/b": "http://127.0.0.1:9443/c", // chain hop 2
	}}
	sc := NewCrawler(&http.Client{Transport: transport, Timeout: 5 * time.Second},
		scope.NewScope("127.0.0.1"), cookieKeyManager(t, login.URL+"/login"))
	for _, seed := range []string{
		"https://127.0.0.1/start?ref=" + secret,
		"http://127.0.0.1/up",
		"http://127.0.0.1/a?ref=" + secret,
	} {
		if _, err := sc.Record("alice", []string{seed}); err != nil {
			t.Fatalf("scripted Record %s: %v", seed, err)
		}
	}
	if got := transport.header("http://127.0.0.1/final", "X-Api-Key"); got != "" {
		t.Fatal("https->http downgrade leaked X-Api-Key")
	}
	if got := transport.header("http://127.0.0.1/final", "Cookie"); got != "" {
		t.Fatal("https->http downgrade leaked Cookie")
	}
	if ref := transport.header("http://127.0.0.1/final", "Referer"); strings.Contains(ref, secret) {
		t.Fatal("https->http downgrade leaked seed query via Referer")
	}
	if got := transport.header("https://127.0.0.1/final", "X-Api-Key"); got == "" {
		t.Fatal("http->https upgrade stripped auth it should retain")
	}
	for _, hop := range []string{"http://127.0.0.1:8443/b", "http://127.0.0.1:9443/c"} {
		if got := transport.header(hop, "X-Api-Key"); got != "" {
			t.Fatalf("chain hop %s received X-Api-Key", hop)
		}
		if got := transport.header(hop, "Cookie"); got != "" {
			t.Fatalf("chain hop %s received Cookie", hop)
		}
		if ref := transport.header(hop, "Referer"); strings.Contains(ref, secret) {
			t.Fatalf("chain hop %s received seed query via Referer", hop)
		}
	}
}

// A caller-supplied client must not be able to break the
// crawl's invariants: a shared cookie jar would carry one
// identity's server-set cookies into another identity's
// requests (sessions mixed), a zero/negative timeout
// would let a hanging seed hang the crawl forever, a nil
// transport would fall back to the environment-proxy
// default, and a permissive CheckRedirect must not widen
// scope. The caller's client itself is left unmutated.
func TestHardening20261219CallerClientCannotMixSessionsOrHang(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	var mu sync.Mutex
	cookieSeen := map[string]bool{} // label -> saw alice's server-set cookie
	app := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		label := "bob"
		if strings.Contains(auth, "alice") {
			label = "alice"
			http.SetCookie(w, &http.Cookie{Name: "srv", Value: "alice-set", Path: "/"})
		}
		mu.Lock()
		if strings.Contains(r.Header.Get("Cookie"), "srv=alice-set") {
			cookieSeen[label] = true
		}
		mu.Unlock()
		fmt.Fprintf(w, `{"ok":true}`)
	})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	permissive := func(req *http.Request, via []*http.Request) error { return nil }
	caller := &http.Client{Jar: jar, CheckRedirect: permissive} // Timeout 0, Transport nil
	c := NewCrawler(caller, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	if c.client.Jar != nil {
		t.Fatal("crawler kept the caller's cookie jar (identities would share server-set cookies)")
	}
	if caller.Jar == nil {
		t.Fatal("NewCrawler mutated the caller's client (jar removed)")
	}
	if c.client.Timeout <= 0 || c.client.Timeout > time.Minute {
		t.Fatalf("zero-timeout caller client left unbounded: timeout = %v", c.client.Timeout)
	}
	if neg := NewCrawler(&http.Client{Timeout: -time.Second},
		scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login")); neg.client.Timeout <= 0 {
		t.Fatalf("negative-timeout caller client left unbounded: timeout = %v", neg.client.Timeout)
	}
	if explicit := NewCrawler(&http.Client{Timeout: 5 * time.Second},
		scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login")); explicit.client.Timeout != 5*time.Second {
		t.Fatalf("explicit caller timeout not preserved: %v", explicit.client.Timeout)
	}
	if c.client.Transport == nil {
		t.Fatal("nil caller transport left nil (environment-proxy default would apply)")
	}
	if tr, ok := c.client.Transport.(*http.Transport); ok && tr.Proxy != nil {
		t.Fatal("crawler transport uses a proxy; lab traffic must go direct")
	}

	if _, err := c.Record("alice", []string{app.server.URL + "/a", app.server.URL + "/b"}); err != nil {
		t.Fatalf("Record alice: %v", err)
	}
	if _, err := c.Record("bob", []string{app.server.URL + "/a"}); err != nil {
		t.Fatalf("Record bob: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if cookieSeen["bob"] {
		t.Fatal("bob's request carried alice's server-set cookie (sessions mixed via shared jar)")
	}
	if cookieSeen["alice"] {
		t.Fatal("server-set cookie was stored and replayed (jar must not accumulate session state)")
	}

	// The caller's permissive CheckRedirect does not widen
	// scope: an out-of-scope redirect is still unfollowed.
	outside := newCountingServer(t, nil)
	redir := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, asLocalhost(outside.server.URL)+"/secret", http.StatusFound)
	})
	exchanges, err := c.Record("alice", []string{redir.server.URL + "/start"})
	if err != nil {
		t.Fatalf("permissive-CheckRedirect Record: %v", err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusFound {
		t.Fatalf("exchanges = %+v, want the unfollowed 302", exchanges)
	}
	if got := outside.hits.Load(); got != 0 {
		t.Fatalf("permissive caller CheckRedirect let %d requests out of scope", got)
	}
}

// Caps: redirect chains stop at 10 requests, a body at
// exactly the recorder cap records and one byte over
// aborts, worker concurrency never exceeds the requested
// bound (or the seed count), and a permanently-401 target
// costs exactly one refresh per seed, never a loop.
func TestHardening20261219CapsRedirectBodyWorkersRefresh(t *testing.T) {
	login := loginServer(t)
	defer login.Close()

	// Redirect cap: /hop?n=k redirects to n=k-1, n=0 is
	// 200. n=9 needs exactly 10 requests and succeeds;
	// n=10 and a self-loop stop at 10 with the 302 kept.
	hops := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/loop" {
			http.Redirect(w, r, "/loop", http.StatusFound)
			return
		}
		n := 0
		fmt.Sscanf(r.URL.Query().Get("n"), "%d", &n)
		if n > 0 {
			http.Redirect(w, r, fmt.Sprintf("/hop?n=%d", n-1), http.StatusFound)
			return
		}
		fmt.Fprintf(w, `{"landed":true}`)
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	for _, tc := range []struct {
		seed       string
		wantStatus int
		wantHits   int64
	}{
		{"/hop?n=9", http.StatusOK, 10},
		{"/hop?n=10", http.StatusFound, 10},
		{"/loop", http.StatusFound, 10},
	} {
		before := hops.hits.Load()
		exchanges, err := c.Record("alice", []string{hops.server.URL + tc.seed})
		if err != nil {
			t.Fatalf("%s: %v", tc.seed, err)
		}
		if len(exchanges) != 1 || exchanges[0].Status != tc.wantStatus {
			t.Fatalf("%s: exchanges = %+v, want one %d", tc.seed, exchanges, tc.wantStatus)
		}
		if got := hops.hits.Load() - before; got != tc.wantHits {
			t.Fatalf("%s: server hits = %d, want %d (redirect cap)", tc.seed, got, tc.wantHits)
		}
	}

	// Body cap, at and over the limit; over aborts the
	// crawl and the next seed is never visited.
	big := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			_, _ = w.Write(make([]byte, recorder.MaxResponseBytes))
		case "/over":
			_, _ = w.Write(make([]byte, recorder.MaxResponseBytes+1))
		default:
			fmt.Fprintf(w, `{"ok":true}`)
		}
	})
	exchanges, err := c.Record("alice", []string{big.server.URL + "/exact"})
	if err != nil {
		t.Fatalf("exact-cap body: %v", err)
	}
	if len(exchanges) != 1 || len(exchanges[0].ResponseBody) != recorder.MaxResponseBytes {
		t.Fatalf("exact-cap exchange body = %d bytes, want %d",
			len(exchanges[0].ResponseBody), recorder.MaxResponseBytes)
	}
	exchanges, err = c.Record("alice", []string{big.server.URL + "/over", big.server.URL + "/never"})
	if err == nil {
		t.Fatal("over-cap body: want error, got nil")
	}
	if exchanges != nil {
		t.Fatalf("over-cap body returned %d exchanges, want nil (abort)", len(exchanges))
	}
	if got := big.pathHits("/never"); got != 0 {
		t.Fatalf("seed after over-cap abort visited %d times, want 0", got)
	}

	// Worker concurrency bound, observed at the server.
	var inFlight, maxInFlight atomic.Int64
	slow := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		inFlight.Add(-1)
		fmt.Fprintf(w, `{"ok":true}`)
	})
	seeds := make([]string, 24)
	for i := range seeds {
		seeds[i] = fmt.Sprintf("%s/api/%d", slow.server.URL, i)
	}
	if _, err := c.RecordParallel("alice", seeds, 8); err != nil {
		t.Fatalf("RecordParallel workers=8: %v", err)
	}
	if got := maxInFlight.Load(); got > 8 || got < 2 {
		t.Fatalf("max concurrent requests = %d, want in [2, 8] (parallel but bounded)", got)
	}
	maxInFlight.Store(0)
	if _, err := c.RecordParallel("alice", seeds[:3], 1000); err != nil {
		t.Fatalf("RecordParallel workers=1000: %v", err)
	}
	if got := maxInFlight.Load(); got > 3 {
		t.Fatalf("max concurrent with 3 seeds = %d, want <= 3 (clamped to seed count)", got)
	}

	// Refresh cap: every seed 401s even after refresh.
	// Exactly one refresh per seed: 3 seeds, 6 exchanges,
	// initial login + 3 refreshes, no loop.
	rotating := newRotatingLoginServer(t)
	defer rotating.server.Close()
	always401 := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"error":"no"}`)
	})
	rc := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, rotating.server.URL+"/login"))
	exchanges, err = rc.Record("alice", []string{
		always401.server.URL + "/a", always401.server.URL + "/b", always401.server.URL + "/c",
	})
	if err != nil {
		t.Fatalf("always-401 Record: %v", err)
	}
	if len(exchanges) != 6 {
		t.Fatalf("always-401 exchanges = %d, want 6 (401+retry per seed)", len(exchanges))
	}
	for _, ex := range exchanges {
		if ex.Status != http.StatusUnauthorized {
			t.Fatalf("always-401 status = %d, want 401 recorded as-is", ex.Status)
		}
	}
	if got := rotating.logins["alice"]; got != 4 {
		t.Fatalf("alice logins = %d, want 4 (initial + one refresh per seed)", got)
	}
}

// Header capture and transport errors are evidence
// surfaces: neither may carry auth values, cookie values,
// Location/Set-Cookie values, or a seed URL embedded by a
// failing transport.
func TestHardening20261219EvidenceSurfacesDoNotLeakSecrets(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	secret := "SECRET-EVIDENCE-1912"
	target := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "srv", Value: secret, Path: "/"})
		fmt.Fprintf(w, `{"ok":true}`)
	})
	origin := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.server.URL+"/final?token="+secret, http.StatusFound)
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), cookieKeyManager(t, login.URL+"/login"))
	c.SetHeaderCapture(true)
	exchanges, err := c.Record("alice", []string{origin.server.URL + "/start"})
	if err != nil {
		t.Fatalf("header-capture Record: %v", err)
	}
	if len(exchanges) != 1 {
		t.Fatalf("exchanges = %d, want 1", len(exchanges))
	}
	ex := exchanges[0]
	if len(ex.RequestHeaders) == 0 || len(ex.ResponseHeaders) == 0 {
		t.Fatal("header capture on but no header records (test would prove nothing)")
	}
	for _, h := range append(ex.RequestHeaders, ex.ResponseHeaders...) {
		if strings.Contains(h.Value, secret) || strings.Contains(h.Value, "jwt-alice") {
			t.Fatalf("captured header %s carries a secret value", h.Name)
		}
	}
	// The recorded URL is the seed (no redirect target, no
	// token), and the body is the target's, auth-free.
	if strings.Contains(ex.URL, secret) {
		t.Fatalf("recorded URL leaks redirect token: %q", ex.URL)
	}

	// A transport that embeds the full seed URL (path
	// secret included) in its error must not smuggle it
	// into the crawl error.
	failing := &failingTransport{}
	fc := NewCrawler(&http.Client{Transport: failing, Timeout: 5 * time.Second},
		scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	_, err = fc.Record("alice", []string{"http://127.0.0.1/reset/" + secret + "?token=" + secret})
	if err == nil {
		t.Fatal("failing transport: want error, got nil")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("transport error leaked seed secret into crawl error: %v", err)
	}
	if !strings.Contains(err.Error(), "alice") {
		t.Fatalf("error must still name the identity: %v", err)
	}
}

type failingTransport struct{}

func (f *failingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("dial %s failed", req.URL.String())
}
