package crawl

// Hardening tests (2026-12-15): the crawl's safety boundaries,
// exercised against real httptest servers with hit counters, so
// "refused" means provably zero traffic, not just an error string.
//
// Scope is host-based, so 127.0.0.1 (httptest's bind) and
// localhost are different scope hosts: a scope of exactly
// {"127.0.0.1"} makes every localhost URL out of scope while
// still reaching the same loopback servers if traffic is sent.
//
// There is no MaxPages/MaxDepth configuration in this package:
// the page bound is structural — the seed list is the whole
// crawl, links in a page body are never followed (depth 0).
// These tests pin that bound so a future link-following crawl
// cannot silently expand past the operator's seed list.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// countingServer is an httptest server that records how many
// requests reached it, which paths, and which Authorization
// headers arrived. Zero hits is the proof of "no traffic".
type countingServer struct {
	server *httptest.Server
	hits   atomic.Int64

	mu    sync.Mutex
	paths map[string]int
	auths map[string]int
}

func newCountingServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) *countingServer {
	t.Helper()
	cs := &countingServer{paths: make(map[string]int), auths: make(map[string]int)}
	cs.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.hits.Add(1)
		cs.mu.Lock()
		cs.paths[r.URL.Path]++
		cs.auths[r.Header.Get("Authorization")]++
		cs.mu.Unlock()
		if handler != nil {
			handler(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path": %q}`, r.URL.Path)
	}))
	t.Cleanup(cs.server.Close)
	return cs
}

func (cs *countingServer) pathHits(path string) int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.paths[path]
}

func (cs *countingServer) distinctPaths() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return len(cs.paths)
}

func (cs *countingServer) authHits(auth string) int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.auths[auth]
}

// asLocalhost rewrites an httptest URL (127.0.0.1:port) to the
// same server under the hostname localhost — a different host
// for scope purposes, the same loopback listener for traffic.
func asLocalhost(rawURL string) string {
	return strings.Replace(rawURL, "127.0.0.1", "localhost", 1)
}

// An out-of-scope seed must be refused before any traffic: the
// target server sees zero requests, for the sequential,
// parallel and all-identities entry points alike.
func TestHardeningScopeRefusalBeforeAnyTraffic(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	target := newCountingServer(t, nil)
	// Scope allows localhost only; the seed is 127.0.0.1.
	c := NewCrawler(nil, scope.NewScope("localhost"), testManager(t, login.URL+"/login"))
	seed := []string{target.server.URL + "/api/things"}

	if exchanges, err := c.Record("alice", seed); err == nil {
		t.Fatalf("Record out-of-scope: exchanges = %v, want scope refusal", exchanges)
	} else if !strings.Contains(err.Error(), "not in scope") {
		t.Fatalf("Record out-of-scope error = %v, want a scope refusal", err)
	}
	if _, err := c.RecordParallel("alice", seed, 4); err == nil {
		t.Fatal("RecordParallel out-of-scope: want scope refusal, got nil")
	}
	if _, err := c.RecordAll(seed); err == nil {
		t.Fatal("RecordAll out-of-scope: want scope refusal, got nil")
	}
	if got := target.hits.Load(); got != 0 {
		t.Fatalf("out-of-scope target received %d requests, want 0 (refusal must precede traffic)", got)
	}
}

// The scope check is per-URL, not just on the first seed: an
// in-scope seed is visited, the out-of-scope seed after it is
// refused with zero traffic to its target, and the crawl aborts.
func TestHardeningScopeRefusalMidListSendsNothingToRefusedTarget(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	inside := newCountingServer(t, nil)
	outside := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	urls := []string{
		inside.server.URL + "/api/ok",
		asLocalhost(outside.server.URL) + "/api/secret",
		inside.server.URL + "/api/never-reached",
	}
	if _, err := c.Record("alice", urls); err == nil {
		t.Fatal("expected a scope refusal, got nil")
	} else if !strings.Contains(err.Error(), "not in scope") {
		t.Fatalf("error = %v, want a scope refusal", err)
	}
	if got := outside.hits.Load(); got != 0 {
		t.Fatalf("refused target received %d requests, want 0", got)
	}
	if got := inside.pathHits("/api/ok"); got != 1 {
		t.Fatalf("in-scope seed hits = %d, want 1", got)
	}
	if got := inside.pathHits("/api/never-reached"); got != 0 {
		t.Fatalf("seed after the refusal was visited %d times, want 0 (crawl aborts)", got)
	}
}

// A redirect from an in-scope seed to an out-of-scope host must
// not be followed: the outside server sees zero requests, and
// the crawl either errors or records the 3xx as-is. Following
// it would send the identity's traffic (and record the outside
// body under the in-scope URL) outside the allowlist — the
// scope check on the seed alone does not cover redirect hops.
// The second hop case pins chains: in-scope -> in-scope ->
// out-of-scope must stop at the scope boundary too.
func TestHardeningRedirectOutOfScopeNotFollowed(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	outside := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"outside": true}`))
	})
	outsideURL := asLocalhost(outside.server.URL) + "/secret"
	inside := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, outsideURL, http.StatusFound)
		case "/hop":
			http.Redirect(w, r, "/start", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	for _, seed := range []string{"/start", "/hop"} {
		before := outside.hits.Load()
		exchanges, err := c.Record("alice", []string{inside.server.URL + seed})
		if got := outside.hits.Load() - before; got != 0 {
			t.Fatalf("seed %s: out-of-scope redirect target received %d requests, want 0 (redirect followed out of scope)", seed, got)
		}
		if err == nil {
			if len(exchanges) != 1 {
				t.Fatalf("seed %s: exchanges = %d, want 1", seed, len(exchanges))
			}
			if exchanges[0].Status < 300 || exchanges[0].Status >= 400 {
				t.Fatalf("seed %s: status = %d body = %s, want the unfollowed 3xx recorded as-is (or an error)",
					seed, exchanges[0].Status, exchanges[0].ResponseBody)
			}
			if strings.Contains(exchanges[0].ResponseBody, `"outside"`) {
				t.Fatalf("seed %s: recorded body came from out of scope: %s", seed, exchanges[0].ResponseBody)
			}
		}
	}
}

// The seed list is the page/depth bound: a page linking to many
// further pages expands nothing. One seed is exactly one
// request (depth 0) per identity, however link-rich the body.
func TestHardeningSeedListIsPageAndDepthBound(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	var links strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&links, `<a href="/linked/%d">x</a>`, i)
	}
	links.WriteString(`<a href="/a/b/c/d/e">deep</a>`)
	app := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>" + links.String() + "</html>"))
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	recorded, err := c.RecordAll([]string{app.server.URL + "/seed"})
	if err != nil {
		t.Fatalf("RecordAll: %v", err)
	}
	for label, exchanges := range recorded {
		if len(exchanges) != 1 {
			t.Fatalf("%s exchanges = %d, want exactly 1 (the seed)", label, len(exchanges))
		}
	}
	if got := app.hits.Load(); got != 2 {
		t.Fatalf("server hits = %d, want 2 (1 seed x 2 identities, no link expansion)", got)
	}
	if got := app.distinctPaths(); got != 1 {
		t.Fatalf("distinct paths visited = %d, want 1 (/seed only, depth 0)", got)
	}
}

// N seeds are exactly N pages: each visited once, none added,
// none repeated — including when workers outnumber the seeds.
func TestHardeningExactSeedCountNoExpansion(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/more">more</a><a href="/even/more">deep</a>`))
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	const n = 25
	urls := make([]string, 0, n)
	for i := 0; i < n; i++ {
		urls = append(urls, app.server.URL+"/api/things/"+strconv.Itoa(i))
	}
	exchanges, err := c.RecordParallel("alice", urls, 100)
	if err != nil {
		t.Fatalf("RecordParallel: %v", err)
	}
	if len(exchanges) != n {
		t.Fatalf("exchanges = %d, want exactly %d (the seed count)", len(exchanges), n)
	}
	if got := app.hits.Load(); got != n {
		t.Fatalf("server hits = %d, want exactly %d (no expansion, no duplicates)", got, n)
	}
	for i := 0; i < n; i++ {
		path := "/api/things/" + strconv.Itoa(i)
		if got := app.pathHits(path); got != 1 {
			t.Fatalf("path %s visited %d times, want exactly 1", path, got)
		}
	}
	if got := app.pathHits("/more"); got != 0 {
		t.Fatalf("linked page /more visited %d times, want 0", got)
	}
}

// Zero seeds is zero pages: no traffic, no exchanges, no error.
func TestHardeningEmptySeedListSendsNothing(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	if exchanges, err := c.Record("alice", nil); err != nil || len(exchanges) != 0 {
		t.Fatalf("Record(nil) = %v, %v; want no exchanges, no error", exchanges, err)
	}
	if exchanges, err := c.RecordParallel("alice", nil, 8); err != nil || len(exchanges) != 0 {
		t.Fatalf("RecordParallel(nil) = %v, %v; want no exchanges, no error", exchanges, err)
	}
	if got := app.hits.Load(); got != 0 {
		t.Fatalf("server hits = %d, want 0 for an empty seed list", got)
	}
}

// Every exchange is labelled with the identity that produced
// it, and the wire agrees: the server only ever sees alice's
// token on alice's requests and bob's on bob's, in both the
// sequential-per-identity and parallel crawls. A single-
// identity crawl sends only that identity's token.
func TestHardeningPerIdentityLabelling(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		label := strings.TrimPrefix(strings.TrimSuffix(r.Header.Get("Authorization"), "-1"), "Bearer jwt-")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path": %q, "seen_as": %q}`, r.URL.Path, label)
	})
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{app.server.URL + "/api/a", app.server.URL + "/api/b", app.server.URL + "/api/c"}

	runs := []struct {
		name string
		fn   func([]string) (map[string][]models.Exchange, error)
	}{
		{"RecordAll", c.RecordAll},
		{"RecordAllParallel", func(urls []string) (map[string][]models.Exchange, error) {
			return c.RecordAllParallel(urls, 3)
		}},
	}
	for _, run := range runs {
		recorded, err := run.fn(urls)
		if err != nil {
			t.Fatalf("%s: %v", run.name, err)
		}
		if len(recorded) != 2 {
			t.Fatalf("%s: identities = %d, want 2", run.name, len(recorded))
		}
		for _, label := range []string{"alice", "bob"} {
			exchanges := recorded[label]
			if len(exchanges) != len(urls) {
				t.Fatalf("%s %s exchanges = %d, want %d", run.name, label, len(exchanges), len(urls))
			}
			for _, ex := range exchanges {
				if ex.IdentityLabel != label {
					t.Fatalf("%s: exchange under %q labelled %q (sessions mixed)", run.name, label, ex.IdentityLabel)
				}
				if !strings.Contains(ex.ResponseBody, `"seen_as": "`+label+`"`) {
					t.Fatalf("%s: %s exchange body does not show its own identity: %s", run.name, label, ex.ResponseBody)
				}
			}
		}
	}
	// Wire-level: 2 runs x 3 URLs per identity, each token only
	// ever presented for its own identity's share, nothing else.
	if got := app.authHits("Bearer jwt-alice-1"); got != 2*len(urls) {
		t.Fatalf("alice token presented %d times, want %d", got, 2*len(urls))
	}
	if got := app.authHits("Bearer jwt-bob-1"); got != 2*len(urls) {
		t.Fatalf("bob token presented %d times, want %d", got, 2*len(urls))
	}
	if got := app.hits.Load(); got != int64(4*len(urls)) {
		t.Fatalf("server hits = %d, want %d (no unlabelled traffic)", got, 4*len(urls))
	}

	// Single-identity crawl: only bob's label and token.
	before := app.authHits("Bearer jwt-alice-1")
	exchanges, err := c.Record("bob", urls[:1])
	if err != nil {
		t.Fatalf("Record bob: %v", err)
	}
	if len(exchanges) != 1 || exchanges[0].IdentityLabel != "bob" {
		t.Fatalf("Record bob exchanges = %+v, want one bob-labelled exchange", exchanges)
	}
	if got := app.authHits("Bearer jwt-alice-1"); got != before {
		t.Fatalf("alice token presented during bob-only crawl (%d -> %d)", before, got)
	}
}

// An unknown identity label is refused before traffic too:
// no session, no requests.
func TestHardeningUnknownIdentitySendsNothing(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	if _, err := c.Record("carol", []string{app.server.URL + "/api/a"}); err == nil {
		t.Fatal("expected a no-live-session error, got nil")
	}
	if _, err := c.RecordParallel("carol", []string{app.server.URL + "/api/a"}, 4); err == nil {
		t.Fatal("expected a no-live-session error, got nil")
	}
	if got := app.hits.Load(); got != 0 {
		t.Fatalf("server hits = %d, want 0 for an unknown identity", got)
	}
}
