package crawl

// Wave 63 hardening: nil/empty configuration must fail
// closed instead of panicking or silently widening scope,
// identity lookalikes must be refused without echoing the
// supplied label into errors, seed-URL secrets must not
// leak through wrapped transport errors, a parallel 401
// storm must cost one refresh (the documented contract),
// and parallel failures must be deterministic (lowest
// seed index) regardless of worker scheduling.

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/session"
)

func TestWave63NilEmptyAndDefaultsFailClosed(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	seed := []string{app.server.URL + "/api/a"}

	// Nil receiver / nil manager: errors, never panics.
	var nilCrawler *Crawler
	nilCrawler.SetHeaderCapture(true) // must not panic
	if _, err := nilCrawler.Record("alice", seed); err == nil {
		t.Fatal("nil Crawler.Record: want error, got nil")
	}
	if _, err := NewCrawler(nil, nil, nil).Record("alice", seed); err == nil {
		t.Fatal("nil manager Record: want error, got nil")
	}
	if _, err := NewCrawler(nil, nil, nil).RecordParallel("alice", seed, 4); err == nil {
		t.Fatal("nil manager RecordParallel: want error, got nil")
	}
	if _, err := NewCrawler(nil, nil, nil).RecordAll(seed); err == nil {
		t.Fatal("nil manager RecordAll: want error, got nil")
	}
	if _, err := NewCrawler(nil, nil, nil).RecordAllParallel(seed, 4); err == nil {
		t.Fatal("nil manager RecordAllParallel: want error, got nil")
	}

	// Nil scope must not silently become the recorder's
	// localhost default: an explicit crawler with no scope
	// refuses every seed before traffic.
	m := testManager(t, login.URL+"/login")
	if _, err := NewCrawler(nil, nil, m).Record("alice", seed); err == nil {
		t.Fatal("nil scope Record: want refusal, got nil")
	}
	if got := app.hits.Load(); got != 0 {
		t.Fatalf("nil-scope crawl sent %d requests, want 0", got)
	}

	// No registered identities: recording nothing is an
	// error, not a vacuous success a caller could mistake
	// for a complete recording.
	empty := NewCrawler(nil, scope.NewScope("127.0.0.1"),
		session.NewSessionManager(nil, scope.NewScope("127.0.0.1")))
	if _, err := empty.RecordAll(seed); err == nil {
		t.Fatal("RecordAll with no identities: want error, got nil")
	}
	if _, err := empty.RecordAllParallel(seed, 4); err == nil {
		t.Fatal("RecordAllParallel with no identities: want error, got nil")
	}
	if got := app.hits.Load(); got != 0 {
		t.Fatalf("empty-manager crawl sent %d requests, want 0", got)
	}

	// The default client is time-bounded (a hanging seed
	// must not hang the crawl forever), mirroring the
	// session package's 30s login client.
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), m)
	if c.client.Timeout <= 0 || c.client.Timeout > time.Minute {
		t.Fatalf("default client timeout = %v, want in (0, 1m]", c.client.Timeout)
	}

	// Toggling header capture concurrently with a crawl
	// must be race-free (run under -race to prove it) and
	// must not disturb labelling.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				c.SetHeaderCapture((n+j)%2 == 0)
			}
		}(i)
	}
	recorded, err := c.RecordAll(seed)
	wg.Wait()
	if err != nil {
		t.Fatalf("RecordAll during capture toggle: %v", err)
	}
	for label, exchanges := range recorded {
		if len(exchanges) != 1 || exchanges[0].IdentityLabel != label {
			t.Fatalf("%s exchanges = %+v, want one correctly labelled", label, exchanges)
		}
	}
}

func TestWave63LabelLookalikesRefusedWithoutEcho(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	seed := []string{app.server.URL + "/api/a"}

	secret := "SECRET-LABEL-VALUE-63"
	lookalikes := []string{
		" alice", "alice ", "\talice", "ALICE", "Alice",
		"alice\x00", "alice\n" + secret, secret,
		"ａlice", // fullwidth a
		strings.Repeat("x", 1<<20),
		"",
	}
	for _, label := range lookalikes {
		for _, err := range []error{
			func() error { _, err := c.Record(label, seed); return err }(),
			func() error { _, err := c.RecordParallel(label, seed, 4); return err }(),
		} {
			if err == nil {
				t.Fatalf("label %q: want no-live-session error, got nil", label)
			}
			if !strings.Contains(err.Error(), "no live session") {
				t.Fatalf("label %q: error = %v, want no-live-session", label, err)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "\n") {
				t.Fatalf("label %q: error echoes supplied label: %q", label, err.Error())
			}
			if len(err.Error()) > 200 {
				t.Fatalf("label %q: error length %d, want bounded", label, len(err.Error()))
			}
		}
	}
	if got := app.hits.Load(); got != 0 {
		t.Fatalf("lookalike labels sent %d requests, want 0", got)
	}
}

func TestWave63TransportErrorDoesNotLeakSeedSecret(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	secret := "SECRET-SEED-TOKEN-63"
	// In scope (127.0.0.1) but nothing listens on port 1:
	// the transport error must not carry the seed's query
	// secret (or path segment) into logs/reports.
	seed := "http://127.0.0.1:1/reset/" + secret + "?token=" + secret + "#" + secret
	for _, err := range []error{
		func() error { _, err := c.Record("alice", []string{seed}); return err }(),
		func() error { _, err := c.RecordParallel("alice", []string{seed, seed}, 2); return err }(),
	} {
		if err == nil {
			t.Fatal("unreachable seed: want error, got nil")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks seed secret: %v", err)
		}
		if !strings.Contains(err.Error(), "alice") {
			t.Fatalf("error must still name the identity: %v", err)
		}
	}
}

// The documented parallel contract: simultaneous 401s
// cost ONE refresh and every retry uses the fresh
// session. Before wave 63 each worker refreshed on its
// own, rotating the token past the previous worker's
// retry, so most seeds recorded a spurious second 401.
func TestWave63ParallelRefreshCostsOneLogin(t *testing.T) {
	login := newRotatingLoginServer(t)
	defer login.server.Close()
	current := map[string]int{"alice": 2, "bob": 1}
	app := expiringAppServer(t, current)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.server.URL+"/login"))

	urls := []string{app.URL + "/api/a", app.URL + "/api/b", app.URL + "/api/c", app.URL + "/api/d"}
	exchanges, err := c.RecordParallel("alice", urls, 4)
	if err != nil {
		t.Fatalf("RecordParallel: %v", err)
	}
	if login.logins["alice"] != 2 {
		t.Fatalf("alice logins = %d, want 2 (initial + exactly one shared refresh)", login.logins["alice"])
	}
	// Every seed ends in exactly one 200 (initial attempt
	// if it started after the refresh, otherwise its
	// retry); no seed is left with a spurious final 401.
	ok := 0
	lastByURL := map[string]int{}
	prevSeed := -1
	for _, ex := range exchanges {
		seedIdx := -1
		for i, u := range urls {
			if ex.URL == u {
				seedIdx = i
			}
		}
		if seedIdx < prevSeed {
			t.Fatalf("exchanges out of seed order: %+v", exchanges)
		}
		prevSeed = seedIdx
		lastByURL[ex.URL] = ex.Status
		if ex.Status == http.StatusOK {
			ok++
		} else if ex.Status != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 200 or the initial 401", ex.Status)
		}
		if ex.IdentityLabel != "alice" {
			t.Fatalf("exchange labelled %q, want alice", ex.IdentityLabel)
		}
	}
	if ok != len(urls) {
		t.Fatalf("200s = %d, want %d (one per seed)", ok, len(urls))
	}
	for _, u := range urls {
		if lastByURL[u] != http.StatusOK {
			t.Fatalf("seed %s final status = %d, want 200", u, lastByURL[u])
		}
	}
}

// Parallel failure must be deterministic: the lowest
// failing seed index wins, run after run, and reversing
// the seed list reverses which failure is reported
// (seed order decides, not scheduling or host sorting).
func TestWave63ParallelErrorIsLowestSeedIndex(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	a := "http://aaa-wave63.invalid/api/x"
	b := "http://bbb-wave63.invalid/api/x"
	for i := 0; i < 5; i++ {
		_, err := c.RecordParallel("alice", []string{a, b}, 2)
		if err == nil || !strings.Contains(err.Error(), "aaa-wave63.invalid") {
			t.Fatalf("run %d: err = %v, want lowest-index (aaa) failure", i, err)
		}
		_, err = c.RecordParallel("alice", []string{b, a}, 2)
		if err == nil || !strings.Contains(err.Error(), "bbb-wave63.invalid") {
			t.Fatalf("run %d reversed: err = %v, want lowest-index (bbb) failure", i, err)
		}
	}
	// Delayed lowest-index failure vs instant higher-index
	// failure: scheduling must not let the instant scope
	// refusal (seed 1) mask the slower transport failure
	// (seed 0). Before wave 63 the first error received
	// won, so this returned the scope refusal.
	slowFail := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
		}
	})
	for i := 0; i < 3; i++ {
		_, err := c.RecordParallel("alice",
			[]string{slowFail.server.URL + "/api/slow", b}, 2)
		if err == nil {
			t.Fatal("delayed-failure crawl: want error, got nil")
		}
		if strings.Contains(err.Error(), "bbb-wave63.invalid") {
			t.Fatalf("run %d: err = %v, want lowest-index transport failure, not seed-1 scope refusal", i, err)
		}
		if !strings.Contains(err.Error(), "alice") {
			t.Fatalf("run %d: err = %v, want identity named", i, err)
		}
	}
}

// Reversed input reverses the recording exactly (no
// sorting/dedup), duplicates are visited per occurrence,
// and an absurd worker count clamps instead of spawning
// unbounded goroutines or hanging.
func TestWave63ReversedSeedsDuplicatesAndHugeWorkers(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	const n = 120
	forward := make([]string, 0, n+2)
	for i := 0; i < n; i++ {
		forward = append(forward, app.server.URL+"/api/things/"+strconv.Itoa(i))
	}
	forward = append(forward, forward[0], forward[0]) // duplicates
	reversed := make([]string, len(forward))
	for i, u := range forward {
		reversed[len(forward)-1-i] = u
	}
	for name, urls := range map[string][]string{"forward": forward, "reversed": reversed} {
		exchanges, err := c.RecordParallel("bob", urls, math.MaxInt)
		if err != nil {
			t.Fatalf("%s RecordParallel(MaxInt workers): %v", name, err)
		}
		if len(exchanges) != len(urls) {
			t.Fatalf("%s exchanges = %d, want %d", name, len(exchanges), len(urls))
		}
		for i, ex := range exchanges {
			if ex.URL != urls[i] || ex.IdentityLabel != "bob" || ex.Status != http.StatusOK {
				t.Fatalf("%s exchange %d = %q/%q/%d, want %q/bob/200",
					name, i, ex.URL, ex.IdentityLabel, ex.Status, urls[i])
			}
		}
	}
	// Each run visits the duplicate seed 3 times total
	// (once in sequence + two appended), never deduped.
	if got := app.pathHits("/api/things/0"); got != 6 {
		t.Fatalf("duplicate seed hits = %d, want 6 (3 per run)", got)
	}
	if got := app.hits.Load(); got != int64(2*len(forward)) {
		t.Fatalf("server hits = %d, want %d", got, 2*len(forward))
	}
	// A hanging-free sanity bound on the whole test is
	// implicit in the test timeout; also pin that a
	// negative worker count is the sequential path.
	exchanges, err := c.RecordParallel("bob", forward[:2], -5)
	if err != nil || len(exchanges) != 2 {
		t.Fatalf("negative workers = %v, %v; want sequential 2 exchanges", exchanges, err)
	}
}
