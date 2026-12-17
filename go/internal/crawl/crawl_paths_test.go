package crawl

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Wave 11 coverage paths (2026-12-10): crawl was the
// lowest-coverage package (85.0% in the full-suite
// profile). These tests cover the logic paths the
// existing suite missed — header-capture plumbing,
// refresh failure, a second 401 after refresh, the
// parallel recordOne 401 path, unknown-label/empty
// parallel crawls, and RecordAll's error return — each
// asserting the documented behaviour, not just executing
// lines.

// TestSetHeaderCapturePlumbing: capture on records header
// presence plus allowlisted values only (the planted
// response secret never lands in the exchange); capture
// off again leaves both header fields nil, the
// "not captured" state header verdicts rely on.
func TestSetHeaderCapturePlumbing(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("X-Api-Key", "planted-response-secret")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))

	c.SetHeaderCapture(true)
	exchanges, err := c.Record("alice", []string{app.URL + "/api/things"})
	if err != nil {
		t.Fatalf("Record with capture: %v", err)
	}
	if len(exchanges) != 1 {
		t.Fatalf("exchanges = %d, want 1", len(exchanges))
	}
	ex := exchanges[0]
	if ex.RequestHeaders == nil || ex.ResponseHeaders == nil {
		t.Fatal("header capture on but header fields nil")
	}
	if !models.HasHeader(ex.RequestHeaders, "authorization") {
		t.Fatal("authorization presence not recorded")
	}
	if v, ok := models.HeaderValue(ex.RequestHeaders, "authorization"); ok || v != "" {
		t.Fatalf("authorization value recorded (%q, %v), want redacted", v, ok)
	}
	if v, ok := models.HeaderValue(ex.ResponseHeaders, "cache-control"); !ok || v != "public, max-age=60" {
		t.Fatalf("cache-control = (%q, %v), want allowlisted value", v, ok)
	}
	if !models.HasHeader(ex.ResponseHeaders, "x-api-key") {
		t.Fatal("x-api-key presence not recorded")
	}
	for _, rec := range append(ex.RequestHeaders, ex.ResponseHeaders...) {
		if strings.Contains(rec.Value, "planted-response-secret") {
			t.Fatalf("planted secret recorded on %q", rec.Name)
		}
	}

	c.SetHeaderCapture(false)
	exchanges, err = c.Record("alice", []string{app.URL + "/api/things"})
	if err != nil {
		t.Fatalf("Record without capture: %v", err)
	}
	if exchanges[0].RequestHeaders != nil || exchanges[0].ResponseHeaders != nil {
		t.Fatal("header capture off but header fields non-nil")
	}
}

// TestRecordSecond401RecordedAsIs: when the refreshed
// session is still refused, both 401s stay in the
// recording and the crawl moves on — exactly one refresh
// per URL, no loop.
func TestRecordSecond401RecordedAsIs(t *testing.T) {
	login := newRotatingLoginServer(t)
	defer login.server.Close()
	// The app accepts a token number that is never issued.
	app := expiringAppServer(t, map[string]int{"alice": 99, "bob": 99})
	defer app.Close()
	m := testManager(t, login.server.URL+"/login")
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), m)
	exchanges, err := c.Record("alice", []string{app.URL + "/api/a", app.URL + "/api/b"})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	// Each URL: 401, one refresh, retry 401 recorded as-is.
	if len(exchanges) != 4 {
		t.Fatalf("exchanges = %d, want 4 (401+retry per URL)", len(exchanges))
	}
	for i, ex := range exchanges {
		if ex.Status != http.StatusUnauthorized {
			t.Fatalf("exchange %d status = %d, want 401", i, ex.Status)
		}
	}
	if login.logins["alice"] != 3 {
		t.Fatalf("alice logins = %d, want 3 (initial + one refresh per URL)", login.logins["alice"])
	}
}

// TestRecordRefreshFailureAborts: a 401 whose refresh
// cannot complete (login endpoint gone) aborts the crawl
// with a refresh-failed error instead of recording on
// with a dead session.
func TestRecordRefreshFailureAborts(t *testing.T) {
	login := loginServer(t)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer app.Close()
	m := testManager(t, login.URL+"/login")
	login.Close() // refresh now has nowhere to log in
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), m)
	_, err := c.Record("alice", []string{app.URL + "/api/a"})
	if err == nil {
		t.Fatal("expected refresh failure, got nil")
	}
	if !strings.Contains(err.Error(), "refresh failed") {
		t.Fatalf("error = %v, want a refresh-failed reason", err)
	}
}

// TestRecordParallelRefreshOn401: the parallel path
// (recordOne) refreshes and retries like Record, keeping
// each retry directly after its 401 in seed order.
//
// Wave 63 pin change: this test previously pinned the
// buggy behaviour its own comment described — each
// worker refreshed separately, the second refresh
// rotated the token past the first retry, and one seed
// was left with a spurious final 401 (logins=3, 1 ok /
// 3 unauthorized). That contradicted RecordParallel's
// documented contract ("simultaneous expiries cost one
// login... the retry uses the fresh session"). The pin
// now asserts the contract: one shared refresh, both
// seeds end 200. Exchange count is 3 or 4 depending on
// whether the second seed started before the refresh
// (401+retry) or after it (straight 200), so the
// assertions are on invariants, not a fixed count.
func TestRecordParallelRefreshOn401(t *testing.T) {
	login := newRotatingLoginServer(t)
	defer login.server.Close()
	current := map[string]int{"alice": 2, "bob": 1}
	app := expiringAppServer(t, current)
	defer app.Close()
	m := testManager(t, login.server.URL+"/login")
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), m)
	urls := []string{app.URL + "/api/a", app.URL + "/api/b"}
	exchanges, err := c.RecordParallel("alice", urls, 2)
	if err != nil {
		t.Fatalf("RecordParallel: %v", err)
	}
	if len(exchanges) < 3 || len(exchanges) > 4 {
		t.Fatalf("exchanges = %d, want 3 or 4 (401+retry per seed, less any seed started after the refresh)", len(exchanges))
	}
	ok, unauthorized := 0, 0
	lastByURL := map[string]int{}
	prevSeed := -1
	for i, ex := range exchanges {
		seedIdx := -1
		for j, u := range urls {
			if ex.URL == u {
				seedIdx = j
			}
		}
		if seedIdx < prevSeed {
			t.Fatalf("exchange %d URL = %q breaks seed order", i, ex.URL)
		}
		prevSeed = seedIdx
		lastByURL[ex.URL] = ex.Status
		switch ex.Status {
		case http.StatusOK:
			ok++
		case http.StatusUnauthorized:
			unauthorized++
		default:
			t.Fatalf("exchange %d status = %d, want 200 or 401", i, ex.Status)
		}
	}
	if ok != 2 || unauthorized != len(exchanges)-2 {
		t.Fatalf("statuses = %d ok / %d unauthorized, want 2 ok and only initial 401s", ok, unauthorized)
	}
	for _, u := range urls {
		if lastByURL[u] != http.StatusOK {
			t.Fatalf("seed %s final status = %d, want 200", u, lastByURL[u])
		}
	}
	if login.logins["alice"] != 2 {
		t.Fatalf("alice logins = %d, want 2 (initial + one shared refresh)", login.logins["alice"])
	}
}

// TestRecordParallelRefreshFailureAborts: recordOne's
// refresh failure surfaces as the crawl's error.
func TestRecordParallelRefreshFailureAborts(t *testing.T) {
	login := loginServer(t)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer app.Close()
	m := testManager(t, login.URL+"/login")
	login.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), m)
	_, err := c.RecordParallel("alice", []string{app.URL + "/api/a", app.URL + "/api/b"}, 2)
	if err == nil {
		t.Fatal("expected refresh failure, got nil")
	}
	if !strings.Contains(err.Error(), "refresh failed") {
		t.Fatalf("error = %v, want a refresh-failed reason", err)
	}
}

// TestRecordParallelUnknownLabelAndEmpty: the parallel
// entry point rejects an unknown label exactly like
// Record, and an empty seed list returns empty without
// deadlocking the worker pool (workers clamp to len).
func TestRecordParallelUnknownLabelAndEmpty(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	if _, err := c.RecordParallel("carol", []string{app.URL + "/api/a"}, 4); err == nil ||
		!strings.Contains(err.Error(), "no live session") {
		t.Fatalf("unknown label error = %v, want no-live-session", err)
	}
	exchanges, err := c.RecordParallel("alice", nil, 4)
	if err != nil {
		t.Fatalf("RecordParallel empty: %v", err)
	}
	if len(exchanges) != 0 {
		t.Fatalf("empty crawl exchanges = %d, want 0", len(exchanges))
	}
	// More workers than seeds clamps instead of failing.
	exchanges, err = c.RecordParallel("alice", []string{app.URL + "/api/a"}, 16)
	if err != nil {
		t.Fatalf("RecordParallel workers>seeds: %v", err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusOK {
		t.Fatalf("exchanges = %+v, want one 200", exchanges)
	}
}

// TestRecordAllErrorReturnsPartialMap: an out-of-scope
// seed fails every identity; RecordAll returns the
// (empty) recorded map plus the first failure in label
// order rather than discarding the map.
func TestRecordAllErrorReturnsPartialMap(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	recorded, err := c.RecordAll([]string{app.URL + "/api/a", "http://example.com/api/b"})
	if err == nil {
		t.Fatal("expected out-of-scope error, got nil")
	}
	if !strings.Contains(err.Error(), "not in scope") {
		t.Fatalf("error = %v, want scope refusal", err)
	}
	if recorded == nil {
		t.Fatal("recorded map nil on error, want partial map")
	}
	if len(recorded) != 0 {
		t.Fatalf("recorded = %v, want no identity recorded past the abort", recorded)
	}
}
