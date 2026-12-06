package crawl

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/session"
)

// loginServer answers a POST with a token for the label named in
// the email (alice@ / bob@), so one server can serve both flows.
func loginServer(t testing.TB) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var creds map[string]string
		_ = json.Unmarshal(raw, &creds)
		label := strings.TrimSuffix(strings.SplitN(creds["email"], "@", 2)[0], "@lab.local")
		if creds["password"] != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad credentials"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token": "jwt-%s-1"}`, label)
	}))
}

// appServer answers GETs with a body naming the caller: it reads
// the Authorization header and echoes the token's label back.
func appServer(t testing.TB) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		label := strings.TrimPrefix(strings.TrimSuffix(auth, "-1"), "Bearer jwt-")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path": %q, "seen_as": %q}`, r.URL.Path, label)
	}))
}

func testManager(t testing.TB, loginURL string) *session.SessionManager {
	t.Helper()
	m := session.NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	for _, label := range []string{"alice", "bob"} {
		flow := session.LoginFlow{
			Label:         label,
			LoginURL:      loginURL,
			TokenJSONPath: "token",
			HeaderName:    "Authorization",
			BearerPrefix:  true,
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

func TestRecordVisitsAsEachIdentity(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{app.URL + "/api/things", app.URL + "/api/things/1"}
	recorded, err := c.RecordAll(urls)
	if err != nil {
		t.Fatalf("RecordAll: %v", err)
	}
	if len(recorded) != 2 {
		t.Fatalf("recorded identities = %d, want 2", len(recorded))
	}
	for _, label := range []string{"alice", "bob"} {
		exchanges := recorded[label]
		if len(exchanges) != 2 {
			t.Fatalf("%s exchanges = %d, want 2", label, len(exchanges))
		}
		for _, ex := range exchanges {
			if ex.IdentityLabel != label {
				t.Fatalf("exchange label = %q, want %q", ex.IdentityLabel, label)
			}
			if !strings.Contains(ex.ResponseBody, `"seen_as": "`+label+`"`) {
				t.Fatalf("%s response does not show its own label: %s", label, ex.ResponseBody)
			}
		}
	}
	// The two identities' recordings differ only in the label: the
	// same URLs were visited as each.
	if recorded["alice"][0].URL != recorded["bob"][0].URL {
		t.Fatalf("alice URL %q != bob URL %q", recorded["alice"][0].URL, recorded["bob"][0].URL)
	}
}

func TestRecordUnknownLabel(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	_, err := c.Record("carol", []string{"http://127.0.0.1/"})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "no live session") {
		t.Fatalf("error = %v, want a no-live-session reason", err)
	}
}

func TestRecordOutOfScopeAborts(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	// The first URL is fine, the second is out of scope: the crawl
	// aborts and returns nothing for this identity.
	_, err := c.Record("alice", []string{app.URL + "/api/things", "http://example.com/api/things"})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "not in scope") {
		t.Fatalf("error = %v, want a scope refusal", err)
	}
}

// rotatingLoginServer issues a fresh token on every login: the
// first login for a label returns "jwt-<label>-1", the second
// "jwt-<label>-2", and so on. It counts logins per label.
type rotatingLoginServer struct {
	server *httptest.Server
	logins map[string]int
}

func newRotatingLoginServer(t *testing.T) *rotatingLoginServer {
	t.Helper()
	srv := &rotatingLoginServer{logins: make(map[string]int)}
	srv.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var creds map[string]string
		_ = json.Unmarshal(raw, &creds)
		label := strings.SplitN(creds["email"], "@", 2)[0]
		if creds["password"] != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad credentials"}`))
			return
		}
		srv.logins[label]++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token": "jwt-%s-%d"}`, label, srv.logins[label])
	}))
	return srv
}

// expiringAppServer accepts only the CURRENT token per label: the
// token number the test says is current. An older token gets a 401,
// which is how an expired session behaves.
func expiringAppServer(t *testing.T, current map[string]int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Authorization: "Bearer jwt-<label>-<n>".
		parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer jwt-"), "-")
		label, n := "", 0
		if len(parts) == 2 {
			label = parts[0]
			fmt.Sscanf(parts[1], "%d", &n)
		}
		w.Header().Set("Content-Type", "application/json")
		if current[label] != n {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"token expired"}`))
			return
		}
		fmt.Fprintf(w, `{"path": %q, "seen_as": %q}`, r.URL.Path, label)
	}))
}

func TestRecordRefreshesOnceOn401(t *testing.T) {
	login := newRotatingLoginServer(t)
	defer login.server.Close()
	// The app accepts the token number the login server last
	// issued for each label; the crawl starts with token 1, which
	// the test then expires by logging in again out of band.
	current := map[string]int{"alice": 1, "bob": 1}
	app := expiringAppServer(t, current)
	defer app.Close()
	m := session.NewSessionManager(nil, scope.NewScope("127.0.0.1"))
	for _, label := range []string{"alice", "bob"} {
		flow := session.LoginFlow{
			Label:         label,
			LoginURL:      login.server.URL + "/login",
			TokenJSONPath: "token",
			HeaderName:    "Authorization",
			BearerPrefix:  true,
		}
		if err := m.Add(flow, session.Credentials{Email: label + "@lab.local", Password: "secret"}); err != nil {
			t.Fatalf("Add %s: %v", label, err)
		}
	}
	if err := m.LoginAll(); err != nil {
		t.Fatalf("LoginAll: %v", err)
	}
	// Expire alice's token out of band: the next login issues
	// token 2, so the app now only accepts token 2 for alice.
	current["alice"] = 2
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), m)
	exchanges, err := c.Record("alice", []string{app.URL + "/api/things", app.URL + "/api/other"})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	// First URL: 401 with the stale token, refresh (login 2),
	// retry 200. Second URL: 200 straight away.
	if len(exchanges) != 3 {
		t.Fatalf("exchanges = %d, want 3 (401 + retry + second URL)", len(exchanges))
	}
	if exchanges[0].Status != http.StatusUnauthorized || exchanges[1].Status != http.StatusOK || exchanges[2].Status != http.StatusOK {
		t.Fatalf("statuses = %d, %d, %d, want 401, 200, 200", exchanges[0].Status, exchanges[1].Status, exchanges[2].Status)
	}
	if !strings.Contains(exchanges[1].ResponseBody, `"seen_as": "alice"`) {
		t.Fatalf("retry response does not show alice: %s", exchanges[1].ResponseBody)
	}
	if login.logins["alice"] != 2 {
		t.Fatalf("alice logins = %d, want 2 (initial + exactly one refresh)", login.logins["alice"])
	}
	if login.logins["bob"] != 1 {
		t.Fatalf("bob logins = %d, want 1 (untouched)", login.logins["bob"])
	}
}

func TestRecordAllRunsIdentitiesConcurrently(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	// Each request takes 200ms. Sequentially, 2 identities x 2 URLs
	// would take 800ms; concurrently it takes ~400ms. The bound
	// (650ms) leaves generous headroom for a loaded machine while
	// still catching a sequential implementation.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path": %q}`, r.URL.Path)
	}))
	defer slow.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{slow.URL + "/api/a", slow.URL + "/api/b"}
	start := time.Now()
	recorded, err := c.RecordAll(urls)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RecordAll: %v", err)
	}
	if len(recorded) != 2 || len(recorded["alice"]) != 2 || len(recorded["bob"]) != 2 {
		t.Fatalf("recorded = %v, want 2 exchanges per identity", recorded)
	}
	if elapsed >= 650*time.Millisecond {
		t.Fatalf("RecordAll took %v, want under 650ms (identities must run concurrently)", elapsed)
	}
}

func TestRecordNon2xxIsRecorded(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no such thing"}`))
	}))
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	exchanges, err := c.Record("alice", []string{app.URL + "/api/nope"})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusNotFound {
		t.Fatalf("exchanges = %+v, want one 404", exchanges)
	}
}

func TestRecordParallelReturnsSeedOrder(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{}
	for i := 0; i < 8; i++ {
		urls = append(urls, app.URL+"/api/things/"+strconv.Itoa(i))
	}
	exchanges, err := c.RecordParallel("alice", urls, 4)
	if err != nil {
		t.Fatalf("RecordParallel: %v", err)
	}
	if len(exchanges) != len(urls) {
		t.Fatalf("exchanges = %d, want %d", len(exchanges), len(urls))
	}
	// Parallel execution must not reorder the recording: the
	// ownership map consumes exchanges in seed order.
	for i, ex := range exchanges {
		if ex.URL != urls[i] {
			t.Fatalf("exchange %d URL = %q, want %q (seed order lost)", i, ex.URL, urls[i])
		}
		if ex.IdentityLabel != "alice" {
			t.Fatalf("exchange %d label = %q, want alice", i, ex.IdentityLabel)
		}
	}
}

// TestRecordParallelIsFaster proves the workers actually overlap:
// with a 100ms-per-request server, 8 URLs take ~800ms sequential
// and ~200ms with 4 workers. The 550ms bound leaves headroom for
// a loaded machine while still catching a sequential implementation.
func TestRecordParallelIsFaster(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path": %q}`, r.URL.Path)
	}))
	defer slow.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{}
	for i := 0; i < 8; i++ {
		urls = append(urls, slow.URL+"/api/things/"+strconv.Itoa(i))
	}
	start := time.Now()
	exchanges, err := c.RecordParallel("alice", urls, 4)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RecordParallel: %v", err)
	}
	if len(exchanges) != len(urls) {
		t.Fatalf("exchanges = %d, want %d", len(exchanges), len(urls))
	}
	if elapsed >= 550*time.Millisecond {
		t.Fatalf("RecordParallel took %v, want under 550ms (workers must overlap)", elapsed)
	}
}

func TestRecordParallelOneWorkerIsSequential(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{app.URL + "/api/a", app.URL + "/api/b"}
	seq, err := c.Record("alice", urls)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	par, err := c.RecordParallel("alice", urls, 1)
	if err != nil {
		t.Fatalf("RecordParallel(1): %v", err)
	}
	if len(par) != len(seq) {
		t.Fatalf("parallel(1) = %d exchanges, sequential = %d", len(par), len(seq))
	}
	for i := range seq {
		if par[i].URL != seq[i].URL || par[i].ResponseBody != seq[i].ResponseBody {
			t.Fatalf("exchange %d differs: parallel %+v vs sequential %+v", i, par[i], seq[i])
		}
	}
}

func TestRecordParallelOutOfScopeAborts(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{app.URL + "/api/a", "http://example.com/api/b", app.URL + "/api/c"}
	if _, err := c.RecordParallel("alice", urls, 3); err == nil {
		t.Fatal("expected an out-of-scope error, got nil")
	}
}

// BenchmarkRecordAll times a full two-identity recording of 10 seed
// URLs against a loopback app server: the hot path of `record`,
// and the number the speed requirement is measured against.
func BenchmarkRecordAll(b *testing.B) {
	login := loginServer(b)
	defer login.Close()
	app := appServer(b)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(b, login.URL+"/login"))
	urls := []string{}
	for i := 0; i < 10; i++ {
		urls = append(urls, app.URL+"/api/things/"+strconv.Itoa(i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.RecordAll(urls); err != nil {
			b.Fatalf("RecordAll: %v", err)
		}
	}
}

// BenchmarkRecordParallel measures the same 10-URL recording with
// 4 workers per identity: the gain the parallel crawl buys over
// BenchmarkRecordAll on the same machine.
func BenchmarkRecordParallel(b *testing.B) {
	login := loginServer(b)
	defer login.Close()
	app := appServer(b)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(b, login.URL+"/login"))
	urls := []string{}
	for i := 0; i < 10; i++ {
		urls = append(urls, app.URL+"/api/things/"+strconv.Itoa(i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.RecordAllParallel(urls, 4); err != nil {
			b.Fatalf("RecordAllParallel: %v", err)
		}
	}
}
