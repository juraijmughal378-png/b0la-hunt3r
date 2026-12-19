package crawl

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Coverage hardening (2026-12-12 extra): a failed session
// refresh mid-crawl aborts with a named error instead of
// silently continuing on a dead session.
func TestRecordRefreshRejectedAborts(t *testing.T) {
	var logins atomic.Int32
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if logins.Add(1) > 2 { // initial alice+bob logins pass; refresh fails
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad credentials"}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), "bob") {
			_, _ = w.Write([]byte(`{"token": "jwt-bob-1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"token": "jwt-alice-1"}`))
	}))
	defer login.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"expired"}`))
	}))
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	_, err := c.Record("alice", []string{app.URL + "/api/things"})
	if err == nil || !strings.Contains(err.Error(), "refresh failed") {
		t.Fatalf("err = %v, want refresh-failed abort", err)
	}
}

// A transport failure in parallel mode aborts the crawl
// and stops feeding new jobs (done-channel branch).
func TestRecordParallelUnreachableAborts(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	urls := []string{"http://127.0.0.1:1/unreachable"}
	for i := 0; i < 50; i++ {
		urls = append(urls, fmt.Sprintf("%s/api/things/%d", app.URL, i))
	}
	_, err := c.RecordParallel("alice", urls, 4)
	if err == nil {
		t.Fatal("expected abort error, got nil")
	}
}
