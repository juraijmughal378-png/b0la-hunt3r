package crawl

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Record's transport-error
// path and recordOne's retry-transport-error path
// (a 401 followed by a server that hangs up). The
// worker's result-send `case <-done` stays
// uncovered by design: the results channel is
// buffered to the full job count, so a send can
// never block and that branch cannot fire.
func TestRecordTransportErrorAborts(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := appServer(t)
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	// Loopback is in scope, but nothing listens on
	// port 1: connection refused.
	if _, err := c.Record("alice", []string{"http://127.0.0.1:1/api/x"}); err == nil {
		t.Fatal("expected a transport error, got nil")
	}
}

func TestRecordParallelRetryTransportError(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	var calls atomic.Int32
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"expired"}`))
			return
		}
		// Second request: hang up without a response,
		// so the retry dies on a transport error.
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijacker unavailable")
			return
		}
		conn, _, _ := hj.Hijack()
		_ = conn.Close()
	}))
	defer flaky.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	_, err := c.RecordParallel("alice", []string{flaky.URL + "/api/x"}, 2)
	if err == nil {
		t.Fatal("expected a retry transport error, got nil")
	}
	if !strings.Contains(err.Error(), "alice") {
		t.Fatalf("error must name the identity: %v", err)
	}
}
