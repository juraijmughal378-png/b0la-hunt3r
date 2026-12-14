package replay

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// labServer simulates a notes API: alice owns note-1
// (canary inside). /vuln/notes/1 leaks it to any
// authenticated user; /safe/notes/1 enforces ownership.
func labServer(t *testing.T, marker string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	note := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" && len(r.Cookies()) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"note-1","owner":"alice","body":"secret %s"}`, marker)
	}
	mux.HandleFunc("/vuln/notes/1", note)
	mux.HandleFunc("/safe/notes/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer alice-token" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		note(w, r)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/elsewhere", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

var (
	alice = models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-token"}}
	bob   = models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-token"},
		Cookies: map[string]string{"session": "bob-session"}}
)

func fastEngine() *Engine {
	return NewEngine(Options{MinInterval: -1})
}

func TestReplayAuthSwapAndCapture(t *testing.T) {
	marker, _ := canary.Mint()
	srv := labServer(t, marker)
	recorded := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/vuln/notes/1", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "authorization", Present: true}, // value never recorded
			{Name: "content-type", Present: true, Value: "application/json"},
		},
	}
	res, err := fastEngine().Replay(context.Background(), recorded, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exchange.Status != 200 || !strings.Contains(res.Exchange.ResponseBody, marker) {
		t.Fatalf("expected leaked note, got %d %q", res.Exchange.Status, res.Exchange.ResponseBody)
	}
	if res.OwnerLabel != "alice" || res.AccessedAs != "bob" || res.Exchange.IdentityLabel != "bob" {
		t.Fatalf("labels wrong: %+v", res)
	}
	// Trace must redact auth and mask the raw marker.
	if res.Trace.RequestHeaders["Authorization"] != "<redacted>" {
		t.Fatalf("auth not redacted in trace: %v", res.Trace.RequestHeaders)
	}
	if strings.Contains(res.Trace.ResponseBody, marker) ||
		!strings.Contains(res.Trace.ResponseBody, "canary-sha256:"+canary.Hash(marker)) {
		t.Fatalf("marker not masked in trace: %q", res.Trace.ResponseBody)
	}
}

func TestReplayRefusalsBeforeTraffic(t *testing.T) {
	srv := labServer(t, "x")
	e := fastEngine()
	// Same identity.
	if _, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "bob", Method: "GET", URL: srv.URL + "/vuln/notes/1"}, bob); err == nil {
		t.Fatal("same-identity replay must be refused")
	}
	// Out of scope.
	if _, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: "http://example.com/notes/1"}, bob); err == nil {
		t.Fatal("out-of-scope replay must be refused")
	}
	// State-changing without opt-in.
	if _, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "DELETE", URL: srv.URL + "/vuln/notes/1"}, bob); err == nil {
		t.Fatal("DELETE replay must be refused by default")
	}
	// Missing label.
	if _, err := e.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/vuln/notes/1"},
		models.Identity{}); err == nil {
		t.Fatal("unlabelled identity must be refused")
	}
	// Explicit allowlist scope admits the lab host only.
	host := strings.TrimPrefix(srv.URL, "http://")
	e2 := NewEngine(Options{MinInterval: -1, Scope: scope.NewScope(strings.Split(host, ":")[0])})
	if _, err := e2.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/safe/notes/1"}, bob); err != nil {
		t.Fatalf("allowlisted lab replay failed: %v", err)
	}
}

func TestReplayRedirectNotFollowed(t *testing.T) {
	srv := labServer(t, "x")
	res, err := fastEngine().Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/redirect"}, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exchange.Status != http.StatusFound {
		t.Fatalf("redirect was followed or lost: status %d", res.Exchange.Status)
	}
}

func TestReplayRateLimitAndTransportError(t *testing.T) {
	srv := labServer(t, "x")
	var slept []time.Duration
	now := time.Unix(1000, 0)
	e := NewEngine(Options{
		MinInterval: 250 * time.Millisecond,
		Now:         func() time.Time { return now },
		Sleep:       func(d time.Duration) { slept = append(slept, d); now = now.Add(d) },
	})
	rec := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/safe/notes/1"}
	if _, err := e.Replay(context.Background(), rec, bob); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Replay(context.Background(), rec, bob); err != nil {
		t.Fatal(err)
	}
	if len(slept) != 1 || slept[0] != 250*time.Millisecond {
		t.Fatalf("rate limit sleeps = %v", slept)
	}
	// Transport error is captured, not returned as error.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	res, err := fastEngine().Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET", URL: deadURL + "/x"}, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.TransportErr == "" || res.Exchange.Status != 0 {
		t.Fatalf("transport error not captured: %+v", res)
	}
}

func TestNonDestructive(t *testing.T) {
	for _, m := range []string{"GET", "head", "OPTIONS"} {
		if !NonDestructive(m) {
			t.Errorf("%s should be non-destructive", m)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", ""} {
		if NonDestructive(m) {
			t.Errorf("%s should not be non-destructive", m)
		}
	}
}
