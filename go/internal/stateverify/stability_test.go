package stateverify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// An object mutated by background workers between owner
// reads must never produce a write verdict: no write is
// sent and the result is INCONCLUSIVE.
func TestRunUnstablePreStateSendsNoWrite(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var gets, writes atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/notes/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			n := gets.Add(1)
			fmt.Fprintf(w, `{"id":"1","body":%q,"counter":%d}`, marker, n)
			return
		}
		writes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	engine := replay.NewEngine(replay.Options{
		Scope: scope.DefaultScope(), AllowStateChanging: true,
		MinInterval: -time.Second,
	})
	res, err := Run(context.Background(), Input{
		Engine: engine,
		Owner:  models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer a"}},
		As:     models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer b"}},
		Marker: marker,
		Read:   models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1"},
		Write:  models.Exchange{IdentityLabel: "alice", Method: "DELETE", URL: srv.URL + "/notes/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("verdict=%s, want INCONCLUSIVE (%s)", res.Decision.Verdict, res.Decision.Reason)
	}
	if writes.Load() != 0 {
		t.Fatalf("write sent despite unstable pre-state: %d", writes.Load())
	}
	if !res.CleanupVerified {
		t.Fatal("cleanup should verify: nothing was touched")
	}
}
