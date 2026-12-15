package stateverify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// lab is a tiny notes API. vulnerable=true means write
// endpoints skip the ownership check (classic BOLA).
type lab struct {
	mu         sync.Mutex
	notes      map[string]map[string]string // id -> {owner, body}
	vulnerable bool
}

func (l *lab) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		id := strings.TrimPrefix(r.URL.Path, "/notes/")
		l.mu.Lock()
		defer l.mu.Unlock()
		note, ok := l.notes[id]
		switch r.Method {
		case http.MethodGet:
			if !ok || (note["owner"] != user && !l.vulnerable) {
				http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"id": id, "body": note["body"]})
		case http.MethodDelete:
			if !ok || (note["owner"] != user && !l.vulnerable) {
				http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
				return
			}
			delete(l.notes, id)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPut:
			if note == nil {
				note = map[string]string{"owner": user}
				l.notes[id] = note
			} else if note["owner"] != user && !l.vulnerable {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			note["body"] = body["body"]
			json.NewEncoder(w).Encode(map[string]string{"id": id, "body": note["body"]})
		}
	})
}

func setup(t *testing.T, vulnerable bool) (*httptest.Server, string, models.Identity, models.Identity) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{vulnerable: vulnerable, notes: map[string]map[string]string{
		"note-1": {"owner": "alice", "body": "secret " + marker},
	}}
	srv := httptest.NewServer(l.handler())
	t.Cleanup(srv.Close)
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	return srv, marker, alice, bob
}

func engine() *replay.Engine {
	return replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})
}

func TestVulnerableDeleteConfirmed(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || res.Decision.Class != oracle.ClassObjectDelete {
		t.Fatalf("got %+v", res.Decision)
	}
	if !res.CleanupVerified {
		t.Fatalf("cleanup: %s", res.CleanupDetail)
	}
}

func TestDefendedDeleteNotConfirmed(t *testing.T) {
	srv, marker, alice, bob := setup(t, false)
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed {
		t.Fatalf("got %+v", res.Decision)
	}
}

func TestVulnerablePutAlteredAndRestored(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1",
		RequestBody: `{"body":"secret ` + marker + `"}`}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write:   models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
		Restore: &restore,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || res.Decision.Class != oracle.ClassObjectWrite {
		t.Fatalf("got %+v", res.Decision)
	}
	if !res.RestoreAttempted || !res.CleanupVerified {
		t.Fatalf("restore/cleanup: %+v %s", res.RestoreAttempted, res.CleanupDetail)
	}
}

func TestRefusesWithoutOptInAndNonCanary(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	_, err := Run(context.Background(), Input{
		Engine: replay.NewEngine(replay.Options{MinInterval: -1}),
		Owner:  alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if !errors.Is(err, ErrWritesNotAllowed) {
		t.Fatalf("opt-in: %v", err)
	}
	other, _ := canary.Mint()
	_, err = Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: other,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if !errors.Is(err, ErrNotCanaryObject) {
		t.Fatalf("non-canary: %v", err)
	}
}
