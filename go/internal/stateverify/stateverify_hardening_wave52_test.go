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
)

// Wave 52: manufactured-proof shapes (same credential,
// padded labels, recorded auth headers), destructive
// snapshot legs, and cleanup honesty on inconclusive
// altered state.

func TestWave52SameCredentialRefused(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	bob.AuthHeaders = map[string]string{"X-Api-Key": alice.AuthHeaders["Authorization"]}
	_, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if err == nil {
		t.Fatal("same credential under another header name accepted; write-as-owner would manufacture CONFIRMED")
	}
	// Bearer-prefix spelling of the same token.
	srv2, marker2, alice2, bob2 := setup(t, true)
	raw := strings.TrimPrefix(alice2.AuthHeaders["Authorization"], "Bearer ")
	bob2.AuthHeaders = map[string]string{"Authorization": raw}
	_, err = Run(context.Background(), Input{
		Engine: engine(), Owner: alice2, As: bob2, Marker: marker2,
		Read:  models.Exchange{Method: "GET", URL: srv2.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv2.URL + "/notes/note-1"},
	})
	if err == nil {
		t.Fatal("bare-token spelling of owner credential accepted")
	}
}

func TestWave52PaddedLabelsRefused(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	for _, pair := range [][2]string{{" alice ", "bob"}, {"alice", "alice\u200b"}, {"alice", "bob\nFAKE"}} {
		owner, as := alice, bob
		owner.Label, as.Label = pair[0], pair[1]
		_, err := Run(context.Background(), Input{
			Engine: engine(), Owner: owner, As: as, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if err == nil {
			t.Fatalf("labels %q/%q accepted", pair[0], pair[1])
		}
	}
}

func TestWave52SnapshotAndRestoreMethodsValidated(t *testing.T) {
	srv, marker, alice, bob := setup(t, false)
	_, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if err == nil {
		t.Fatal("DELETE snapshot leg accepted: owner read would destroy the canary before the write")
	}
	// The canary must still exist: a defended run still
	// finds its pre-state.
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if err != nil || res.Decision.Verdict != oracle.NotConfirmed {
		t.Fatalf("canary did not survive refused snapshot leg: err=%v res=%+v", err, res.Decision)
	}
	restore := models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"}
	_, err = Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write:   models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
		Restore: &restore,
	})
	if err == nil {
		t.Fatal("GET restore accepted: it cannot restore anything")
	}
}

func TestWave52RecordedAuthHeadersRefused(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	_, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read: models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1",
			RequestHeaders: []models.HeaderRecord{
				{Name: "X-Api-Key", Present: true, Value: "owner-key-value"}}},
	})
	if err == nil {
		t.Fatal("recorded auth header on write leg accepted")
	}
}

// alteredLab: bob's PUT alters the note, then owner GETs
// start failing with 500, so the post-state is unreadable
// and the verdict inconclusive — cleanup must not claim
// verified, and a supplied restore must be attempted.
func TestWave52InconclusiveAlteredCleanupHonest(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	body := "secret " + marker
	altered := false
	restored := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if altered && !restored {
				http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"id": "note-1", "body": body})
		case http.MethodPut:
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			body = in["body"]
			if strings.Contains(user, "bob") {
				altered = true
			} else {
				restored = true
			}
			json.NewEncoder(w).Encode(map[string]string{"id": "note-1", "body": body})
		}
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-token"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-token"}}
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
	if res.Decision.Verdict == oracle.Confirmed {
		t.Fatalf("unreadable post-state confirmed: %+v", res.Decision)
	}
	if !res.RestoreAttempted {
		t.Fatalf("restore not attempted on inconclusive altered state: %+v", res)
	}
	if !res.CleanupVerified {
		t.Fatalf("restore verified by final read but cleanup unverified: %s", res.CleanupDetail)
	}
	if errors.Is(err, ErrNotCanaryObject) {
		t.Fatal("unexpected canary refusal")
	}
}
