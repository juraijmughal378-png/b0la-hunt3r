package stateverify

// Adversarial review 2026-12-25 (lane E): method-override
// tunnels against the three-phase bar. The replay engine
// allows known-verb tunnels under the write opt-in and
// sends identity material verbatim, so without a gate here
// the effective verb can differ from the verb the verdict
// binds: an owner snapshot GET tunnelled to DELETE destroys
// the canary before the write under test, an attacker DELETE
// tunnelled to GET manufactures a NOT_CONFIRMED "defended"
// verdict for a function never invoked, and a PUT tunnelled
// to DELETE (or DELETE to PUT) misbinds the finding class
// and the cleanup shape. Every shape must refuse before any
// traffic, mirroring bfla's bound-function rule.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// tunnelLab honours every override spelling: identity
// override headers, _method / method_override in query and
// form body, and JSON "_method" fields. Writes are
// vulnerable (no ownership check) so a tunnel that slips
// through really moves state.
type tunnelLab struct {
	mu     sync.Mutex
	hits   int
	exists bool
	body   string
}

func (l *tunnelLab) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		effective := r.Method
		for _, h := range []string{"X-HTTP-Method-Override", "X-Method-Override", "X-Original-Method", "X-HTTP-Method", "X-Method"} {
			if v := r.Header.Get(h); v != "" {
				effective = strings.ToUpper(v)
			}
		}
		for _, src := range []string{r.URL.RawQuery, string(raw)} {
			for _, pair := range strings.FieldsFunc(src, func(c rune) bool { return c == '&' || c == ';' }) {
				name, value, _ := strings.Cut(pair, "=")
				if name == "_method" || name == "method_override" {
					effective = strings.ToUpper(value)
				}
			}
		}
		var doc map[string]any
		if json.Unmarshal(raw, &doc) == nil {
			if v, ok := doc["_method"].(string); ok {
				effective = strings.ToUpper(v)
			}
			if v, ok := doc["method_override"].(string); ok {
				effective = strings.ToUpper(v)
			}
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.hits++
		switch effective {
		case http.MethodGet:
			if !l.exists {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"error":"not found"}`)
				return
			}
			raw, _ := json.Marshal(map[string]string{"id": "note-1", "body": l.body})
			_, _ = w.Write(raw)
		case http.MethodPut, http.MethodPatch, http.MethodPost:
			l.exists = true
			l.body = "pwned"
			if v, ok := doc["body"].(string); ok {
				l.body = v
			}
			raw, _ := json.Marshal(map[string]string{"id": "note-1", "body": l.body})
			_, _ = w.Write(raw)
		case http.MethodDelete:
			l.exists = false
			w.WriteHeader(http.StatusNoContent)
		}
	})
}

func tunnelSetup(t *testing.T) (*tunnelLab, *httptest.Server, string, models.Identity, models.Identity) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	l := &tunnelLab{exists: true, body: "secret " + marker}
	srv := httptest.NewServer(l.handler())
	t.Cleanup(srv.Close)
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "lab-alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "lab-bob"}}
	return l, srv, marker, alice, bob
}

func (l *tunnelLab) state() (hits int, exists bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hits, l.exists
}

func TestReview20261225IdentityOverrideRefusedBeforeTraffic(t *testing.T) {
	for name, mutate := range map[string]func(*models.Identity, *models.Identity){
		// Owner snapshot GET tunnelled to DELETE would
		// destroy the canary in phase 1.
		"owner override": func(alice, _ *models.Identity) {
			alice.AuthHeaders["X-HTTP-Method-Override"] = "DELETE"
		},
		// Attacker DELETE tunnelled to GET would judge
		// NOT_CONFIRMED for a delete never invoked.
		"attacker override": func(_, bob *models.Identity) {
			bob.AuthHeaders["x-method-override"] = "GET"
		},
		"attacker underscore spelling": func(_, bob *models.Identity) {
			bob.AuthHeaders["X_HTTP_METHOD_OVERRIDE"] = "GET"
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, srv, marker, alice, bob := tunnelSetup(t)
			mutate(&alice, &bob)
			_, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
				Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
			})
			if err == nil {
				t.Fatal("identity method-override accepted")
			}
			if hits, exists := l.state(); hits != 0 || !exists {
				t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
			}
		})
	}
}

func TestReview20261225WriteTunnelMismatchRefusedBeforeTraffic(t *testing.T) {
	for name, write := range map[string]models.Exchange{
		"delete form-tunnelled to put":   {Method: "DELETE", RequestBody: "_method=PUT"},
		"put json-tunnelled to delete":   {Method: "PUT", RequestBody: `{"_method":"DELETE"}`},
		"put form method_override":       {Method: "PUT", RequestBody: "method_override=DELETE"},
		"post json method_override":      {Method: "POST", RequestBody: `{"method_override":"DELETE"}`},
		"delete bracketed tunnel to get": {Method: "DELETE", RequestBody: "_method[]=GET"},
	} {
		t.Run(name, func(t *testing.T) {
			l, srv, marker, alice, bob := tunnelSetup(t)
			write.URL = srv.URL + "/notes/note-1"
			_, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
				Write: write,
			})
			if err == nil {
				t.Fatal("write tunnel mismatch accepted")
			}
			if hits, exists := l.state(); hits != 0 || !exists {
				t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
			}
		})
	}
}

func TestReview20261225RestoreTunnelAndSnapshotMethodOverrideRefused(t *testing.T) {
	t.Run("restore tunnelled to delete", func(t *testing.T) {
		l, srv, marker, alice, bob := tunnelSetup(t)
		restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1",
			RequestBody: `{"_method":"DELETE","body":"secret ` + marker + `"}`}
		_, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write:   models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
			Restore: &restore,
		})
		if err == nil {
			t.Fatal("restore tunnel mismatch accepted")
		}
		if hits, exists := l.state(); hits != 0 || !exists {
			t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
		}
	})
	t.Run("snapshot method_override query", func(t *testing.T) {
		l, srv, marker, alice, bob := tunnelSetup(t)
		_, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1?method_override=DELETE"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1?method_override=DELETE"},
		})
		if err == nil {
			t.Fatal("snapshot method_override tunnel accepted")
		}
		if hits, exists := l.state(); hits != 0 || !exists {
			t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
		}
	})
	t.Run("recorded write override header", func(t *testing.T) {
		l, srv, marker, alice, bob := tunnelSetup(t)
		_, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read: models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1",
				RequestHeaders: []models.HeaderRecord{{Name: "X-Original-Method", Present: true, Value: "GET"}}},
		})
		if err == nil {
			t.Fatal("recorded write override header accepted")
		}
		if hits, _ := l.state(); hits != 0 {
			t.Fatalf("traffic sent: hits=%d", hits)
		}
	})
}

// A tunnel naming the recorded verb itself invokes the
// bound function and stays allowed (narrow fix).
func TestReview20261225SameVerbTunnelStillJudged(t *testing.T) {
	_, srv, marker, alice, bob := tunnelSetup(t)
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1",
		RequestBody: `{"body":"secret ` + marker + `"}`}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write:   models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"_method":"PUT","body":"pwned"}`},
		Restore: &restore,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || res.Decision.Class != oracle.ClassObjectWrite {
		t.Fatalf("decision = %+v", res.Decision)
	}
	if !res.CleanupVerified {
		t.Fatalf("cleanup: %s", res.CleanupDetail)
	}
}

func TestReview20261225MarkerlessIdentityOverrideRefused(t *testing.T) {
	l, srv, _, alice, bob := tunnelSetup(t)
	bob.AuthHeaders["X-HTTP-Method-Override"] = "GET"
	_, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine(), Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		WriteURL:     srv.URL + "/notes/note-1",
		ObjectToken:  `{"id":"note-1"}`,
		ControlToken: `"body"`,
	})
	if err == nil {
		t.Fatal("markerless identity method-override accepted")
	}
	if hits, exists := l.state(); hits != 0 || !exists {
		t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
	}
}
