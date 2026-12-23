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

// hardeningLab is a counting notes API with one object.
// Writes are vulnerable (no ownership check) so refusal
// tests prove Run itself refused, not the server.
// rejectOwnerPut simulates a restore the server refuses.
type hardeningLab struct {
	mu             sync.Mutex
	exists         bool
	body           string
	rejectOwnerPut bool
	counts         map[string]int
}

func (l *hardeningLab) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.counts == nil {
			l.counts = map[string]int{}
		}
		l.counts[r.Method]++
		switch r.Method {
		case http.MethodGet:
			if !l.exists {
				http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"id": "note-1", "body": l.body})
		case http.MethodPut:
			if l.rejectOwnerPut && user == "alice" {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			l.exists = true
			l.body = body["body"]
			json.NewEncoder(w).Encode(map[string]string{"id": "note-1", "body": l.body})
		case http.MethodDelete:
			l.exists = false
			l.body = ""
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, `{"error":"method"}`, http.StatusMethodNotAllowed)
		}
	})
}

func (l *hardeningLab) count(method string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.counts[method]
}

func (l *hardeningLab) total() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, c := range l.counts {
		n += c
	}
	return n
}

func hardeningSetup(t *testing.T, l *hardeningLab) (*httptest.Server, string, models.Identity, models.Identity) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(l.handler())
	t.Cleanup(srv.Close)
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	return srv, marker, alice, bob
}

// Every refusal below must happen before any traffic:
// the counting lab must see zero requests.
func TestHardeningRefusalsBeforeAnyTraffic(t *testing.T) {
	t.Run("no allow-writes opt-in", func(t *testing.T) {
		l := &hardeningLab{exists: true}
		srv, marker, alice, bob := hardeningSetup(t, l)
		l.body = "secret " + marker
		_, err := Run(context.Background(), Input{
			Engine: replay.NewEngine(replay.Options{MinInterval: -1}), // AllowStateChanging off
			Owner:  alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if !errors.Is(err, ErrWritesNotAllowed) {
			t.Fatalf("got err %v, want ErrWritesNotAllowed", err)
		}
		if l.total() != 0 {
			t.Fatalf("refusal sent traffic: counts %v", l.counts)
		}
	})

	t.Run("nil engine", func(t *testing.T) {
		l := &hardeningLab{exists: true}
		srv, marker, alice, bob := hardeningSetup(t, l)
		l.body = "secret " + marker
		_, err := Run(context.Background(), Input{
			Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if err == nil || !strings.Contains(err.Error(), "engine is required") {
			t.Fatalf("got err %v, want engine-required refusal", err)
		}
		if l.total() != 0 {
			t.Fatalf("refusal sent traffic: counts %v", l.counts)
		}
	})

	for _, tc := range []struct {
		name   string
		marker string
	}{
		{"empty marker", ""},
		{"plain text marker", "not-a-marker"},
		{"prefix only", canary.MarkerPrefix},
		{"short hex", canary.MarkerPrefix + "abcd1234"},
		{"31 hex chars", canary.MarkerPrefix + strings.Repeat("a", 31)},
		{"33 hex chars", canary.MarkerPrefix + strings.Repeat("a", 33)},
		{"uppercase hex", canary.MarkerPrefix + strings.Repeat("A", 32)},
		{"non-hex chars", canary.MarkerPrefix + strings.Repeat("g", 32)},
		{"marker with trailing text", canary.MarkerPrefix + strings.Repeat("a", 32) + " extra"},
	} {
		t.Run("bad marker: "+tc.name, func(t *testing.T) {
			l := &hardeningLab{exists: true, body: "secret"}
			srv, _, alice, bob := hardeningSetup(t, l)
			_, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: tc.marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
				Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
			})
			if !errors.Is(err, ErrNotCanaryObject) {
				t.Fatalf("got err %v, want ErrNotCanaryObject", err)
			}
			if l.total() != 0 {
				t.Fatalf("refusal sent traffic: counts %v", l.counts)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		owner string
		as    string
	}{
		{"same identity", "alice", "alice"},
		{"empty owner", "", "bob"},
		{"empty accessed-as", "alice", ""},
		{"both empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &hardeningLab{exists: true}
			srv, marker, alice, bob := hardeningSetup(t, l)
			l.body = "secret " + marker
			alice.Label, bob.Label = tc.owner, tc.as
			_, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
				Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
			})
			if err == nil || !strings.Contains(err.Error(), "distinct named identities") {
				t.Fatalf("got err %v, want distinct-identities refusal", err)
			}
			if l.total() != 0 {
				t.Fatalf("refusal sent traffic: counts %v", l.counts)
			}
		})
	}

	for _, method := range []string{"GET", "get", " Get ", "HEAD", "OPTIONS", ""} {
		t.Run("write method "+strings.TrimSpace(method), func(t *testing.T) {
			l := &hardeningLab{exists: true}
			srv, marker, alice, bob := hardeningSetup(t, l)
			l.body = "secret " + marker
			_, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
				Write: models.Exchange{Method: method, URL: srv.URL + "/notes/note-1"},
			})
			if err == nil || !strings.Contains(err.Error(), "not a state-changing method") {
				t.Fatalf("method %q: got err %v, want state-changing refusal", method, err)
			}
			if l.total() != 0 {
				t.Fatalf("method %q: refusal sent traffic: counts %v", method, l.counts)
			}
		})
	}
}

// If the owner's pre-state does not prove the target is
// the canary object, the write must never be sent — real
// data is never a write target.
func TestHardeningNonCanaryPreStateRefusedBeforeWrite(t *testing.T) {
	t.Run("object exists without the marker", func(t *testing.T) {
		l := &hardeningLab{exists: true, body: "ordinary user note, no canary"}
		srv, marker, alice, bob := hardeningSetup(t, l)
		_, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if !errors.Is(err, ErrNotCanaryObject) {
			t.Fatalf("got err %v, want ErrNotCanaryObject", err)
		}
		if l.count(http.MethodGet) != 1 || l.count(http.MethodDelete) != 0 || l.total() != 1 {
			t.Fatalf("write must not be sent: counts %v", l.counts)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if !l.exists || l.body != "ordinary user note, no canary" {
			t.Fatalf("object touched despite refusal: exists=%v body=%q", l.exists, l.body)
		}
	})

	t.Run("object carries a different canary", func(t *testing.T) {
		other, err := canary.Mint()
		if err != nil {
			t.Fatal(err)
		}
		l := &hardeningLab{exists: true, body: "secret " + other}
		srv, marker, alice, bob := hardeningSetup(t, l)
		_, err = Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
		})
		if !errors.Is(err, ErrNotCanaryObject) {
			t.Fatalf("got err %v, want ErrNotCanaryObject", err)
		}
		if l.count(http.MethodPut) != 0 || l.total() != 1 {
			t.Fatalf("write must not be sent: counts %v", l.counts)
		}
	})

	t.Run("object missing in pre-state", func(t *testing.T) {
		l := &hardeningLab{exists: false}
		srv, marker, alice, bob := hardeningSetup(t, l)
		_, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if !errors.Is(err, ErrNotCanaryObject) {
			t.Fatalf("got err %v, want ErrNotCanaryObject", err)
		}
		if l.count(http.MethodDelete) != 0 || l.total() != 1 {
			t.Fatalf("write must not be sent: counts %v", l.counts)
		}
	})
}

// A restore that runs but does not bring the marker back
// is a cleanup failure: reported prominently in the
// result, never silently dropped, and Run still returns
// the confirmed decision (err stays nil).
func TestHardeningCleanupFailureRestoreDoesNotBringMarkerBack(t *testing.T) {
	t.Run("restore writes a body without the marker", func(t *testing.T) {
		l := &hardeningLab{exists: true}
		srv, marker, alice, bob := hardeningSetup(t, l)
		l.body = "secret " + marker
		restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1",
			RequestBody: `{"body":"restored, but the marker is gone"}`}
		res, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write:   models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
			Restore: &restore,
		})
		if err != nil {
			t.Fatalf("cleanup failure is reported in the result, not as err: %v", err)
		}
		if res.Decision.Verdict != oracle.Confirmed || res.Decision.Class != oracle.ClassObjectWrite {
			t.Fatalf("decision: got %+v, want CONFIRMED object_write", res.Decision)
		}
		if !res.RestoreAttempted || res.Restore == nil {
			t.Fatalf("restore must have been attempted: attempted=%v restore=%v", res.RestoreAttempted, res.Restore)
		}
		if res.CleanupVerified {
			t.Fatalf("cleanup must not verify when the marker is still gone: %s", res.CleanupDetail)
		}
		if !strings.Contains(res.CleanupDetail, "CLEANUP FAILED") ||
			!strings.Contains(res.CleanupDetail, "markerPresent=false") ||
			!strings.Contains(res.CleanupDetail, "manual cleanup required") {
			t.Fatalf("cleanup detail must shout: %q", res.CleanupDetail)
		}
		if strings.Contains(res.CleanupDetail, marker) {
			t.Fatal("raw marker leaked into cleanup detail")
		}
		// pre + stability + post + two agreeing final
		// verification reads, write + restore puts.
		if l.count(http.MethodGet) != 5 || l.count(http.MethodPut) != 2 || l.total() != 7 {
			t.Fatalf("unexpected traffic: counts %v", l.counts)
		}
	})

	t.Run("server refuses the restore", func(t *testing.T) {
		l := &hardeningLab{exists: true, rejectOwnerPut: true}
		srv, marker, alice, bob := hardeningSetup(t, l)
		l.body = "secret " + marker
		restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1",
			RequestBody: `{"body":"secret ` + marker + `"}`}
		res, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write:   models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
			Restore: &restore,
		})
		if err != nil {
			t.Fatalf("cleanup failure is reported in the result, not as err: %v", err)
		}
		if res.Decision.Verdict != oracle.Confirmed {
			t.Fatalf("decision: got %+v, want CONFIRMED", res.Decision)
		}
		if !res.RestoreAttempted || res.CleanupVerified ||
			!strings.Contains(res.CleanupDetail, "CLEANUP FAILED") {
			t.Fatalf("restore/cleanup: attempted=%v verified=%v detail=%q",
				res.RestoreAttempted, res.CleanupVerified, res.CleanupDetail)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.body != "pwned" {
			t.Fatalf("fixture: object should be left altered, body=%q", l.body)
		}
	})

	t.Run("altered with no restore supplied", func(t *testing.T) {
		l := &hardeningLab{exists: true}
		srv, marker, alice, bob := hardeningSetup(t, l)
		l.body = "secret " + marker
		res, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Verdict != oracle.Confirmed || res.RestoreAttempted ||
			res.CleanupVerified || !strings.Contains(res.CleanupDetail, "CLEANUP FAILED") {
			t.Fatalf("got decision=%+v attempted=%v verified=%v detail=%q",
				res.Decision, res.RestoreAttempted, res.CleanupVerified, res.CleanupDetail)
		}
	})
}
