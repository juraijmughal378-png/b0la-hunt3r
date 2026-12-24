package stateverify

// Lane A (2026-12-23): a canary object that declares
// itself shared with B or public must not be written
// at all — B's write is legitimate access, and sending
// it could destroy a legitimately shared object to
// manufacture a CONFIRMED verdict. Same for the
// markerless delete path.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// laneASharedBodyLab is laneASharedLab with the sharing
// fragment spliced onto the marker object.
func laneASharedBodyLab(t *testing.T, fragment string) (*httptest.Server, string, *atomic.Int32) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var deletes atomic.Int32
	var gone atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if gone.Load() {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"note-1","body":"secret ` + marker + `",` + fragment + `}`))
		case http.MethodDelete:
			deletes.Add(1)
			gone.Store(true)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, marker, &deletes
}

func laneAIdentities() (models.Identity, models.Identity) {
	alice := models.Identity{Label: "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + "alice"}}
	bob := models.Identity{Label: "bob",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + "bob"}}
	return alice, bob
}

func TestLaneARunSharedByDesignSendsNoWrite(t *testing.T) {
	alice, bob := laneAIdentities()
	for _, tc := range []struct {
		fragment string
		rule     string
	}{
		{`"shared_with":["bob"]`, oracle.RuleSharedBaseline},
		{`"visibility":"public"`, oracle.RulePublicAccess},
		{`"is_public":true`, oracle.RulePublicAccess},
		{`"collaborators":[{"username":"bob","role":"editor"}]`, oracle.RuleSharedBaseline},
	} {
		srv, marker, deletes := laneASharedBodyLab(t, tc.fragment)
		res, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if err != nil {
			t.Fatalf("%s: %v", tc.fragment, err)
		}
		if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Rule != tc.rule {
			t.Errorf("%s: got %s/%s, want INCONCLUSIVE/%s",
				tc.fragment, res.Decision.Verdict, res.Decision.Rule, tc.rule)
		}
		if deletes.Load() != 0 {
			t.Errorf("%s: %d DELETEs sent against a shared/public object",
				tc.fragment, deletes.Load())
		}
		if !res.CleanupVerified {
			t.Errorf("%s: cleanup not verified for untouched object: %s",
				tc.fragment, res.CleanupDetail)
		}
	}
	// Shared with carol only: bob's delete is still
	// judged (and here confirms — the lab lets anyone
	// delete, which is exactly the BOLA shape).
	srv, marker, deletes := laneASharedBodyLab(t, `"shared_with":["carol"]`)
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || deletes.Load() != 1 {
		t.Errorf("shared-with-carol delete: %+v deletes=%d", res.Decision, deletes.Load())
	}
}

func TestLaneARunMarkerlessSharedSendsNoDelete(t *testing.T) {
	alice, bob := laneAIdentities()
	obj := `"BasketItem":{"id":12,"BasketId":14}`
	ctl := `"BasketItem":{"id":13,"BasketId":14}`
	var deletes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"items":[{` + obj + `,"shared_with":["bob"]},{` + ctl + `}]}`))
		case http.MethodDelete:
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	res, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine(), Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/basket"},
		WriteURL:     srv.URL + "/basket/items/12",
		ObjectToken:  obj,
		ControlToken: ctl,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive ||
		res.Decision.Rule != oracle.RuleSharedBaseline {
		t.Errorf("markerless shared: %+v", res.Decision)
	}
	if deletes.Load() != 0 {
		t.Errorf("%d DELETEs sent against a shared object", deletes.Load())
	}
	if !strings.Contains(res.Decision.Reason, "no delete sent") {
		t.Errorf("reason should say no delete sent: %q", res.Decision.Reason)
	}
}
