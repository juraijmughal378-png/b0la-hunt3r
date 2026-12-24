package stateverify

// Lane BH (2026-12-24): follow the AX PublicWrite split
// through the write/delete consumers. JudgeWrite already
// confirms a delete of an explicitly public-READ object;
// the stateverify pre-traffic gate must agree, or the
// write is never sent and the finding is lost before the
// oracle sees it. Unstated/edit public still sends no
// write. Markerless grants already use the write form;
// pin both directions there too.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestPublicReadDeleteSendsWriteAndConfirms(t *testing.T) {
	alice, bob := laneAIdentities()
	for _, fragment := range []string{
		`"visibility":"public_read"`,
		`"visibility":"anyone_can_view"`,
		`"viewers":["everyone"]`,
		`"permissions":{"everyone":"read"}`,
	} {
		srv, marker, deletes := laneASharedBodyLab(t, fragment)
		res, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if err != nil {
			t.Fatalf("%s: %v", fragment, err)
		}
		if !res.Pre.PublicAccess || res.Pre.PublicWriteAccess {
			t.Errorf("%s: pre PublicAccess=%v PublicWriteAccess=%v, want true/false",
				fragment, res.Pre.PublicAccess, res.Pre.PublicWriteAccess)
		}
		if res.Decision.Verdict != oracle.Confirmed || deletes.Load() != 1 {
			t.Errorf("%s: got %s/%s deletes=%d, want CONFIRMED with the write sent",
				fragment, res.Decision.Verdict, res.Decision.Rule, deletes.Load())
		}
	}
}

func TestPublicWriteDeleteSendsNoWrite(t *testing.T) {
	alice, bob := laneAIdentities()
	for _, fragment := range []string{
		`"visibility":"public"`,
		`"visibility":"anyone_can_edit"`,
		`"shared_with":["everyone"]`,
		`"editors":["everyone"]`,
	} {
		srv, marker, deletes := laneASharedBodyLab(t, fragment)
		res, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		})
		if err != nil {
			t.Fatalf("%s: %v", fragment, err)
		}
		if !res.Pre.PublicWriteAccess {
			t.Errorf("%s: pre PublicWriteAccess=false, want true", fragment)
		}
		if res.Decision.Verdict != oracle.Inconclusive ||
			res.Decision.Rule != oracle.RulePublicAccess || deletes.Load() != 0 {
			t.Errorf("%s: got %s/%s deletes=%d, want INCONCLUSIVE/public_access, no write",
				fragment, res.Decision.Verdict, res.Decision.Rule, deletes.Load())
		}
	}
}

// A denied veto over a public-write grant still lets the
// write be judged: the gate must not swallow it.
func TestPublicWriteDeniedVetoSendsWrite(t *testing.T) {
	alice, bob := laneAIdentities()
	srv, marker, deletes := laneASharedBodyLab(t,
		`"visibility":"public","denied_users":["bob"]`)
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || deletes.Load() != 1 {
		t.Errorf("denied veto: got %s/%s deletes=%d, want CONFIRMED with write sent",
			res.Decision.Verdict, res.Decision.Rule, deletes.Load())
	}
}

func TestMarkerlessPublicReadConfirmsPublicWriteRefused(t *testing.T) {
	alice, bob := laneAIdentities()
	obj := `"BasketItem":{"id":12,"BasketId":14}`
	ctl := `"BasketItem":{"id":13,"BasketId":14}`
	for _, tc := range []struct {
		fragment string
		verdict  oracle.Verdict
		deletes  int32
	}{
		{`"visibility":"public_read"`, oracle.Confirmed, 1},
		{`"viewers":["everyone"]`, oracle.Confirmed, 1},
		{`"visibility":"public"`, oracle.Inconclusive, 0},
		{`"editors":["everyone"]`, oracle.Inconclusive, 0},
	} {
		var deletes atomic.Int32
		var gone atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				if gone.Load() {
					_, _ = w.Write([]byte(`{"items":[{` + ctl + `}]}`))
					return
				}
				_, _ = w.Write([]byte(`{"items":[{` + obj + `,` + tc.fragment + `},{` + ctl + `}]}`))
			case http.MethodDelete:
				deletes.Add(1)
				gone.Store(true)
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
			t.Fatalf("%s: %v", tc.fragment, err)
		}
		if res.Decision.Verdict != tc.verdict || deletes.Load() != tc.deletes {
			t.Errorf("%s: got %s/%s deletes=%d, want %s deletes=%d",
				tc.fragment, res.Decision.Verdict, res.Decision.Rule,
				deletes.Load(), tc.verdict, tc.deletes)
		}
	}
}

// Stability equality is full-field: a PublicWriteAccess
// flip between owner reads is a moving state.
func TestSameSnapshotPublicWriteAccessMatters(t *testing.T) {
	a := oracle.Snapshot{PublicAccess: true, SharingKnown: true}
	b := a
	b.PublicWriteAccess = true
	if sameSnapshot(a, b) {
		t.Error("sameSnapshot ignores PublicWriteAccess flip")
	}
	if !sameSnapshot(a, a) {
		t.Error("sameSnapshot(a, a) = false")
	}
}
