package stateverify

// Lane K adversarial review (2026-12-23): pre-state
// shapes that merely echo the marker, stability reads
// that move only in volatile-stripped fields, settle
// flaps in version only, and cleanup claims that a
// single/flapping/partial read cannot support.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func laneKIdentities() (models.Identity, models.Identity) {
	return models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-lab-credential-1"}},
		models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-lab-credential-2"}}
}

func TestLaneKPreStateEchoShapesSendNoWrite(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		status int
		body   string
	}{
		"soft error echo":     {200, `{"success":false,"error":"denied ` + marker + `"}`},
		"ambiguous null":      {200, `{"data":null,"note":"` + marker + `"}`},
		"object null echo":    {200, `{"data":{"node":null},"note":"` + marker + `"}`},
		"graphql error":       {200, `{"data":{"node":{"id":"1","body":"` + marker + `"}},"errors":[{"message":"boom"}]}`},
		"partial 206":         {206, `{"id":"1","body":"` + marker + `"}`},
		"numeric id mismatch": {200, `{"id":2,"body":"` + marker + `"}`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					writes.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			alice, bob := laneKIdentities()
			res, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
				Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if writes.Load() != 0 {
				t.Fatalf("write sent against unproven pre-state: %d", writes.Load())
			}
			if res.Decision.Verdict != oracle.Inconclusive || !res.CleanupVerified {
				t.Fatalf("got %+v cleanup=%v (%s)", res.Decision, res.CleanupVerified, res.CleanupDetail)
			}
		})
	}
}

func TestLaneKStabilityVolatileOnlyMovesSendNoWrite(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][2]string{
		// deleted_at is volatile-stripped from the hash:
		// hash equality alone misses a background
		// soft-delete landing between the owner reads.
		"soft delete lands": {
			`{"id":"1","body":"` + marker + `"}`,
			`{"id":"1","body":"` + marker + `","deleted_at":"2026-12-23T00:00:00Z"}`,
		},
		"version moves": {
			`{"id":"1","body":"` + marker + `","version":1}`,
			`{"id":"1","body":"` + marker + `","version":2}`,
		},
	}
	for name, bodies := range cases {
		t.Run(name, func(t *testing.T) {
			var reads, writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					writes.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if reads.Add(1) == 1 {
					_, _ = w.Write([]byte(bodies[0]))
				} else {
					_, _ = w.Write([]byte(bodies[1]))
				}
			}))
			defer srv.Close()
			alice, bob := laneKIdentities()
			res, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
				Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if writes.Load() != 0 || res.Decision.Verdict != oracle.Inconclusive {
				t.Fatalf("writes=%d decision=%+v", writes.Load(), res.Decision)
			}
		})
	}
}

func TestLaneKPostSettleVersionFlapInconclusive(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		version := 1
		if reads.Add(1) == 3 { // first post read only
			version = 2
		}
		fmt.Fprintf(w, `{"id":"1","body":%q,"version":%d}`, marker, version)
	}))
	defer srv.Close()
	alice, bob := laneKIdentities()
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker, PostReads: 2,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("version flap judged %+v, want INCONCLUSIVE", res.Decision)
	}
}

func TestLaneKPutGoneAndFlappingGoneCleanupNotVerified(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	alice, bob := laneKIdentities()

	// PUT ownership transfer: owner view 404s, but the
	// canary object may live on under B. Not "nothing
	// left behind".
	var putDone atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut {
			putDone.Store(true)
			_, _ = w.Write([]byte(`{"id":"1","owner":"bob"}`))
			return
		}
		if putDone.Load() {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
	}))
	defer srv.Close()
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write: models.Exchange{Method: "PUT", URL: srv.URL + "/notes/1", RequestBody: `{"owner":"bob"}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || res.CleanupVerified {
		t.Fatalf("put transfer: decision=%+v cleanup=%v (%s)", res.Decision, res.CleanupVerified, res.CleanupDetail)
	}

	// Flapping post-state ending gone: resurrection was
	// observed inside the settle window, so cleanup is
	// not verified either.
	var reads atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		switch reads.Add(1) {
		case 3, 5: // post reads 1 and 3: gone; post 2: back
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		default:
			_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
		}
	}))
	defer srv2.Close()
	res, err = Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker, PostReads: 3,
		Read:  models.Exchange{Method: "GET", URL: srv2.URL + "/notes/1"},
		Write: models.Exchange{Method: "DELETE", URL: srv2.URL + "/notes/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.CleanupVerified {
		t.Fatalf("flapping gone: decision=%+v cleanup=%v (%s)", res.Decision, res.CleanupVerified, res.CleanupDetail)
	}
}

func TestLaneKPost206IdenticalCleanupNotVerified(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		if reads.Add(1) > 2 {
			w.WriteHeader(http.StatusPartialContent)
		}
		_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
	}))
	defer srv.Close()
	alice, bob := laneKIdentities()
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.CleanupVerified {
		t.Fatalf("206 post: decision=%+v cleanup=%v (%s)", res.Decision, res.CleanupVerified, res.CleanupDetail)
	}
}

func TestLaneKRestoreCleanupSecondReadResurrectionFails(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var phase atomic.Int32 // 0 pre, 1 deleted, 2 restored
	var restoredReads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodDelete:
			phase.Store(1)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPut:
			phase.Store(2)
			_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
		default:
			switch {
			case phase.Load() == 1:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
			case phase.Load() == 2 && restoredReads.Add(1) > 1:
				// Async delete worker lands after the
				// first cleanup read.
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
			default:
				_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
			}
		}
	}))
	defer srv.Close()
	alice, bob := laneKIdentities()
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/1",
		RequestBody: `{"body":"` + marker + `"}`}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write:   models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
		Restore: &restore,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.RestoreAttempted || res.CleanupVerified ||
		!strings.Contains(res.CleanupDetail, "CLEANUP FAILED") {
		t.Fatalf("restore cleanup: attempted=%v verified=%v detail=%s",
			res.RestoreAttempted, res.CleanupVerified, res.CleanupDetail)
	}
}

const (
	laneKObjectToken  = `"BasketItem":{"id":12,"BasketId":14`
	laneKControlToken = `"BasketItem":{"id":99,"BasketId":14`
	laneKBasketBody   = `{"items":[{` + laneKObjectToken + `,"quantity":1}},{` + laneKControlToken + `,"quantity":1}}]}`
)

func laneKMarkerlessInput(readURL, writeURL string) MarkerlessInput {
	alice, bob := laneKIdentities()
	return MarkerlessInput{
		Engine:       replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1}),
		Owner:        alice,
		As:           bob,
		Read:         models.Exchange{Method: "GET", URL: readURL},
		WriteURL:     writeURL,
		ObjectToken:  laneKObjectToken,
		ControlToken: laneKControlToken,
	}
}

func TestLaneKMarkerlessCrossHostAndMultiIDTokenRefused(t *testing.T) {
	var deletes atomic.Int32
	readSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(laneKBasketBody))
	}))
	defer readSrv.Close()
	writeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write([]byte(laneKBasketBody))
	}))
	defer writeSrv.Close()

	// Read proves the object on one host; the DELETE
	// must not land on another host's same-id object.
	if _, err := RunMarkerlessDelete(context.Background(),
		laneKMarkerlessInput(readSrv.URL+"/api/Baskets/14", writeSrv.URL+"/api/BasketItems/12")); err == nil {
		t.Fatal("cross-host markerless delete accepted")
	}
	if deletes.Load() != 0 {
		t.Fatalf("cross-host delete sent: %d", deletes.Load())
	}

	// A token naming two different ids binds neither:
	// the first id in the fragment is a nested product,
	// not the basket item under test.
	in := laneKMarkerlessInput(readSrv.URL+"/api/Baskets/14", readSrv.URL+"/api/BasketItems/5")
	in.ObjectToken = `"Product":{"id":5},"BasketItem":{"id":12,"BasketId":14`
	if _, err := RunMarkerlessDelete(context.Background(), in); err == nil {
		t.Fatal("multi-id object token accepted as binding")
	}
}

func TestLaneKMarkerlessStabilityStatusAndCleanupHonesty(t *testing.T) {
	// Stability re-read: same body, 500 status. The
	// owner view is not stable; no delete may be sent.
	var deletes atomic.Int32
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if reads.Add(1) == 2 {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = w.Write([]byte(laneKBasketBody))
	}))
	defer srv.Close()
	if _, err := RunMarkerlessDelete(context.Background(),
		laneKMarkerlessInput(srv.URL+"/api/Baskets/14", srv.URL+"/api/BasketItems/12")); err == nil {
		t.Fatal("unstable markerless pre-state accepted")
	}
	if deletes.Load() != 0 {
		t.Fatalf("delete sent on unstable pre-state: %d", deletes.Load())
	}

	// Cleanup verification: a 500 final read echoing
	// only the control token is not verified cleanup,
	// and neither is a final read pair that flaps.
	for name, final := range map[string]func(n int32) (int, string){
		"final 500 echo": func(int32) (int, string) {
			return 500, `{"items":[{` + laneKControlToken + `,"quantity":1}}]}`
		},
		"final flap": func(n int32) (int, string) {
			if n == 1 {
				return 200, `{"items":[{` + laneKControlToken + `,"quantity":1}}]}`
			}
			return 200, laneKBasketBody
		},
	} {
		t.Run(name, func(t *testing.T) {
			var phase atomic.Int32 // 0 normal, 1 cleanup done
			var finalReads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodDelete {
					if strings.Contains(r.Header.Get("Authorization"), "alice") {
						phase.Store(1) // owner cleanup delete
						w.WriteHeader(http.StatusNoContent)
					} else {
						w.WriteHeader(http.StatusForbidden) // defended
						_, _ = w.Write([]byte(`{"error":"forbidden"}`))
					}
					return
				}
				if phase.Load() == 1 {
					status, body := final(finalReads.Add(1))
					w.WriteHeader(status)
					_, _ = w.Write([]byte(body))
					return
				}
				_, _ = w.Write([]byte(laneKBasketBody))
			}))
			defer srv.Close()
			res, err := RunMarkerlessDelete(context.Background(),
				laneKMarkerlessInput(srv.URL+"/api/Baskets/14", srv.URL+"/api/BasketItems/12"))
			if err != nil {
				t.Fatal(err)
			}
			if res.Decision.Verdict != oracle.NotConfirmed || res.CleanupVerified {
				t.Fatalf("decision=%+v cleanup=%v", res.Decision, res.CleanupVerified)
			}
		})
	}
}
