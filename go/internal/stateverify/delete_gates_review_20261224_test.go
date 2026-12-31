package stateverify

// Delete confirmation gates review (2026-12-24, lane
// AB). The delete paths deliberately do NOT use the
// bound second-run combiners: each run deletes a fresh
// object, so object binding would be wrong. What binds
// them instead is (a) the same canary marker across both
// lab runs (ConfirmTwice marker hash), (b) the lab
// harness gates (controls clean, two removals, cleanup
// verified, zero objects left), and (c) for markerless
// delete, CombineMarkerless identity/class/rule binding
// plus caller-side cleanup gates. These tests pin that
// no defended/partial/shared shape confirms, that a
// second run of a different class/identity/marker does
// not reproduce the first, and that cleanup/control
// failures never leave a reportable verdict.

import (
	"context"
	"fmt"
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

// Every lab mode: reportable only for the four
// vulnerable removal shapes; cleanup always verified
// with zero objects left; shared/public send no
// cross-account delete at all.
func TestDeleteGatesAllModesTable(t *testing.T) {
	want := map[DeleteLabMode]struct {
		verdict    oracle.Verdict
		reportable bool
	}{
		DeleteLabVulnerable:               {oracle.Confirmed, true},
		DeleteLabVulnerableSoftDelete:     {oracle.Confirmed, true},
		DeleteLabVulnerableGone410:        {oracle.Confirmed, true},
		DeleteLabVulnerableAsyncCompleted: {oracle.Confirmed, true},
		DeleteLabDefended:                 {oracle.NotConfirmed, false},
		DeleteLabDefendedNotFound:         {oracle.NotConfirmed, false},
		DeleteLabSoft200Error:             {oracle.NotConfirmed, false},
		DeleteLabLying204:                 {oracle.NotConfirmed, false},
		DeleteLabShared:                   {oracle.Inconclusive, false},
		DeleteLabPublic:                   {oracle.Inconclusive, false},
		DeleteLabPartialFlaky:             {oracle.Inconclusive, false},
		DeleteLabPartialAsync:             {oracle.Inconclusive, false},
		DeleteLabPartialAccessLoss:        {oracle.Inconclusive, false},
		DeleteLabPartialStrip:             {oracle.Inconclusive, false},
		DeleteLabPartialResurrected:       {oracle.Inconclusive, false},
		DeleteLabPartialDelayedAsync:      {oracle.Inconclusive, false},
		DeleteLabPartialRateLimited:       {oracle.Inconclusive, false},
		DeleteLabPartialSessionExpired:    {oracle.Inconclusive, false},
	}
	if len(want) != len(DeleteLabModes()) {
		t.Fatalf("table has %d modes, lab has %d; review the new mode before extending",
			len(want), len(DeleteLabModes()))
	}
	for _, mode := range DeleteLabModes() {
		t.Run(string(mode), func(t *testing.T) {
			res, err := RunDeleteLab(context.Background(), mode)
			if err != nil {
				t.Fatalf("RunDeleteLab: %v", err)
			}
			w := want[mode]
			if res.Decision.Verdict != w.verdict || res.Decision.Reportable != w.reportable {
				t.Fatalf("verdict=%s reportable=%v, want %s/%v (reason: %s)",
					res.Decision.Verdict, res.Decision.Reportable, w.verdict, w.reportable,
					res.Decision.Reason)
			}
			if res.Decision.Reportable && res.Decision.Reproductions != 2 {
				t.Fatalf("reportable with reproductions=%d", res.Decision.Reproductions)
			}
			if !res.CleanupVerified || res.ObjectsRemaining != 0 {
				t.Fatalf("cleanup verified=%v remaining=%d detail=%s",
					res.CleanupVerified, res.ObjectsRemaining, res.CleanupDetail)
			}
			if (mode == DeleteLabShared || mode == DeleteLabPublic) &&
				res.CrossDeleteAttempts != 0 {
				t.Fatalf("cross delete sent against %s object: %d",
					mode, res.CrossDeleteAttempts)
			}
			// Both runs carry the same marker hash: that
			// is the binding ConfirmTwice checks, since
			// the objects themselves are fresh per run.
			for i, run := range res.Runs {
				if run.Decision.MarkerHash != res.MarkerHash {
					t.Fatalf("run %d marker hash %q != harness %q",
						i+1, run.Decision.MarkerHash, res.MarkerHash)
				}
			}
			if len(res.Runs) == 2 && res.Runs[0].ObjectID == res.Runs[1].ObjectID {
				t.Fatalf("both runs deleted the same object %s; fresh-object contract broken",
					res.Runs[0].ObjectID)
			}
		})
	}
}

func deleteDecision() oracle.Decision {
	return oracle.Decision{
		Verdict: oracle.Confirmed, Class: oracle.ClassObjectDelete,
		Rule: oracle.RuleStateDeleted, OwnerLabel: "alice",
		// Hex shape: ConfirmTwice binds only hex proof
		// hashes (wave3 lane A).
		AccessedAs: "bob", MarkerHash: "aaaa1111",
		Reason: "removed",
	}
}

// A second clean run of a different finding must not
// reproduce the first: different marker (collision /
// different canary), different class (alter vs delete),
// different rule, or swapped identities.
func TestDeleteGatesConfirmTwiceBinding(t *testing.T) {
	base := deleteDecision()
	if got := oracle.ConfirmTwice(base, deleteDecision()); !got.Reportable {
		t.Fatalf("identical pair not reportable: %+v", got)
	}
	mutate := map[string]func(*oracle.Decision){
		"different marker":   func(d *oracle.Decision) { d.MarkerHash = "bbbb2222" },
		"empty marker":       func(d *oracle.Decision) { d.MarkerHash = "" },
		"alter class":        func(d *oracle.Decision) { d.Class = oracle.ClassObjectWrite; d.Rule = oracle.RuleStateAltered },
		"different rule":     func(d *oracle.Decision) { d.Rule = oracle.RuleStateAltered },
		"swapped identities": func(d *oracle.Decision) { d.OwnerLabel, d.AccessedAs = "bob", "alice" },
		"other attacker":     func(d *oracle.Decision) { d.AccessedAs = "carol" },
		"self delete":        func(d *oracle.Decision) { d.AccessedAs = "alice" },
	}
	for name, fn := range mutate {
		second := deleteDecision()
		fn(&second)
		if got := oracle.ConfirmTwice(base, second); got.Reportable ||
			got.Verdict == oracle.Confirmed {
			t.Fatalf("%s: combined reportable/confirmed: %+v", name, got)
		}
	}
	// Confirmed + defended/inconclusive: candidate only.
	for _, v := range []oracle.Verdict{oracle.NotConfirmed, oracle.Inconclusive} {
		second := deleteDecision()
		second.Verdict, second.Rule = v, oracle.RuleStateUnchanged
		if got := oracle.ConfirmTwice(base, second); got.Reportable ||
			got.Verdict != oracle.Inconclusive {
			t.Fatalf("confirmed+%s: %+v", v, got)
		}
	}
}

// CombineMarkerless: same binding discipline without a
// marker hash. Any identity/class/rule/field drift, or
// a non-confirmed second run, is not reportable.
func TestDeleteGatesCombineMarkerlessBinding(t *testing.T) {
	base := deleteDecision()
	base.MarkerHash = ""
	if got := oracle.CombineMarkerless(base, base); !got.Reportable ||
		got.Reproductions != 2 {
		t.Fatalf("identical pair not reportable: %+v", got)
	}
	mutate := map[string]func(*oracle.Decision){
		"alter class":        func(d *oracle.Decision) { d.Class = oracle.ClassObjectWrite },
		"different rule":     func(d *oracle.Decision) { d.Rule = oracle.RuleStateAltered },
		"swapped identities": func(d *oracle.Decision) { d.OwnerLabel, d.AccessedAs = "bob", "alice" },
		"other owner":        func(d *oracle.Decision) { d.OwnerLabel = "carol" },
		"self delete":        func(d *oracle.Decision) { d.AccessedAs = "alice" },
		"marker appears":     func(d *oracle.Decision) { d.MarkerHash = "aaaa1111" },
		"field drift":        func(d *oracle.Decision) { d.Field = "quantity" },
	}
	for name, fn := range mutate {
		second := base
		fn(&second)
		if got := oracle.CombineMarkerless(base, second); got.Reportable ||
			got.Verdict == oracle.Confirmed {
			t.Fatalf("%s: combined reportable/confirmed: %+v", name, got)
		}
	}
	for _, v := range []oracle.Verdict{oracle.NotConfirmed, oracle.Inconclusive} {
		second := base
		second.Verdict, second.Rule, second.Class = v, oracle.RuleStateUnchanged, ""
		if got := oracle.CombineMarkerless(base, second); got.Reportable ||
			got.Verdict != oracle.Inconclusive {
			t.Fatalf("confirmed+%s: %+v", v, got)
		}
	}
	// Both defended: NOT_CONFIRMED, never reportable,
	// even with drifted identities (verdict only).
	a, b := base, base
	a.Verdict, b.Verdict = oracle.NotConfirmed, oracle.NotConfirmed
	b.AccessedAs = "carol"
	if got := oracle.CombineMarkerless(a, b); got.Reportable ||
		got.Verdict != oracle.NotConfirmed {
		t.Fatalf("defended pair: %+v", got)
	}
}

// Adversarial markerless servers: shared declaration,
// control token destroyed with the object, post-state
// resurrection flap, defended with failing owner
// cleanup, duplicate object token, and a second run
// reusing the already-deleted object.
type markerlessGateServer struct {
	mu         sync.Mutex
	items      map[string]bool
	deletes    int
	sharedDecl bool
	killBoth   bool // cross delete also removes control 99
	flap       bool // object resurrects on the post re-read
	ownerDelOK bool
	duplicate  bool // pre-state lists object 12 twice
	readsAfter int  // owner reads since cross delete
	deleted    bool
}

func (s *markerlessGateServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			s.deletes++
			id := strings.TrimPrefix(r.URL.Path, "/api/BasketItems/")
			isOwner := r.Header.Get("Authorization") == "Bearer alice"
			if isOwner && !s.ownerDelOK {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"owner delete disabled"}`)
				return
			}
			if !isOwner && s.flap {
				// Report success, remove, then resurrect
				// after the first post read.
				delete(s.items, id)
				s.deleted = true
				s.readsAfter = 0
				fmt.Fprint(w, `{"status":"success"}`)
				return
			}
			delete(s.items, id)
			if !isOwner && s.killBoth {
				delete(s.items, "99")
			}
			fmt.Fprint(w, `{"status":"success"}`)
			return
		}
		if s.flap && s.deleted {
			s.readsAfter++
			if s.readsAfter >= 2 {
				s.items["12"] = true // resurrection
			}
		}
		parts := []string{}
		for _, id := range []string{"12", "13", "99"} {
			if s.items[id] {
				parts = append(parts, fmt.Sprintf(
					`{"BasketItem":{"id":%s,"BasketId":14,"quantity":1}}`, id))
				if s.duplicate && id == "12" {
					parts = append(parts, parts[len(parts)-1])
				}
			}
		}
		extra := ""
		if s.sharedDecl {
			extra = `,"shared_with":["bob"]`
		}
		fmt.Fprintf(w, `{"items":[%s]%s}`, strings.Join(parts, ","), extra)
	})
}

func runMarkerlessGate(t *testing.T, srv *httptest.Server, id string) (MarkerlessResult, error) {
	t.Helper()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	engine := replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})
	return RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine, Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/api/Baskets/14"},
		WriteURL:     srv.URL + "/api/BasketItems/" + id,
		ObjectToken:  `"BasketItem":{"id":` + id + `,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	})
}

func newGateServer(s *markerlessGateServer) *httptest.Server {
	if s.items == nil {
		s.items = map[string]bool{"12": true, "13": true, "99": true}
	}
	return httptest.NewServer(s.handler())
}

func TestDeleteGatesMarkerlessAdversarial(t *testing.T) {
	t.Run("shared declaration sends no delete", func(t *testing.T) {
		s := &markerlessGateServer{sharedDecl: true, ownerDelOK: true}
		srv := newGateServer(s)
		defer srv.Close()
		res, err := runMarkerlessGate(t, srv, "12")
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Verdict != oracle.Inconclusive ||
			res.Decision.Rule != oracle.RuleSharedBaseline || res.Decision.Reportable {
			t.Fatalf("shared: %+v", res.Decision)
		}
		if s.deletes != 0 {
			t.Fatalf("delete sent against shared object: %d", s.deletes)
		}
	})
	t.Run("control destroyed with object", func(t *testing.T) {
		s := &markerlessGateServer{killBoth: true, ownerDelOK: true}
		srv := newGateServer(s)
		defer srv.Close()
		res, err := runMarkerlessGate(t, srv, "12")
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Verdict == oracle.Confirmed || res.Decision.Reportable {
			t.Fatalf("control loss confirmed: %+v", res.Decision)
		}
		if res.CleanupVerified {
			t.Fatal("cleanup verified although control token is gone")
		}
	})
	t.Run("post-state resurrection flap", func(t *testing.T) {
		s := &markerlessGateServer{flap: true, ownerDelOK: true}
		srv := newGateServer(s)
		defer srv.Close()
		res, err := runMarkerlessGate(t, srv, "12")
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Reportable {
			t.Fatalf("flap: %+v", res.Decision)
		}
	})
	t.Run("duplicate object token refuses before write", func(t *testing.T) {
		s := &markerlessGateServer{duplicate: true, ownerDelOK: true}
		srv := newGateServer(s)
		defer srv.Close()
		if _, err := runMarkerlessGate(t, srv, "12"); err == nil {
			t.Fatal("duplicate object token not refused")
		}
		if s.deletes != 0 {
			t.Fatalf("write sent on ambiguous pre-state: %d", s.deletes)
		}
	})
	t.Run("second run reusing deleted object refuses", func(t *testing.T) {
		s := &markerlessGateServer{ownerDelOK: true}
		srv := newGateServer(s)
		defer srv.Close()
		first, err := runMarkerlessGate(t, srv, "12")
		if err != nil || first.Decision.Verdict != oracle.Confirmed {
			t.Fatalf("first: %+v err=%v", first, err)
		}
		if _, err := runMarkerlessGate(t, srv, "12"); err == nil {
			t.Fatal("reused deleted object not refused; same-object second run could combine")
		}
		// Fresh object second run still combines.
		second, err := runMarkerlessGate(t, srv, "13")
		if err != nil {
			t.Fatal(err)
		}
		if got := oracle.CombineMarkerless(first.Decision, second.Decision); !got.Reportable ||
			!first.CleanupVerified || !second.CleanupVerified {
			t.Fatalf("fresh-object pair: %+v cleanup %v/%v",
				got, first.CleanupVerified, second.CleanupVerified)
		}
	})
}

// Defended delete whose owner cleanup also fails: the
// verdict stays NOT_CONFIRMED and cleanup is honestly
// unverified (callers gate reportable on cleanup, and
// nothing here is reportable in the first place).
func TestDeleteGatesMarkerlessCleanupFailure(t *testing.T) {
	s := &markerlessGateServer{ownerDelOK: false}
	// Cross delete defended: only owner-labelled deletes
	// would work, and those are disabled above, so make
	// bob's delete a refusal by pre-removing write access
	// via killBoth=false + defended wrapper below.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete &&
			r.Header.Get("Authorization") == "Bearer bob" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"not yours"}`)
			return
		}
		s.handler().ServeHTTP(w, r)
	}))
	defer srv.Close()
	s.items = map[string]bool{"12": true, "13": true, "99": true}
	res, err := runMarkerlessGate(t, srv, "12")
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed || res.Decision.Reportable {
		t.Fatalf("defended: %+v", res.Decision)
	}
	if res.CleanupVerified {
		t.Fatal("cleanup verified although owner cleanup delete is disabled and object remains")
	}
	if !s.items["12"] {
		t.Fatal("object vanished despite defended cross delete and failed cleanup")
	}
}

// Delete confirmed but restore recreates an altered
// object: the single-run decision stands as a candidate
// record, cleanup is honestly unverified, and nothing
// is reportable (callers gate the second run and the
// reportable verdict on CleanupVerified).
func TestDeleteGatesRestoreFailureNotReportable(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	body := "original " + marker
	alive := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			if !alive {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"error":"not found"}`)
				return
			}
			fmt.Fprintf(w, `{"id":7,"body":%q}`, body)
		case http.MethodDelete:
			alive = false
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPut:
			// Restore recreates the marker but not the
			// original object.
			alive = true
			body = "recreated differently " + marker
			fmt.Fprintf(w, `{"id":7,"body":%q}`, body)
		}
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	engine := replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/objects/7"}
	res, err := Run(context.Background(), Input{
		Engine: engine, Owner: alice, As: bob, Marker: marker,
		Read:      models.Exchange{Method: "GET", URL: srv.URL + "/objects/7"},
		Write:     models.Exchange{Method: "DELETE", URL: srv.URL + "/objects/7"},
		Restore:   &restore,
		PostReads: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || res.Decision.Reportable {
		t.Fatalf("single run: %+v", res.Decision)
	}
	if !res.RestoreAttempted || res.CleanupVerified {
		t.Fatalf("restore attempted=%v cleanup verified=%v detail=%s",
			res.RestoreAttempted, res.CleanupVerified, res.CleanupDetail)
	}
}
