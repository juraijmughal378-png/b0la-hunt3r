package bfla

// Adversarial review 2026-12-25 (lane E): three-phase bar
// for function-level state proof (setup as admin -> attack
// as low -> verify as admin) and its controls.
//
// Holes pinned here:
//   - a throttled/redirected unauthenticated control was a
//     "clean" control, so a public function could confirm
//     as BFLA when the unauthenticated leg was answered
//     429/408 and never judged;
//   - a throttled reflection control likewise never tested
//     echo;
//   - a low-privilege action answered 202 (async, effect
//     not yet visible) or 408/421/425/429/407 (never judged)
//     with no verified effect judged NOT_CONFIRMED
//     ("refused or no-op") — a defended claim the endpoint
//     never made, reproduced identically on run 2;
//   - state verify read-backs were single reads: a flapping
//     pre-state (background effect landing), a post-state
//     that resurrects/flaps on the immediate re-read, and a
//     cleanup read-back that disagrees on re-read could each
//     confirm or verify cleanup on one stale read, where
//     stateverify/markerless already require two agreeing
//     owner reads.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestReview20261225UnauthSystematicControlNeverConfirms(t *testing.T) {
	for _, status := range []int{407, 408, 421, 425, 429} {
		obs := RunObservation{
			AdminLabel: "admin", LowLabel: "bob", Method: "GET",
			ProofKind: ProofCanary, ProofHash: hashOf("proof"), BaselineOK: true,
			Low:    legObs{Status: 200, ProofPresent: true},
			Unauth: legObs{Status: status},
		}
		if d := JudgeRun(obs); d.Verdict != oracle.Inconclusive || d.Rule != RuleControlFailed {
			t.Errorf("response proof, unauth %d: got %+v, want INCONCLUSIVE/%s", status, d, RuleControlFailed)
		}
		obs.ProofKind = ProofState
		obs.Low = legObs{Status: 200, EffectPresent: true}
		if d := JudgeRun(obs); d.Verdict != oracle.Inconclusive || d.Rule != RuleControlFailed {
			t.Errorf("state proof, unauth %d: got %+v, want INCONCLUSIVE/%s", status, d, RuleControlFailed)
		}
	}
	// Enforcement answers stay clean controls (narrow fix).
	for _, status := range []int{401, 403, 404} {
		obs := RunObservation{
			AdminLabel: "admin", LowLabel: "bob", Method: "GET",
			ProofKind: ProofCanary, ProofHash: hashOf("proof"), BaselineOK: true,
			Low:    legObs{Status: 200, ProofPresent: true},
			Unauth: legObs{Status: status},
		}
		if d := JudgeRun(obs); d.Verdict != oracle.Confirmed {
			t.Errorf("unauth %d clean control: got %+v, want CONFIRMED candidate", status, d)
		}
	}
}

func TestReview20261225StateNoEffectSystematicNeverDefended(t *testing.T) {
	for _, status := range []int{202, 407, 408, 421, 425, 429} {
		obs := RunObservation{
			AdminLabel: "admin", LowLabel: "bob", Method: "POST",
			ProofKind: ProofState, ProofHash: hashOf("proof"), BaselineOK: true,
			Low:    legObs{Status: status},
			Unauth: legObs{Status: 401},
		}
		if d := JudgeRun(obs); d.Verdict != oracle.Inconclusive {
			t.Errorf("state no-effect status %d: got %+v, want INCONCLUSIVE", status, d)
		}
	}
	// A genuine refusal / soft-200 no-op stays NOT_CONFIRMED.
	for _, status := range []int{200, 403, 404} {
		obs := RunObservation{
			AdminLabel: "admin", LowLabel: "bob", Method: "POST",
			ProofKind: ProofState, ProofHash: hashOf("proof"), BaselineOK: true,
			Low:    legObs{Status: status},
			Unauth: legObs{Status: 401},
		}
		if d := JudgeRun(obs); d.Verdict != oracle.NotConfirmed {
			t.Errorf("state no-effect status %d: got %+v, want NOT_CONFIRMED", status, d)
		}
	}
}

// flapLab is a fixed-effect promote/demote/state API whose
// admin verify read-back can be scripted to flap.
type flapLab struct {
	mu        sync.Mutex
	promoted  bool
	promotes  int
	verifySeq []bool // scripted presence answers, consumed in order; then real state
}

func (l *flapLab) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/promote", func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.promoted = true
		l.promotes++
		l.mu.Unlock()
		fmt.Fprint(w, `{"ok":true}`)
	})
	mux.HandleFunc("/admin/demote", func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.promoted = false
		l.mu.Unlock()
		fmt.Fprint(w, `{"ok":true}`)
	})
	mux.HandleFunc("/admin/state", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		l.mu.Lock()
		present := l.promoted
		if len(l.verifySeq) > 0 {
			present = l.verifySeq[0]
			l.verifySeq = l.verifySeq[1:]
		}
		l.mu.Unlock()
		if present {
			fmt.Fprint(w, `{"role":"promoted-role-value"}`)
		} else {
			fmt.Fprint(w, `{"role":"user"}`)
		}
	})
	return mux
}

func flapInput(srv *httptest.Server) Input {
	restore := models.Exchange{Method: "POST", URL: srv.URL + "/admin/demote", RequestBody: `{}`}
	return Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "POST", URL: srv.URL + "/admin/promote", RequestBody: `{}`},
		ExpectContains: "promoted-" + "role-value",
		VerifyURL:      srv.URL + "/admin/state",
		Restore:        &restore,
	}
}

// Pre-state flaps absent->present before the admin action:
// a background effect is landing, attribution is impossible,
// and no action may be sent on that leg.
func TestReview20261225PreStateFlapSendsNoAction(t *testing.T) {
	l := &flapLab{verifySeq: []bool{false, true}}
	srv := httptest.NewServer(l.handler())
	defer srv.Close()
	res, err := Run(context.Background(), flapInput(srv))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict == oracle.Confirmed || res.Decision.Reportable {
		t.Fatalf("decision = %+v, must not confirm over a flapping pre-state", res.Decision)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.promotes != 0 {
		t.Fatalf("promote sent %d times over a flapping pre-state", l.promotes)
	}
}

// Post-state shows the effect on the first verify read and
// loses it on the immediate re-read (resurrection / stale
// replica): one read must not confirm.
func TestReview20261225PostStateFlapNeverConfirms(t *testing.T) {
	// Verify script: admin pre absent,absent; admin post
	// present,absent (flap on the baseline leg itself).
	l := &flapLab{verifySeq: []bool{false, false, true, false}}
	srv := httptest.NewServer(l.handler())
	defer srv.Close()
	res, err := Run(context.Background(), flapInput(srv))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict == oracle.Confirmed || res.Decision.Reportable {
		t.Fatalf("decision = %+v, must not confirm over a flapping post-state", res.Decision)
	}
	if res.CleanupVerified {
		t.Fatalf("cleanup verified over a flapping post-state: %q", res.CleanupDetail)
	}
}

// Cleanup read-back: first read shows the reset, the
// immediate re-read shows the effect back. One stale read
// must not verify cleanup.
func TestReview20261225CleanupFlapNeverVerifies(t *testing.T) {
	l := &flapLab{promoted: true, verifySeq: []bool{false, true}}
	srv := httptest.NewServer(l.handler())
	defer srv.Close()
	in := flapInput(srv)
	p := &probe{in: in, cleanupOK: true}
	p.restore(context.Background(), "test leg", "", in.ExpectContains)
	if p.cleanupOK {
		t.Fatalf("cleanup verified over disagreeing read-backs: %v", p.cleanup)
	}
	if !strings.Contains(strings.Join(p.cleanup, "; "), "CLEANUP FAILED") {
		t.Fatalf("cleanup detail = %v", p.cleanup)
	}
}

// Reflection control answered 429 never tested echo: a
// response-proof confirmation must not ride on it.
func TestReview20261225ReflectionThrottledNeverConfirms(t *testing.T) {
	_, srv0, marker, _ := setup(t)
	_ = srv0
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/users", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"users":[{"note":%q}]}`, marker)
	})
	mux.HandleFunc("/b0la-negative-control", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"error":"rate limited"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res, err := Run(context.Background(), readInput(srv, "/admin/users", marker))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict == oracle.Confirmed || res.Decision.Reportable {
		t.Fatalf("decision = %+v, must not confirm with a throttled reflection control", res.Decision)
	}
}
