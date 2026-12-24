package bfla

// Adversarial review lane V (2026-12-24): bound wiring
// end to end. Lane F pinned the cache-buster and
// method-override/tunnel refusals on the recorded
// request; this file pins the per-mode verdict table
// through Run (binding attested only on a reportable
// pair), swapped function/object/proof second runs
// downgrading a real confirmed candidate, templated
// marker fold-back from the URL path, and the
// verify/restore legs carrying the same tunnel/override
// refusals as the action leg — a GET admin read-back
// with ?_method=DELETE is a destructive function, not
// a read-back, and state mode runs with writes opted
// in, so the engine gate alone does not stop it.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Per-mode verdicts through the bound wiring: a
// confirmed pair carries the function-binding
// attestation in its reason; defended/public/partial
// pairs never do (binding is checked only on a
// reportable pair and never upgrades one).
func TestBoundReviewModeTable(t *testing.T) {
	_, srv, marker, private := setup(t)

	partialHits := 0
	var partialMu sync.Mutex
	partial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b0la-negative-control" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !isAuthed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !isAdmin(r) {
			partialMu.Lock()
			partialHits++
			n := partialHits
			partialMu.Unlock()
			if n > 1 {
				// Fixed after the first low run: the
				// second clean run is refused.
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
		}
		fmt.Fprintf(w, `{"report":%q}`, reviewPrivate)
	}))
	t.Cleanup(partial.Close)

	state := func(prefix string) Input {
		return Input{
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request: models.Exchange{
				Method: "POST", URL: srv.URL + prefix + "/admin/widgets",
				RequestBody: `{"name":"{{marker}}"}`,
			},
			VerifyURL: srv.URL + prefix + "/admin/widgets-list",
			Restore:   &models.Exchange{Method: "DELETE", URL: srv.URL + prefix + "/admin/widgets/{{marker}}"},
		}
	}
	fixed := func(prefix string) Input {
		return Input{
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request:        models.Exchange{Method: "POST", URL: srv.URL + prefix + "/admin/promote", RequestBody: `{}`},
			ExpectContains: "promoted-" + "role-value",
			VerifyURL:      srv.URL + prefix + "/admin/state",
			Restore:        &models.Exchange{Method: "POST", URL: srv.URL + prefix + "/admin/demote", RequestBody: `{}`},
		}
	}
	privateIn := readInput(srv, "/vuln/admin/users", "")
	privateIn.ExpectContains = private

	for _, tc := range []struct {
		name       string
		in         Input
		verdict    oracle.Verdict
		rule       string
		reportable bool
		repro      int
	}{
		{"vuln read canary", readInput(srv, "/vuln/admin/users", marker),
			oracle.Confirmed, RulePrivilegedProof, true, 2},
		{"vuln read private", privateIn,
			oracle.Confirmed, RulePrivilegedProof, true, 2},
		{"defended read", readInput(srv, "/safe/admin/users", marker),
			oracle.NotConfirmed, RuleRefused, false, 0},
		{"public read", readInput(srv, "/public/admin/users", marker),
			oracle.Inconclusive, RulePublicAccess, false, 0},
		{"partial read fixed on run 2", reviewInput(partial, "/admin/report"),
			oracle.Inconclusive, RuleNotReproduced, false, 1},
		{"vuln state templated", state("/vuln"),
			oracle.Confirmed, RuleStateEffect, true, 2},
		{"defended state templated", state("/safe"),
			oracle.NotConfirmed, RuleNoProof, false, 0},
		{"vuln fixed effect", fixed("/vuln"),
			oracle.Confirmed, RuleStateEffect, true, 2},
		{"defended fixed effect", fixed("/safe"),
			oracle.NotConfirmed, RuleNoProof, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Run(context.Background(), tc.in)
			if err != nil {
				t.Fatal(err)
			}
			d := res.Decision
			if d.Verdict != tc.verdict || d.Rule != tc.rule ||
				d.Reportable != tc.reportable || d.Reproductions != tc.repro {
				t.Fatalf("decision = %+v, want %s/%s reportable=%v repro=%d",
					d, tc.verdict, tc.rule, tc.reportable, tc.repro)
			}
			bound := strings.Contains(d.Reason, "function binding matched")
			if bound != tc.reportable {
				t.Fatalf("binding attestation present=%v, want %v: %q",
					bound, tc.reportable, d.Reason)
			}
			if tc.name == "vuln read private" &&
				!strings.Contains(d.Reason, "proof-value binding matched") {
				t.Fatalf("private proof binding not attested: %q", d.Reason)
			}
		})
	}
}

// Swapped second runs: inside Run both low legs invoke
// the one recorded request by construction, so a swap
// can only be offered to the binder by re-pairing a
// real confirmed candidate (as lane P did for
// GraphQL). Every swap downgrades with its named rule;
// equivalent spellings still bind; a defended pair is
// never upgraded by identical binding material.
func TestBoundReviewSwappedSecondRunDowngrades(t *testing.T) {
	proof := reviewPrivate
	candidate := JudgeRun(RunObservation{
		AdminLabel: "admin", LowLabel: "bob", Method: "GET",
		ProofKind: ProofPrivate, ProofHash: hashOf(proof), BaselineOK: true,
		Low:    legObs{Status: 200, ProofPresent: true},
		Unauth: legObs{Status: 401},
	})
	if candidate.Verdict != oracle.Confirmed {
		t.Fatalf("candidate = %+v", candidate)
	}
	first := oracle.FunctionBoundRun{
		Decision: candidate, Method: "GET",
		FunctionURL:    "http://127.0.0.1:8080/admin/users/1?view=full",
		ProofValueHash: hashOf(proof),
	}
	second := func(mutate func(*oracle.FunctionBoundRun)) oracle.FunctionBoundRun {
		r := first
		mutate(&r)
		return r
	}

	for _, tc := range []struct {
		name string
		run  oracle.FunctionBoundRun
		rule string // "" = still reportable
	}{
		{"identical", second(func(r *oracle.FunctionBoundRun) {}), ""},
		{"trailing slash folds", second(func(r *oracle.FunctionBoundRun) {
			r.FunctionURL = "http://127.0.0.1:8080/admin/users/1/?view=full"
		}), ""},
		{"fresh cache-buster tolerated", second(func(r *oracle.FunctionBoundRun) {
			r.FunctionURL += "&b0la_cache_buster=123456789-2"
		}), ""},
		{"swapped method", second(func(r *oracle.FunctionBoundRun) {
			r.Method = "DELETE"
		}), oracle.RuleFunctionBindingMismatch},
		{"swapped route template", second(func(r *oracle.FunctionBoundRun) {
			r.FunctionURL = "http://127.0.0.1:8080/account/users/1?view=full"
		}), oracle.RuleFunctionBindingMismatch},
		{"swapped object under same template", second(func(r *oracle.FunctionBoundRun) {
			r.FunctionURL = "http://127.0.0.1:8080/admin/users/2?view=full"
		}), oracle.RuleFunctionBindingMismatch},
		{"swapped query value", second(func(r *oracle.FunctionBoundRun) {
			r.FunctionURL = "http://127.0.0.1:8080/admin/users/1?view=summary"
		}), oracle.RuleFunctionBindingMismatch},
		{"swapped port", second(func(r *oracle.FunctionBoundRun) {
			r.FunctionURL = "http://127.0.0.1:9090/admin/users/1?view=full"
		}), oracle.RuleFunctionBindingMismatch},
		{"swapped proof value", second(func(r *oracle.FunctionBoundRun) {
			r.ProofValueHash = hashOf("some-other-private-value")
		}), oracle.RuleProofValueMismatch},
		{"proof unbound on run 2", second(func(r *oracle.FunctionBoundRun) {
			r.ProofValueHash = ""
		}), oracle.RuleProofValueUnbound},
		{"unbindable URL", second(func(r *oracle.FunctionBoundRun) {
			r.FunctionURL = "/admin/users/1"
		}), oracle.RuleFunctionBindingUnbound},
		{"unknown method", second(func(r *oracle.FunctionBoundRun) {
			r.Method = "PURGE"
		}), oracle.RuleFunctionBindingUnbound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := oracle.ConfirmTwiceFunction(first, tc.run)
			if tc.rule == "" {
				if !out.Decision.Reportable || out.Decision.Reproductions != 2 {
					t.Fatalf("want reportable x2, got %+v", out.Decision)
				}
				return
			}
			if out.Decision.Reportable || out.Decision.Verdict != oracle.Inconclusive ||
				out.Decision.Rule != tc.rule || out.Decision.Reproductions != 1 {
				t.Fatalf("want INCONCLUSIVE %s repro 1, got %+v", tc.rule, out.Decision)
			}
		})
	}

	// Defended pair + identical binding material stays
	// NOT_CONFIRMED: binding never upgrades.
	defended := JudgeRun(RunObservation{
		AdminLabel: "admin", LowLabel: "bob", Method: "GET",
		ProofKind: ProofPrivate, ProofHash: hashOf(proof), BaselineOK: true,
		Low:    legObs{Status: 403},
		Unauth: legObs{Status: 401},
	})
	run := first
	run.Decision = defended
	out := oracle.ConfirmTwiceFunction(run, run)
	if out.Decision.Verdict != oracle.NotConfirmed || out.Decision.Reportable {
		t.Fatalf("defended pair upgraded: %+v", out.Decision)
	}
}

// Templated marker riding in the URL path: each low
// leg plants a fresh marker, fold-back to {{marker}}
// binds the template, and the pair confirms with
// cleanup verified. ProofHash attests the first low
// leg's marker only (documented limit): the second
// leg's attribution is its own verify read-back, not
// the proof hash.
func TestBoundReviewTemplatedMarkerInPath(t *testing.T) {
	var mu sync.Mutex
	widgets := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/admin/widgets/") && r.Method == "POST":
			if !isAuthed(r) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			widgets[strings.TrimPrefix(r.URL.Path, "/admin/widgets/")] = true
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"created":true}`)
		case strings.HasPrefix(r.URL.Path, "/admin/widgets/") && r.Method == "DELETE":
			if !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			delete(widgets, strings.TrimPrefix(r.URL.Path, "/admin/widgets/"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/admin/widgets-list":
			if !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			names := make([]string, 0, len(widgets))
			for n := range widgets {
				names = append(names, n)
			}
			mu.Unlock()
			fmt.Fprintf(w, `{"widgets":%q}`, strings.Join(names, ","))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	res, err := Run(context.Background(), Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:   models.Exchange{Method: "POST", URL: srv.URL + "/admin/widgets/{{marker}}"},
		VerifyURL: srv.URL + "/admin/widgets-list",
		Restore:   &models.Exchange{Method: "DELETE", URL: srv.URL + "/admin/widgets/{{marker}}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable ||
		!strings.Contains(res.Decision.Reason, "function binding matched") {
		t.Fatalf("decision = %+v", res.Decision)
	}
	if !res.CleanupVerified {
		t.Fatalf("cleanup not verified: %q", res.CleanupDetail)
	}
	markerOf := func(u string) string {
		i := strings.Index(u, "b0la-canary-")
		if i < 0 {
			t.Fatalf("no marker in leg URL %q", u)
		}
		return u[i:]
	}
	low1, low2 := markerOf(res.LowFirst.Exchange.URL), markerOf(res.LowSecond.Exchange.URL)
	if low1 == low2 {
		t.Fatal("low legs planted the same marker; attribution is not per-leg")
	}
	if res.ProofHash != hashOf(low1) || res.Decision.MarkerHash != hashOf(low1) {
		t.Fatalf("ProofHash/MarkerHash = %s/%s, want hash of first low marker",
			res.ProofHash, res.Decision.MarkerHash)
	}
	if strings.Contains(res.Decision.Reason, low1) || strings.Contains(res.Decision.Reason, low2) {
		t.Fatal("raw marker in decision reason")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(widgets) != 0 {
		t.Fatalf("widgets left behind: %v", widgets)
	}
}

// Verify/restore legs invoke functions too: a tunnel
// or override naming a different verb than the leg's
// recorded method must refuse before any traffic,
// exactly as on the action leg. State mode opts into
// writes, so the engine's write gate does not cover
// a tunnelled verify read-back.
func TestBoundReviewVerifyRestoreTunnelRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	base := func() Input {
		return Input{
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request: models.Exchange{
				Method: "POST", URL: srv.URL + "/vuln/admin/widgets",
				RequestBody: `{"name":"{{marker}}"}`,
			},
			VerifyURL: srv.URL + "/vuln/admin/widgets-list",
			Restore:   &models.Exchange{Method: "DELETE", URL: srv.URL + "/vuln/admin/widgets/{{marker}}"},
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
	}{
		{"verify query tunnel", func(in *Input) {
			in.VerifyURL += "?_method=DELETE"
		}},
		{"verify matrix tunnel", func(in *Input) {
			in.VerifyURL += ";_method=DELETE"
		}},
		{"verify method_override tunnel", func(in *Input) {
			in.VerifyURL += "?method_override=POST"
		}},
		{"restore url tunnel", func(in *Input) {
			in.Restore.URL += "?_method=POST"
		}},
		{"restore body tunnel", func(in *Input) {
			in.Restore.RequestBody = "_method=POST"
		}},
		{"restore json body tunnel", func(in *Input) {
			in.Restore.RequestBody = `{"_method":"POST"}`
		}},
		{"restore override header", func(in *Input) {
			in.Restore.RequestHeaders = []models.HeaderRecord{
				{Name: "X-HTTP-Method-Override", Present: true, Value: "POST"},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base()
			tc.mutate(&in)
			_, err := Run(context.Background(), in)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("want ErrInvalidInput before traffic, got %v", err)
			}
		})
	}

	// Same-verb tunnels name the leg's own function and
	// stay valid, mirroring the action leg.
	in := base()
	in.VerifyURL += "?_method=GET"
	in.Restore.URL += "?_method=DELETE"
	if err := in.validate(); err != nil {
		t.Fatalf("same-verb verify/restore tunnels must stay valid: %v", err)
	}
}
