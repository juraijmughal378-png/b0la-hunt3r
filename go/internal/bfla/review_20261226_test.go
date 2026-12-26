package bfla

// Adversarial review 2026-12-26 (wave 2): false-CONFIRMED /
// false-enforced function-level shapes not covered by the
// 2026-12-25 lane.
//
// Holes pinned here:
//   - JSON tunnel keys spelled with \uXXXX escapes and
//     array values, and tunnel names other frameworks
//     honour (x-http-method-override / http_method_override
//     as form or JSON fields), slipped the bound-function
//     gate on the action and restore legs: the invoked
//     function differed from the bound method.
//   - a low-privilege leg answered 401 (expired/invalid low
//     session) judged NOT_CONFIRMED in every proof mode:
//     the endpoint never judged the low identity's function
//     rights, and the shell repeats identically on run 2
//     (mirrors stateverify/oracle's 401 systematic rule).
//     Response-proof legs answered 202/206 with no proof
//     likewise judged NOT_CONFIRMED, and an unauthenticated
//     control answered 202 was a "clean" control.
//   - GraphQL mutation carriers on legs bound as reads:
//     the admin verify URL (?query=mutation{...}), a GET
//     restore and a GET action each execute a mutation
//     while the verdict binds a read function and no write
//     opt-in is earned.
//   - cleanup honesty: a pre-state already effected /
//     unreadable, and a state action answered 202 with no
//     verified effect, both left CleanupVerified true
//     beside "manual check" / pending-effect detail.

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

func TestReview20261226TunnelSpellingsRefusedBeforeTraffic(t *testing.T) {
	for name, body := range map[string]string{
		"unicode-escaped key":  `{"\u005fmethod":"DELETE"}`,
		"array value":          `{"_method":["DELETE"]}`,
		"override form name":   `x-http-method-override=DELETE`,
		"http_method_override": `http_method_override=DELETE`,
		"json override name":   `{"x-http-method-override":"DELETE"}`,
	} {
		t.Run("action "+name, func(t *testing.T) {
			_, srv, marker, _ := setup(t)
			in := readInput(srv, "/vuln/admin/users", marker)
			in.Request.Method = "PUT"
			in.Request.RequestBody = body
			in.Engine = engine(true)
			if err := in.validate(); err == nil {
				t.Fatal("action tunnel spelling accepted")
			}
		})
		t.Run("restore "+name, func(t *testing.T) {
			_, srv, _, _ := setup(t)
			restore := models.Exchange{Method: "PUT", URL: srv.URL + "/vuln/admin/demote", RequestBody: body}
			in := Input{
				Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
				Request:        models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/promote", RequestBody: `{}`},
				ExpectContains: "promoted-" + "role-value",
				VerifyURL:      srv.URL + "/vuln/admin/state",
				Restore:        &restore,
			}
			if err := in.validate(); err == nil {
				t.Fatal("restore tunnel spelling accepted")
			}
		})
	}
}

func TestReview20261226Low401NeverDefended(t *testing.T) {
	for _, kind := range []string{ProofCanary, ProofPrivate, ProofState, ProofNone} {
		obs := RunObservation{
			AdminLabel: "admin", LowLabel: "bob", Method: "POST",
			ProofKind: kind, ProofHash: hashOf("proof"), BaselineOK: true,
			Low:    legObs{Status: 401},
			Unauth: legObs{Status: 401},
		}
		if d := JudgeRun(obs); d.Verdict != oracle.Inconclusive {
			t.Errorf("%s low 401: got %+v, want INCONCLUSIVE (session shell, not enforcement)", kind, d)
		}
	}
	// Response-proof async/partial shells with no proof.
	for _, status := range []int{202, 206} {
		obs := RunObservation{
			AdminLabel: "admin", LowLabel: "bob", Method: "GET",
			ProofKind: ProofCanary, ProofHash: hashOf("proof"), BaselineOK: true,
			Low:    legObs{Status: status},
			Unauth: legObs{Status: 401},
		}
		if d := JudgeRun(obs); d.Verdict != oracle.Inconclusive {
			t.Errorf("response proof low %d no proof: got %+v, want INCONCLUSIVE", status, d)
		}
	}
	// Unauthenticated control answered 202 never judged
	// public access.
	for _, kind := range []string{ProofCanary, ProofState} {
		obs := RunObservation{
			AdminLabel: "admin", LowLabel: "bob", Method: "GET",
			ProofKind: kind, ProofHash: hashOf("proof"), BaselineOK: true,
			Low:    legObs{Status: 200, ProofPresent: true, EffectPresent: true},
			Unauth: legObs{Status: 202},
		}
		if d := JudgeRun(obs); d.Verdict != oracle.Inconclusive || d.Rule != RuleControlFailed {
			t.Errorf("%s unauth 202: got %+v, want INCONCLUSIVE/%s", kind, d, RuleControlFailed)
		}
	}
	// Positive controls: genuine refusal stays NOT_CONFIRMED,
	// genuine proof with a 401 unauth control still confirms.
	obs := RunObservation{
		AdminLabel: "admin", LowLabel: "bob", Method: "GET",
		ProofKind: ProofCanary, ProofHash: hashOf("proof"), BaselineOK: true,
		Low:    legObs{Status: 403},
		Unauth: legObs{Status: 401},
	}
	if d := JudgeRun(obs); d.Verdict != oracle.NotConfirmed {
		t.Errorf("low 403: got %+v, want NOT_CONFIRMED", d)
	}
	obs.Low = legObs{Status: 200, ProofPresent: true}
	if d := JudgeRun(obs); d.Verdict != oracle.Confirmed {
		t.Errorf("low proof, unauth 401: got %+v, want CONFIRMED candidate", d)
	}
}

func TestReview20261226GraphQLMutationCarrierOnReadLegsRefused(t *testing.T) {
	mutation := "?query=mutation%7BdeleteUser%7D"
	_, srv, marker, _ := setup(t)

	// Verify URL is bound as an admin GET read-back.
	restore := models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/demote", RequestBody: `{}`}
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/promote", RequestBody: `{}`},
		ExpectContains: "promoted-" + "role-value",
		VerifyURL:      srv.URL + "/graphql" + mutation,
		Restore:        &restore,
	}
	if err := in.validate(); err == nil {
		t.Fatal("verify URL GraphQL mutation carrier accepted")
	}
	// Persisted-operation carrier on the verify leg.
	in.VerifyURL = srv.URL + "/graphql?doc_id=abc123"
	if err := in.validate(); err == nil {
		t.Fatal("verify URL persisted-query carrier accepted")
	}
	// Matrix carrier on the verify leg.
	in.VerifyURL = srv.URL + "/graphql;query=mutation%7BdeleteUser%7D"
	if err := in.validate(); err == nil {
		t.Fatal("verify URL matrix mutation carrier accepted")
	}

	// GET action carrying a mutation: bound as a read
	// function, earns no write opt-in.
	get := readInput(srv, "/graphql"+mutation, marker)
	if err := get.validate(); err == nil {
		t.Fatal("GET action GraphQL mutation carrier accepted")
	}
	get.Request.URL = srv.URL + "/graphql"
	get.Request.RequestBody = `{"query":"mutation { deleteUser }"}`
	if err := get.validate(); err == nil {
		t.Fatal("GET action GraphQL mutation body accepted")
	}

	// GET restore carrying a mutation.
	getRestore := models.Exchange{Method: "GET", URL: srv.URL + "/graphql" + mutation}
	in.VerifyURL = srv.URL + "/vuln/admin/state"
	in.Restore = &getRestore
	if err := in.validate(); err == nil {
		t.Fatal("GET restore GraphQL mutation carrier accepted")
	}

	// Positive control: a GraphQL query document on a GET
	// action is a read function and stays allowed.
	ok := readInput(srv, "/graphql?query=%7Bme%7D", marker)
	if err := ok.validate(); err != nil {
		t.Fatalf("GET GraphQL query action refused: %v", err)
	}
}

// asyncLab26: promote answers 202 and never effects;
// state read-back is admin-only and stable.
type asyncLab26 struct {
	mu       sync.Mutex
	promoted bool
}

func (l *asyncLab26) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/promote", func(w http.ResponseWriter, r *http.Request) {
		if isAdmin(r) {
			l.mu.Lock()
			l.promoted = true
			l.mu.Unlock()
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"status":"accepted"}`)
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
		defer l.mu.Unlock()
		if l.promoted {
			fmt.Fprint(w, `{"role":"promoted-role-value"}`)
		} else {
			fmt.Fprint(w, `{"role":"user"}`)
		}
	})
	return mux
}

func TestReview20261226CleanupHonesty(t *testing.T) {
	t.Run("async 202 no effect", func(t *testing.T) {
		l := &asyncLab26{}
		srv := httptest.NewServer(l.handler())
		defer srv.Close()
		restore := models.Exchange{Method: "POST", URL: srv.URL + "/admin/demote", RequestBody: `{}`}
		res, err := Run(context.Background(), Input{
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request:        models.Exchange{Method: "POST", URL: srv.URL + "/admin/promote", RequestBody: `{}`},
			ExpectContains: "promoted-" + "role-value",
			VerifyURL:      srv.URL + "/admin/state",
			Restore:        &restore,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Verdict == oracle.Confirmed || res.Decision.Reportable {
			t.Fatalf("decision = %+v, must not confirm an async no-effect", res.Decision)
		}
		if res.CleanupVerified {
			t.Fatalf("cleanup verified over pending async actions: %q", res.CleanupDetail)
		}
	})

	t.Run("pre-state already effected", func(t *testing.T) {
		// flapLab from the 2026-12-25 lane: verify script
		// present,present before the admin action.
		l := &flapLab{promoted: true}
		srv := httptest.NewServer(l.handler())
		defer srv.Close()
		res, err := Run(context.Background(), flapInput(srv))
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Verdict == oracle.Confirmed || res.Decision.Reportable {
			t.Fatalf("decision = %+v, must not confirm", res.Decision)
		}
		if res.CleanupVerified {
			t.Fatalf("cleanup verified over an already-effected pre-state: %q", res.CleanupDetail)
		}
		if !strings.Contains(res.CleanupDetail, "manual") {
			t.Fatalf("cleanup detail = %q", res.CleanupDetail)
		}
	})
}

// Positive controls: a genuine state effect still confirms
// twice with verified cleanup, and a defended function
// still judges NOT_CONFIRMED.
func TestReview20261226GenuineStateEffectStillConfirms(t *testing.T) {
	_, srv, _, _ := setup(t)
	stateInput := func(prefix string) Input {
		restore := models.Exchange{Method: "POST", URL: srv.URL + prefix + "/admin/demote", RequestBody: `{}`}
		return Input{
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request:        models.Exchange{Method: "POST", URL: srv.URL + prefix + "/admin/promote", RequestBody: `{}`},
			ExpectContains: "promoted-" + "role-value",
			VerifyURL:      srv.URL + prefix + "/admin/state",
			Restore:        &restore,
		}
	}
	res, err := Run(context.Background(), stateInput("/vuln"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable {
		t.Fatalf("decision = %+v, want CONFIRMED reportable", res.Decision)
	}
	if !res.CleanupVerified {
		t.Fatalf("cleanup: %q", res.CleanupDetail)
	}
	res, err = Run(context.Background(), stateInput("/safe"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed {
		t.Fatalf("defended decision = %+v, want NOT_CONFIRMED", res.Decision)
	}
}
