package bfla

// Wave2 lane G (2026-12-25): oracle.FunctionBoundRun
// gained RequestBodyHash (lane A) — a POST function
// carries its target object in the body, so
// POST /admin/delete {"id":1} vs {"id":2} is the same
// method+URL acting on a different object. These tests
// pin the bfla caller wiring: both low legs pass the
// hash of the placeholder-folded body they actually
// sent, so a swapped body object downgrades instead of
// confirming as one finding, while legitimate same-body
// runs — fixed body, empty body under a cache-busted
// fresh leg, and a templated canary folded back to
// {{marker}} — still confirm with the body binding
// attested in the reason (hash only, never the raw body).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Same-body POST response proof: the body object is
// bound and attested; the raw body never enters the
// reason.
func TestBodyBoundSameBodyPostConfirms20261225(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b0la-negative-control" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !isAuthed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"deleted":true,"note":%q}`, reviewPrivate)
	}))
	t.Cleanup(srv.Close)

	res, err := Run(context.Background(), Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{
			Method: "POST", URL: srv.URL + "/admin/delete",
			RequestBody: `{"id":1}`,
		},
		ExpectContains: reviewPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	d := res.Decision
	if d.Verdict != oracle.Confirmed || !d.Reportable || d.Reproductions != 2 {
		t.Fatalf("decision = %+v, want CONFIRMED reportable x2", d)
	}
	if !strings.Contains(d.Reason, "request-body binding matched") {
		t.Fatalf("request-body binding not attested: %q", d.Reason)
	}
	if strings.Contains(d.Reason, `{"id":1}`) {
		t.Fatalf("raw request body in decision reason: %q", d.Reason)
	}
	if res.LowFirst.Exchange.RequestBody != `{"id":1}` ||
		res.LowSecond.Exchange.RequestBody != `{"id":1}` {
		t.Fatalf("low leg bodies = %q / %q",
			res.LowFirst.Exchange.RequestBody, res.LowSecond.Exchange.RequestBody)
	}
}

// Empty-body GET read: the fresh second leg carries a
// cache-buster in the URL; the (empty) body still binds
// on both legs and the pair confirms.
func TestBodyBoundEmptyBodyCacheBusterConfirms20261225(t *testing.T) {
	_, srv, marker, _ := setup(t)
	res, err := Run(context.Background(), readInput(srv, "/vuln/admin/users", marker))
	if err != nil {
		t.Fatal(err)
	}
	d := res.Decision
	if d.Verdict != oracle.Confirmed || !d.Reportable || d.Reproductions != 2 {
		t.Fatalf("decision = %+v, want CONFIRMED reportable x2", d)
	}
	if !strings.Contains(res.LowSecond.Exchange.URL, "b0la_cache_buster=") {
		t.Fatalf("second leg not cache-busted, test does not pin the fresh leg: %q",
			res.LowSecond.Exchange.URL)
	}
	if !strings.Contains(d.Reason, "request-body binding matched") {
		t.Fatalf("request-body binding not attested: %q", d.Reason)
	}
}

// Templated canary in the body: each low leg plants a
// fresh marker, the fold back to {{marker}} binds the
// body template, and the pair confirms. Without the
// fold the two raw bodies differ and this would
// downgrade — the fold is what is pinned here.
func TestBodyBoundTemplatedMarkerBodyConfirms20261225(t *testing.T) {
	_, srv, _, _ := setup(t)
	res, err := Run(context.Background(), Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{
			Method: "POST", URL: srv.URL + "/vuln/admin/widgets",
			RequestBody: `{"name":"{{marker}}"}`,
		},
		VerifyURL: srv.URL + "/vuln/admin/widgets-list",
		Restore:   &models.Exchange{Method: "DELETE", URL: srv.URL + "/vuln/admin/widgets/{{marker}}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := res.Decision
	if d.Verdict != oracle.Confirmed || !d.Reportable || d.Reproductions != 2 {
		t.Fatalf("decision = %+v, want CONFIRMED reportable x2", d)
	}
	if !strings.Contains(d.Reason, "request-body binding matched") {
		t.Fatalf("request-body binding not attested: %q", d.Reason)
	}
	b1, b2 := res.LowFirst.Exchange.RequestBody, res.LowSecond.Exchange.RequestBody
	if b1 == b2 {
		t.Fatalf("low legs planted the same marker body %q; attribution is not per-leg", b1)
	}
	if strings.Contains(d.Reason, "b0la-canary-") {
		t.Fatalf("raw marker in decision reason: %q", d.Reason)
	}
	if !res.CleanupVerified {
		t.Fatalf("cleanup not verified: %q", res.CleanupDetail)
	}
}

// Swapped body object: inside Run both low legs invoke
// the one recorded request by construction, so a swap
// can only be offered to the binder by re-pairing a
// real confirmed candidate with the body hashes Run
// would compute (boundBodyHash over each leg's sent
// body). POST /admin/delete {"id":1} vs {"id":2} must
// downgrade with the named request-binding rule, never
// confirm as one finding; the same body, and a
// templated body differing only in its fresh marker,
// still bind. A body hash dropped on one leg is
// unbound, not silently unbound-and-confirmed.
func TestBodyBoundSwappedBodyDowngrades20261225(t *testing.T) {
	candidate := JudgeRun(RunObservation{
		AdminLabel: "admin", LowLabel: "bob", Method: "POST",
		ProofKind: ProofPrivate, ProofHash: hashOf(reviewPrivate), BaselineOK: true,
		Low:    legObs{Status: 200, ProofPresent: true},
		Unauth: legObs{Status: 401},
	})
	if candidate.Verdict != oracle.Confirmed {
		t.Fatalf("candidate = %+v", candidate)
	}
	run := func(body, marker string) oracle.FunctionBoundRun {
		return oracle.FunctionBoundRun{
			Decision: candidate, Method: "POST",
			FunctionURL:     "http://127.0.0.1:8080/admin/delete",
			ProofValueHash:  hashOf(reviewPrivate),
			RequestBodyHash: boundBodyHash(body, marker),
		}
	}
	first := run(`{"id":1}`, "")

	for _, tc := range []struct {
		name   string
		second oracle.FunctionBoundRun
		rule   string // "" = still reportable
	}{
		{"same body object", run(`{"id":1}`, ""), ""},
		{"swapped body object", run(`{"id":2}`, ""),
			oracle.RuleRequestBindingMismatch},
		{"body dropped on run 2", run(``, ""),
			oracle.RuleRequestBindingMismatch},
		{"re-serialised body", run(`{"id": 1}`, ""),
			oracle.RuleRequestBindingMismatch},
		{"body hash unbound on run 2", func() oracle.FunctionBoundRun {
			r := run(`{"id":1}`, "")
			r.RequestBodyHash = ""
			return r
		}(), oracle.RuleRequestBindingUnbound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := oracle.ConfirmTwiceFunction(first, tc.second)
			if tc.rule == "" {
				if !out.Decision.Reportable || out.Decision.Reproductions != 2 {
					t.Fatalf("want reportable x2, got %+v", out.Decision)
				}
				if !strings.Contains(out.Decision.Reason, "request-body binding matched") {
					t.Fatalf("request-body binding not attested: %q", out.Decision.Reason)
				}
				return
			}
			if out.Decision.Reportable || out.Decision.Verdict != oracle.Inconclusive ||
				out.Decision.Rule != tc.rule || out.Decision.Reproductions != 1 {
				t.Fatalf("want INCONCLUSIVE %s repro 1, got %+v", tc.rule, out.Decision)
			}
			if strings.Contains(out.Decision.Reason, `{"id":`) {
				t.Fatalf("raw request body in decision reason: %q", out.Decision.Reason)
			}
		})
	}

	// Templated bodies: fresh marker per leg folds away,
	// but a swapped object beside the marker still
	// downgrades — the fold must not mask the swap.
	markerA := "b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	markerB := "b0la-canary-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	templatedFirst := run(`{"name":"`+markerA+`","id":1}`, markerA)
	out := oracle.ConfirmTwiceFunction(templatedFirst,
		run(`{"name":"`+markerB+`","id":1}`, markerB))
	if !out.Decision.Reportable || out.Decision.Reproductions != 2 {
		t.Fatalf("templated same-template bodies must bind, got %+v", out.Decision)
	}
	out = oracle.ConfirmTwiceFunction(templatedFirst,
		run(`{"name":"`+markerB+`","id":2}`, markerB))
	if out.Decision.Reportable || out.Decision.Rule != oracle.RuleRequestBindingMismatch {
		t.Fatalf("templated swapped-object body must downgrade, got %+v", out.Decision)
	}

	// Helper pins: empty body is a real supplied digest
	// (never "" = not supplied), marker-only differences
	// fold equal, object differences do not.
	if boundBodyHash("", "") == "" ||
		boundBodyHash("", "") != oracle.RequestBodyHash("") {
		t.Fatal("empty body must hash to the supplied empty digest")
	}
	if boundBodyHash(`{"name":"`+markerA+`"}`, markerA) !=
		oracle.RequestBodyHash(`{"name":"{{marker}}"}`) {
		t.Fatal("marker fold must restore the recorded template before hashing")
	}
	if boundBodyHash(`{"id":1}`, "") == boundBodyHash(`{"id":2}`, "") {
		t.Fatal("different body objects must hash differently")
	}
}
