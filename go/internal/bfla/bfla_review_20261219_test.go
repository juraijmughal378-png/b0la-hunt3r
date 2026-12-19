package bfla

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Adversarial review 2026-12-19: function-level proof
// binding, ConfirmTwice compatibility (rule/field),
// unauthenticated/reflection controls, class labelling
// and secret leakage. Fixture secrets are assembled at
// runtime from plain parts.

func reviewObs(kind string) RunObservation {
	obs := RunObservation{
		AdminLabel: "admin", LowLabel: "bob", Method: "GET",
		ProofKind: kind, ProofHash: strings.Repeat("c", 64),
		BaselineOK: true,
		Unauth:     legObs{Status: 401},
	}
	switch kind {
	case ProofState:
		obs.Low = legObs{Status: 201, EffectPresent: true}
	case ProofNone:
		obs.Low = legObs{Status: 200, ProofPresent: true}
	default:
		obs.Low = legObs{Status: 200, ProofPresent: true}
	}
	return obs
}

// Every proof kind must bind into ConfirmTwice the way
// the oracle expects: canary/state by marker hash,
// private-value by bound field (no marker hash, so
// evidence never mislabels it a canary), and a single
// run is never reportable.
func TestReviewConfirmTwiceCompatibilityPerProofKind(t *testing.T) {
	for _, kind := range []string{ProofCanary, ProofPrivate, ProofState} {
		one := JudgeRun(reviewObs(kind))
		if one.Verdict != oracle.Confirmed || one.Reportable {
			t.Fatalf("%s single run: %+v", kind, one)
		}
		if one.Class != oracle.ClassFunctionLevel {
			t.Fatalf("%s class = %s, want function_level", kind, one.Class)
		}
		two := oracle.ConfirmTwice(one, JudgeRun(reviewObs(kind)))
		if !two.Reportable || two.Reproductions != 2 || two.Class != oracle.ClassFunctionLevel {
			t.Fatalf("%s twice: %+v", kind, two)
		}
		switch kind {
		case ProofPrivate:
			if one.Field != "expected_value" || one.MarkerHash != "" {
				t.Fatalf("private binding field=%q markerHash=%q", one.Field, one.MarkerHash)
			}
			if one.Rule != RulePrivilegedProof {
				t.Fatalf("private rule = %s", one.Rule)
			}
		case ProofCanary:
			if one.MarkerHash == "" || one.Field != "" || one.Rule != RulePrivilegedProof {
				t.Fatalf("canary binding: %+v", one)
			}
		case ProofState:
			if one.MarkerHash == "" || one.Field != "" || one.Rule != RuleStateEffect {
				t.Fatalf("state binding: %+v", one)
			}
		}
		if f, ok := two.Finding("GET /admin/users"); !ok ||
			!strings.HasPrefix(f.Title, "BFLA:") {
			t.Fatalf("%s finding = %+v ok=%v, want BFLA title", kind, f, ok)
		}
	}
	// No proof kind: even a ProofPresent flag confirms
	// nothing, twice or otherwise.
	none := JudgeRun(reviewObs(ProofNone))
	if none.Verdict == oracle.Confirmed || none.Reportable {
		t.Fatalf("proof-none confirmed: %+v", none)
	}
	// Unknown proof kinds never confirm.
	bogus := reviewObs("object_read")
	if d := JudgeRun(bogus); d.Verdict == oracle.Confirmed {
		t.Fatalf("unknown proof kind confirmed: %+v", d)
	}
}

// Two confirmations that differ in rule, hash, field,
// class or identity are not reproductions of one
// function-level finding.
func TestReviewConfirmTwiceMismatchNotReportable(t *testing.T) {
	base := JudgeRun(reviewObs(ProofCanary))
	mutations := map[string]func(oracle.Decision) oracle.Decision{
		"state rule":   func(d oracle.Decision) oracle.Decision { d.Rule = RuleStateEffect; return d },
		"other hash":   func(d oracle.Decision) oracle.Decision { d.MarkerHash = strings.Repeat("d", 64); return d },
		"empty hash":   func(d oracle.Decision) oracle.Decision { d.MarkerHash = ""; return d },
		"object class": func(d oracle.Decision) oracle.Decision { d.Class = oracle.ClassObjectRead; return d },
		"other admin":  func(d oracle.Decision) oracle.Decision { d.OwnerLabel = "root"; return d },
		"other low":    func(d oracle.Decision) oracle.Decision { d.AccessedAs = "mallory"; return d },
	}
	for name, mutate := range mutations {
		if d := oracle.ConfirmTwice(base, mutate(base)); d.Reportable || d.Verdict != oracle.Inconclusive {
			t.Errorf("%s: verdict=%s reportable=%v", name, d.Verdict, d.Reportable)
		}
	}
	priv := JudgeRun(reviewObs(ProofPrivate))
	other := priv
	other.Field = "other_value"
	if d := oracle.ConfirmTwice(priv, other); d.Reportable {
		t.Errorf("private field mismatch reportable: %+v", d)
	}
	// A response-proof run and a state-effect run of the
	// same function do not reproduce each other.
	state := JudgeRun(reviewObs(ProofState))
	if d := oracle.ConfirmTwice(base, state); d.Reportable {
		t.Errorf("canary+state reportable: %+v", d)
	}
}

// A control leg that never ran (zero value) or was
// skipped must not read as a clean control, in either
// proof mode; a low leg with no recorded response must
// not confirm on a proof flag alone.
func TestReviewUnrunControlsNeverConfirm(t *testing.T) {
	for _, kind := range []string{ProofCanary, ProofPrivate, ProofState} {
		obs := reviewObs(kind)
		obs.Unauth = legObs{} // control never ran
		if d := JudgeRun(obs); d.Verdict == oracle.Confirmed || d.Rule != RuleControlFailed {
			t.Errorf("%s zero unauth: %s/%s", kind, d.Verdict, d.Rule)
		}
		obs = reviewObs(kind)
		obs.Unauth = legObs{Skipped: true}
		if d := JudgeRun(obs); d.Verdict == oracle.Confirmed || d.Rule != RuleControlFailed {
			t.Errorf("%s skipped unauth: %s/%s", kind, d.Verdict, d.Rule)
		}
		obs = reviewObs(kind)
		obs.Low.Status = 0 // no response recorded
		if d := JudgeRun(obs); d.Verdict == oracle.Confirmed {
			t.Errorf("%s low status 0 confirmed: %+v", kind, d)
		}
	}
}

// Recorded headers that carry identity/role/credential
// material under names replay would send verbatim must
// be refused before traffic: replaying the admin's
// X-Role/X-JWT/X-Key as the low identity manufactures
// function-level proof.
func TestReviewRecordedIdentityHeadersRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	for _, name := range []string{
		"X-Role", "X-Roles", "X-JWT", "X-Signature", "X-Key",
		"X-Identity", "X-Principal", "X-OTP", "X-Private-Key",
		"X-Passphrase",
	} {
		in := hardeningInput(srv)
		in.Request.RequestHeaders = []models.HeaderRecord{
			{Name: name, Present: true, Value: "admin"}}
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("recorded %s accepted: %v", name, err)
		}
	}
	// Ordinary recorded headers stay allowed.
	for _, name := range []string{"Content-Type", "User-Agent", "X-Author-Id", "Accept"} {
		in := hardeningInput(srv)
		in.Request.RequestHeaders = []models.HeaderRecord{
			{Name: name, Present: true, Value: "ordinary"}}
		if err := in.validate(); err != nil {
			t.Errorf("recorded %s refused: %v", name, err)
		}
	}
	// The same credential under an X-JWT name on both
	// identities is a shared credential.
	in := hardeningInput(srv)
	shared := "shared-" + "fixture-value"
	in.Admin.AuthHeaders = map[string]string{"X-JWT": shared}
	in.Low.AuthHeaders = map[string]string{"X-JWT": shared}
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("shared X-JWT credential accepted: %v", err)
	}
}

// Identity auth material under an innocuous header name
// must not leak into leg traces, the decision reason or
// cleanup detail, and must be in RedactValues so
// evidence artefacts mask it too.
func TestReviewIdentityCredentialNeverLeaks(t *testing.T) {
	_, srv, marker, _ := setup(t)
	adminSecret := "admin-custom-" + "fixture-secret"
	lowSecret := "low-custom-" + "fixture-secret"
	in := readInput(srv, "/vuln/admin/users", marker)
	in.Admin.AuthHeaders["X-Custom"] = adminSecret
	in.Low.AuthHeaders["X-Custom"] = lowSecret
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable {
		t.Fatalf("decision = %+v", res.Decision)
	}
	for _, secret := range []string{adminSecret, lowSecret, marker} {
		if strings.Contains(res.Decision.Reason, secret) ||
			strings.Contains(res.CleanupDetail, secret) {
			t.Fatalf("secret leaked in reason/cleanup: %q", res.Decision.Reason)
		}
		for _, leg := range res.Legs {
			if strings.Contains(leg.Trace, secret) {
				t.Fatalf("secret leaked in %s trace:\n%s", leg.Name, leg.Trace)
			}
		}
	}
	for _, secret := range []string{adminSecret, lowSecret} {
		found := false
		for _, v := range res.RedactValues {
			if v == secret {
				found = true
			}
		}
		if !found {
			t.Errorf("identity credential missing from RedactValues; evidence cannot mask it")
		}
	}
}

// Refusal errors and the finished decision must not
// carry the raw proof value, even when the operator put
// it in the action URL (state mode) or a transport error
// echoes it back.
func TestReviewProofValueNotInErrorsOrReason(t *testing.T) {
	_, srv, _, _ := setup(t)
	proof := "promoted-" + "role-value"
	in := Input{
		Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{Method: "POST",
			URL: srv.URL + "/vuln/admin/promote?note=" + proof},
		ExpectContains: proof,
		VerifyURL:      srv.URL + "/vuln/admin/state",
		Restore:        &models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/demote"},
	}
	if _, err := Run(context.Background(), in); err == nil ||
		strings.Contains(err.Error(), proof) {
		t.Fatalf("writes-refusal error leaks proof or missing: %v", err)
	}
	p := &probe{in: in, cleanupOK: true}
	p.res.RedactValues = []string{proof}
	p.res.Decision = oracle.Decision{Reason: "transport: dial " + proof}
	p.cleanup = []string{"restore refused for " + proof}
	out := p.finish()
	if strings.Contains(out.Decision.Reason, proof) ||
		strings.Contains(out.CleanupDetail, proof) {
		t.Fatalf("finish leaked proof: reason=%q cleanup=%q",
			out.Decision.Reason, out.CleanupDetail)
	}
}

// Integration: a failing unauthenticated control (5xx)
// or a failing reflection control (5xx) downgrades a
// served proof to INCONCLUSIVE, never CONFIRMED.
func TestReviewFailingControlsDowngrade(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                  string
		unauth500, reflect500 bool
	}{
		{"unauth 500", true, false},
		{"reflection 500", false, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/b0la-negative-control":
				if tc.reflect500 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			case r.Header.Get("Authorization") == "":
				if tc.unauth500 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			default:
				fmt.Fprintf(w, `{"note":%q}`, marker)
			}
		}))
		res, err := Run(context.Background(), readInput(srv, "/admin/users", marker))
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if res.Decision.Verdict != oracle.Inconclusive ||
			res.Decision.Rule != RuleControlFailed || res.Decision.Reportable {
			t.Errorf("%s: decision = %+v", tc.name, res.Decision)
		}
		if res.Decision.Class != oracle.ClassFunctionLevel {
			t.Errorf("%s: class = %s", tc.name, res.Decision.Class)
		}
	}
}

// Class labelling across every judge outcome: always
// function_level, never an object-level class, and
// reportable only via ConfirmTwice.
func TestReviewClassLabellingEveryOutcome(t *testing.T) {
	mutations := map[string]func(*RunObservation){
		"confirmed":    func(o *RunObservation) {},
		"refused":      func(o *RunObservation) { o.Low = legObs{Status: 403} },
		"public":       func(o *RunObservation) { o.Unauth = legObs{Status: 200, ProofPresent: true} },
		"reflected":    func(o *RunObservation) { o.ReflectionEcho = true },
		"baseline":     func(o *RunObservation) { o.BaselineOK = false },
		"transport":    func(o *RunObservation) { o.Low = legObs{TransportErr: "boom"} },
		"server error": func(o *RunObservation) { o.Low = legObs{Status: 500} },
		"redirect":     func(o *RunObservation) { o.Low = legObs{Status: 302} },
		"no proof":     func(o *RunObservation) { o.ProofKind = ProofNone },
	}
	for name, mutate := range mutations {
		obs := reviewObs(ProofCanary)
		mutate(&obs)
		d := JudgeRun(obs)
		if d.Class != oracle.ClassFunctionLevel {
			t.Errorf("%s: class = %s", name, d.Class)
		}
		if d.Reportable {
			t.Errorf("%s: single run reportable", name)
		}
		if !strings.HasPrefix(d.Rule, "function_") && d.Rule != RuleBaselineFailed {
			t.Errorf("%s: rule %q lacks function_ prefix", name, d.Rule)
		}
	}
}
