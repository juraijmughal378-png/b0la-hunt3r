package bfla

import (
	"errors"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Adversarial review 2026-12-23 (Lane J).

// An all-whitespace (or whitespace-padded short) proof value
// collides with ordinary formatting: pretty-printed admin and
// low bodies both contain eight spaces of indentation while a
// compact 401/reflection body may not, manufacturing proof.
// planlint already refuses this shape; validate must too, for
// both expect-contains and expect-absent.
func TestReview20261223WhitespaceProofValueRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	for _, v := range []string{"        ", "       a", "  abcdef  ", "\t\n        "} {
		in := hardeningInput(srv)
		in.ExpectContains = v
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("expect-contains %q accepted: %v", v, err)
		}
		in = hardeningInput(srv)
		in.ExpectContains = ""
		in.ExpectAbsent = v
		in.VerifyURL = srv.URL + "/vuln/admin/state"
		in.Restore = &models.Exchange{Method: "PUT", URL: srv.URL + "/vuln/admin/state"}
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("expect-absent %q accepted: %v", v, err)
		}
	}
	// A distinctive value with internal spaces stays allowed.
	in := hardeningInput(srv)
	in.ExpectContains = "root note value"
	if err := in.validate(); err != nil {
		t.Fatalf("distinctive spaced value refused: %v", err)
	}
}

// The same credential value presented by both identities is a
// shared credential even when the low identity carries it
// under an innocuous header name: if the backend reads that
// header as auth, the "low" replay is really the admin. A
// value both sides carry only under non-auth names (tenant
// selector) still does not count.
func TestReview20261223CredentialUnderInnocuousNameShared(t *testing.T) {
	fixture := "fixture" + "-value-123"
	admin := models.Identity{Label: "a", AuthHeaders: map[string]string{
		"Authorization": "Bear" + "er " + fixture}}
	low := models.Identity{Label: "b", AuthHeaders: map[string]string{
		"X-Custom": fixture}}
	if !sharedCredential(admin, low) {
		t.Error("admin credential under low X-Custom not detected as shared")
	}
	if !sharedCredential(low, admin) {
		t.Error("shared credential check not symmetric")
	}
	tenantA := models.Identity{Label: "a", AuthHeaders: map[string]string{"X-Tenant": "acme"}}
	tenantB := models.Identity{Label: "b", AuthHeaders: map[string]string{"X-Tenant": "acme"}}
	if sharedCredential(tenantA, tenantB) {
		t.Error("shared tenant selector flagged as shared credential")
	}
}

// JudgeRun must never confirm a self-access (same or empty
// identity labels), mirroring oracle.Judge: ConfirmTwice
// downgrades it later, but a single-run CONFIRMED candidate
// naming one identity on both sides is already a false claim.
func TestReview20261223JudgeRunSameIdentityNeverConfirms(t *testing.T) {
	for _, kind := range []string{ProofCanary, ProofPrivate, ProofState} {
		for _, labels := range [][2]string{{"admin", "admin"}, {"admin", " ADMIN "}, {"", "bob"}, {"admin", ""}} {
			obs := reviewObs(kind)
			obs.AdminLabel, obs.LowLabel = labels[0], labels[1]
			if d := JudgeRun(obs); d.Verdict == oracle.Confirmed {
				t.Errorf("%s labels %q/%q confirmed: %+v", kind, labels[0], labels[1], d)
			}
		}
	}
}

// A proof-kind run with no (or a non-hex) proof hash is
// unbound: the decision cannot name the admin proof value it
// claims the low identity received, and a raw hash string
// must not ride into the reason (log-line forgery).
func TestReview20261223JudgeRunUnboundProofHashNeverConfirms(t *testing.T) {
	for _, kind := range []string{ProofCanary, ProofPrivate, ProofState} {
		for _, hash := range []string{"", "   ", "not-a-hash\nforged: confirmed", strings.Repeat("z", 64)} {
			obs := reviewObs(kind)
			obs.ProofHash = hash
			d := JudgeRun(obs)
			if d.Verdict == oracle.Confirmed {
				t.Errorf("%s hash %q confirmed: %+v", kind, hash, d)
			}
			if strings.Contains(d.Reason, "forged") {
				t.Errorf("%s hash leaked into reason: %q", kind, d.Reason)
			}
		}
	}
	// ProofNone needs no hash and still never confirms.
	obs := reviewObs(ProofNone)
	obs.ProofHash = ""
	if d := JudgeRun(obs); d.Verdict == oracle.Confirmed {
		t.Fatalf("proof-none confirmed: %+v", d)
	}
}
