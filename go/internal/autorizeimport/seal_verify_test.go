package autorizeimport

// Sealed-truth verification (2026-12-22, wave 1B):
// recorded-seal checks, parse-and-verify, and truth
// vs sealed manifest diffs.

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestVerifyGroundTruthSeal(t *testing.T) {
	truth, err := GroundTruthFromManifest(validManifest())
	if err != nil {
		t.Fatal(err)
	}
	seal, err := SealGroundTruth(truth)
	if err != nil {
		t.Fatal(err)
	}
	// Exact, upper-case and space-padded records verify;
	// reordering the same labels verifies too.
	reordered := append([]GroundTruth(nil), truth...)
	reordered[0], reordered[1] = reordered[1], reordered[0]
	for name, tc := range map[string]struct {
		truth []GroundTruth
		seal  string
	}{
		"exact":     {truth, seal},
		"upper":     {truth, strings.ToUpper(seal)},
		"padded":    {truth, "  " + seal + "\n"},
		"reordered": {reordered, seal},
	} {
		if err := VerifyGroundTruthSeal(tc.truth, tc.seal); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A flipped label is a mismatch, wrapping the
	// sentinel and naming the computed seal.
	flipped := append([]GroundTruth(nil), truth...)
	flipped[0].Vulnerable = !flipped[0].Vulnerable
	err = VerifyGroundTruthSeal(flipped, seal)
	if !errors.Is(err, ErrSealMismatch) {
		t.Errorf("flipped label: err = %v, want ErrSealMismatch", err)
	}
	// A malformed recorded seal is an operator error,
	// not a mismatch and never a pass.
	for _, bad := range []string{"", "abc", strings.Repeat("g", 64), seal[:63]} {
		err := VerifyGroundTruthSeal(truth, bad)
		if err == nil || errors.Is(err, ErrSealMismatch) {
			t.Errorf("malformed seal %q: err = %v", bad, err)
		}
	}
	// Invalid truth refuses even with a well-formed seal.
	if err := VerifyGroundTruthSeal(nil, seal); err == nil {
		t.Error("empty truth verified, want refusal")
	}
}

func TestParseAndVerifyGroundTruth(t *testing.T) {
	truth, err := GroundTruthFromManifest(validManifest())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalGroundTruth(truth)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := SealGroundTruth(truth)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseAndVerifyGroundTruth(bytes.NewReader(raw), seal)
	if err != nil {
		t.Fatalf("parse and verify: %v", err)
	}
	if len(back) != len(truth) {
		t.Errorf("back = %+v", back)
	}
	// Wrong seal: no labels returned.
	wrong := strings.Repeat("0", 64)
	if back, err := ParseAndVerifyGroundTruth(bytes.NewReader(raw), wrong); !errors.Is(err, ErrSealMismatch) || back != nil {
		t.Errorf("wrong seal: back=%v err=%v", back, err)
	}
	// Parse errors surface before seal checks.
	if _, err := ParseAndVerifyGroundTruth(strings.NewReader(`[{"case_id":"a"}]`), seal); err == nil {
		t.Error("unlabelled truth parsed, want refusal")
	}
}

func TestVerifyGroundTruthAgainstManifest(t *testing.T) {
	m := validManifest()
	truth, err := GroundTruthFromManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGroundTruthAgainstManifest(truth, m); err != nil {
		t.Fatalf("derived truth vs manifest: %v", err)
	}

	// One of each drift kind, all named in one error —
	// including the flipped label a recomputed seal
	// would happily bless. Sealed truth: delete-1 F,
	// func-1 T, read-1 T, shared-1 F, write-1 T.
	drifted := []GroundTruth{
		{CaseID: "delete-1", Vulnerable: false, Class: "delete"},
		{CaseID: "func-1", Vulnerable: true, Class: "function-level"},
		{CaseID: "read-1", Vulnerable: false, Class: "read"}, // flipped
		{CaseID: "write-1", Vulnerable: true, Class: "read"}, // reclassed
		{CaseID: "extra-1", Vulnerable: true, Class: "read"}, // extra
		// shared-1 absent: missing
	}
	err = VerifyGroundTruthAgainstManifest(drifted, m)
	if !errors.Is(err, ErrSealMismatch) {
		t.Fatalf("drifted truth: err = %v, want ErrSealMismatch", err)
	}
	for _, want := range []string{
		"1 missing (shared-1)", "1 extra (extra-1)",
		"1 label-flipped (read-1)", "1 reclassed (write-1)",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}

	// Many extras: counts exact, ID sample capped.
	many := append([]GroundTruth(nil), truth...)
	for i := 0; i < 10; i++ {
		many = append(many, GroundTruth{
			CaseID: fmt.Sprintf("extra-%02d", i), Vulnerable: i%2 == 0, Class: "read"})
	}
	err = VerifyGroundTruthAgainstManifest(many, m)
	if err == nil || !strings.Contains(err.Error(), "10 extra") ||
		!strings.Contains(err.Error(), "+2 more") {
		t.Errorf("many extras: err = %v", err)
	}

	// Invalid manifest / invalid truth refuse outright.
	bad := validManifest()
	bad.SealedAt = ""
	if err := VerifyGroundTruthAgainstManifest(truth, bad); err == nil {
		t.Error("unsealed manifest verified, want refusal")
	}
	if err := VerifyGroundTruthAgainstManifest(nil, m); err == nil {
		t.Error("empty truth verified, want refusal")
	}
}
