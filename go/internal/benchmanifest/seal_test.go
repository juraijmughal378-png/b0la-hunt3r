package benchmanifest

// Sealed-manifest verification (2026-12-22, wave 1B):
// VerifySeal against the recorded digest, refusal to
// verify an invalid manifest, protocol-hash checks,
// and the uncertain-only arm in ScoreExternal.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestVerifySeal(t *testing.T) {
	m := sample()
	seal := m.SealHash()
	if err := m.VerifySeal(seal); err != nil {
		t.Fatalf("verify own seal: %v", err)
	}
	if err := m.VerifySeal("  " + strings.ToUpper(seal) + "\n"); err != nil {
		t.Errorf("upper/padded recorded seal: %v", err)
	}
	// Reordered cases keep the seal and verify.
	reordered := sample()
	reordered.Cases[0], reordered.Cases[2] = reordered.Cases[2], reordered.Cases[0]
	if err := reordered.VerifySeal(seal); err != nil {
		t.Errorf("reordered cases: %v", err)
	}
	// A post-seal label flip is a mismatch wrapping the
	// sentinel.
	edited := sample()
	edited.Cases[0].Vulnerable = boolp(false)
	if err := edited.VerifySeal(seal); !errors.Is(err, ErrSealMismatch) {
		t.Errorf("label edit: err = %v, want ErrSealMismatch", err)
	}
	// A malformed recorded seal is an operator error,
	// not a mismatch and never a pass.
	for _, bad := range []string{"", "abc", strings.Repeat("g", 64), seal[:63]} {
		if err := m.VerifySeal(bad); err == nil || errors.Is(err, ErrSealMismatch) {
			t.Errorf("malformed seal %q: err = %v", bad, err)
		}
	}
	// The seal of an invalid manifest never verifies,
	// even recorded faithfully: unsealed and unlabelled
	// manifests refuse before the hash comparison.
	unsealed := sample()
	unsealed.SealedAt = ""
	if err := unsealed.VerifySeal(unsealed.SealHash()); err == nil ||
		errors.Is(err, ErrSealMismatch) {
		t.Errorf("unsealed manifest: err = %v, want invalid-manifest refusal", err)
	}
	unlabelled := sample()
	unlabelled.Cases[1].Vulnerable = nil
	if err := unlabelled.VerifySeal(unlabelled.SealHash()); err == nil {
		t.Error("unlabelled manifest verified, want refusal")
	}
}

func TestVerifyProtocolHash(t *testing.T) {
	protocol := []byte("# Autorize benchmark protocol\nfrozen text\n")
	sum := sha256.Sum256(protocol)
	m := sample()
	m.ProtocolHash = hex.EncodeToString(sum[:])
	if err := m.VerifyProtocolHash(protocol); err != nil {
		t.Fatalf("verify protocol: %v", err)
	}
	// Upper-case recorded hash still verifies.
	m.ProtocolHash = strings.ToUpper(m.ProtocolHash)
	if err := m.VerifyProtocolHash(protocol); err != nil {
		t.Errorf("upper-case protocol_hash: %v", err)
	}
	// Edited protocol content is a mismatch.
	if err := m.VerifyProtocolHash([]byte("# edited protocol\n")); !errors.Is(err, ErrSealMismatch) {
		t.Errorf("edited protocol: err = %v, want ErrSealMismatch", err)
	}
	// Empty/malformed protocol_hash never passes.
	for _, bad := range []string{"", "abc", strings.Repeat("z", 64)} {
		m.ProtocolHash = bad
		if err := m.VerifyProtocolHash(protocol); err == nil {
			t.Errorf("protocol_hash %q verified, want refusal", bad)
		}
	}
}

// An arm that answers "Is enforced??" to everything:
// indeterminate bucket holds all three cases, the two
// vulnerable ones also count FN (ScoreExternal folds
// uncertain-vulnerable into FN), precision/F1 are
// undefined, recall is exactly 0, and every verdict is
// a triage flag with no TP to divide by.
func TestScoreExternalAllUncertain(t *testing.T) {
	m := sample() // c1 vuln, c2 safe, c3 vuln
	sc, err := m.ScoreExternal(map[string]string{
		"c1": "Is enforced??", "c2": "Is enforced??", "c3": "inconclusive",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Indeterminate != 3 || sc.TP != 0 || sc.FP != 0 || sc.TN != 0 ||
		sc.FN != 2 || sc.Missing != 0 {
		t.Errorf("score = %+v", sc)
	}
	if sc.Precision != nil || sc.F1 != nil || sc.FlagsPerTP != nil {
		t.Errorf("precision/F1/flags-per-TP must be undefined: %+v", sc)
	}
	if sc.Recall == nil || *sc.Recall != 0 {
		t.Errorf("recall = %v, want exactly 0", sc.Recall)
	}
	if sc.Flags != 3 {
		t.Errorf("flags = %d, want 3 (every uncertain verdict is triage)", sc.Flags)
	}
	// Strict vocabulary pin: the liberal spellings
	// autorizeimport accepts ("Is Enforced???") are
	// refused here, so a raw export cannot bypass the
	// normaliser and land in the uncertain bucket by
	// a spelling nobody audited.
	if _, err := m.ScoreExternal(map[string]string{"c1": "Is Enforced???"}); err == nil {
		t.Error("ScoreExternal accepted Is Enforced???, want strict refusal")
	}
}
