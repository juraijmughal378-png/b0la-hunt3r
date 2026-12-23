package benchmanifest

// Sealed-manifest verification (2026-12-22, wave 1B).
// SealHash produced the digest to record before a run
// but nothing checked the record: an edited manifest
// re-sealed by hand, or a seal compared by eye, passed
// silently. VerifySeal is the one-call check, and it
// validates first — the seal of an invalid (unsealed,
// unlabelled, one-sided) manifest must never verify,
// however faithfully it was recorded.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrSealMismatch wraps "manifest/truth does not match
// what was sealed" refusals.
var ErrSealMismatch = errors.New("benchmanifest: manifest does not match its seal")

// normaliseSeal validates a recorded seal: surrounding
// space and letter case are transcription noise, the
// 64 hex digits are not negotiable.
func normaliseSeal(expected string) (string, error) {
	seal := strings.ToLower(strings.TrimSpace(expected))
	if !isHex64(seal) {
		return "", fmt.Errorf("benchmanifest: recorded seal is not a sha256 hex digest (64 hex chars)")
	}
	return seal, nil
}

// VerifySeal checks the manifest against the seal
// recorded before either tool ran. The manifest must
// Validate cleanly and hash to the recorded seal; a
// mismatch wraps ErrSealMismatch and names the
// computed seal (a digest is safe to print) so a stale
// record is distinguishable from an edited manifest.
// The recorded value is never echoed.
func (m Manifest) VerifySeal(expected string) error {
	want, err := normaliseSeal(expected)
	if err != nil {
		return err
	}
	if problems := m.Validate(); len(problems) > 0 {
		return fmt.Errorf("benchmanifest: refusing to verify seal of an invalid manifest (%d problem(s)): %s",
			len(problems), strings.Join(problems, "; "))
	}
	got := m.SealHash()
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: computed seal %s differs from the recorded seal; cases or labels were edited after sealing or the wrong seal was recorded",
			ErrSealMismatch, got)
	}
	return nil
}

// VerifyProtocolHash checks protocol file content
// against the manifest's frozen protocol_hash, so the
// protocol the run claims is the protocol that was
// sealed. An empty or malformed protocol_hash is an
// error, never a pass.
func (m Manifest) VerifyProtocolHash(content []byte) error {
	if !isHex64(m.ProtocolHash) {
		return fmt.Errorf("benchmanifest: protocol_hash is empty or not a sha256 hex digest; freeze the protocol before verifying it")
	}
	sum := sha256.Sum256(content)
	got := hex.EncodeToString(sum[:])
	want := strings.ToLower(m.ProtocolHash)
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: protocol content hashes to %s, not the sealed protocol_hash; the protocol changed after sealing",
			ErrSealMismatch, got)
	}
	return nil
}
