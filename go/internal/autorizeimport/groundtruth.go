package autorizeimport

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

// Ground-truth generation (2026-12-20, extra session
// module B).
//
// Before this file the operator hand-authored the
// ParseGroundTruth JSON separately from the sealed
// benchmanifest, so the two label sets could drift:
// a case relabelled in one and not the other would
// silently score Autorize (or B0LA-HUNT3R) against
// truth nobody sealed. Generation derives the labels
// from the manifest itself — the single sealed
// source — and MarshalGroundTruth/SealGroundTruth
// give the derived set a deterministic byte form and
// digest to record before either tool runs.
//
// Honesty rules, same as scoring:
//   - generation refuses an invalid manifest outright
//     (unsealed, unlabelled case, one-sided truth,
//     unknown access type, duplicate unit): labels
//     are never derived from a manifest that could
//     not be sealed;
//   - an unlabelled case (Vulnerable == nil) is an
//     error, never a default "safe";
//   - class is the manifest access type
//     (read/write/delete/list-leak/function-level),
//     so the per-class breakdown is the protocol
//     strata, not a second hand-kept taxonomy;
//   - output is sorted by case ID and round-trips
//     through ParseGroundTruth unchanged, so the
//     sealed file and the scored labels are the same
//     bytes.

// GroundTruthFromManifest derives sealed labels from
// a benchmanifest. The manifest must pass
// Manifest.Validate with no problems; the first few
// problems are named in the error (they carry case
// numbers only, never field values).
func GroundTruthFromManifest(m benchmanifest.Manifest) ([]GroundTruth, error) {
	if problems := m.Validate(); len(problems) > 0 {
		shown := problems
		if len(shown) > 5 {
			shown = shown[:5]
		}
		return nil, fmt.Errorf(
			"autorizeimport: refusing to derive ground truth from an invalid manifest (%d problem(s)): %s",
			len(problems), strings.Join(shown, "; "))
	}
	truth := make([]GroundTruth, 0, len(m.Cases))
	for _, c := range m.Cases {
		// Validate already refuses nil labels; keep
		// the explicit check so a future Validate
		// change cannot turn "unlabelled" into "safe"
		// here.
		if c.Vulnerable == nil {
			return nil, fmt.Errorf(
				"autorizeimport: manifest case %q is unlabelled; an absent label is not \"safe\"", c.ID)
		}
		truth = append(truth, GroundTruth{
			CaseID:     c.ID,
			Vulnerable: *c.Vulnerable,
			Class:      c.AccessType,
		})
	}
	sort.Slice(truth, func(i, j int) bool { return truth[i].CaseID < truth[j].CaseID })
	if err := validateGroundTruth(truth); err != nil {
		return nil, err
	}
	return truth, nil
}

// MarshalGroundTruth renders labels in the canonical
// sealed form: validated, sorted by case ID (the
// caller's slice is not mutated), indented JSON with
// a trailing newline. Equal label sets always
// produce equal bytes, whatever their input order,
// and ParseGroundTruth reads the result back
// unchanged.
func MarshalGroundTruth(truth []GroundTruth) ([]byte, error) {
	if err := validateGroundTruth(truth); err != nil {
		return nil, err
	}
	sorted := append([]GroundTruth(nil), truth...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].CaseID < sorted[j].CaseID })
	raw, err := json.MarshalIndent(sorted, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("autorizeimport: %w", err)
	}
	return append(raw, '\n'), nil
}

// SealGroundTruth is the sha256 hex digest of the
// canonical MarshalGroundTruth bytes. Record it
// before running either tool and compare after: any
// post-seal label edit, addition or removal changes
// the digest, while reordering the same labels does
// not.
func SealGroundTruth(truth []GroundTruth) (string, error) {
	raw, err := MarshalGroundTruth(truth)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Sealed-truth verification (2026-12-22, wave 1B).
// SealGroundTruth only produced a digest; nothing
// checked a recorded seal, so the pre-run record was
// only as good as the operator's eyeball comparison.
// These helpers make the check one call and refuse
// loudly: a malformed recorded seal is an operator
// error (never a silent pass), a mismatch wraps
// ErrSealMismatch, and a hand-edited truth file is
// caught against the manifest even if its seal was
// recomputed after the edit.

// ErrSealMismatch wraps every "truth does not match
// what was sealed" refusal.
var ErrSealMismatch = errors.New("autorizeimport: ground truth does not match its seal")

// normaliseSeal validates a recorded seal: surrounding
// space and letter case are transcription noise, the
// 64 hex digits are not negotiable.
func normaliseSeal(expected string) (string, error) {
	seal := strings.ToLower(strings.TrimSpace(expected))
	if len(seal) != 64 {
		return "", fmt.Errorf("autorizeimport: recorded seal is not a sha256 hex digest (64 hex chars)")
	}
	for _, r := range seal {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return "", fmt.Errorf("autorizeimport: recorded seal is not a sha256 hex digest (64 hex chars)")
		}
	}
	return seal, nil
}

// VerifyGroundTruthSeal checks truth against the seal
// recorded before the run. The computed seal is named
// in a mismatch (a digest is safe to print, and the
// operator needs it to tell a stale record from an
// edited label set); the recorded value is not echoed.
func VerifyGroundTruthSeal(truth []GroundTruth, expected string) error {
	want, err := normaliseSeal(expected)
	if err != nil {
		return err
	}
	got, err := SealGroundTruth(truth)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: computed seal %s differs from the recorded seal; labels were edited after sealing or the wrong seal was recorded",
			ErrSealMismatch, got)
	}
	return nil
}

// ParseAndVerifyGroundTruth parses a sealed truth file
// and verifies it against the recorded seal in one
// step, returning labels only when both pass — the
// order a benchmark run should use, so unverified
// truth never reaches ScoreVerdicts by accident.
func ParseAndVerifyGroundTruth(r io.Reader, expected string) ([]GroundTruth, error) {
	truth, err := ParseGroundTruth(r)
	if err != nil {
		return nil, err
	}
	if err := VerifyGroundTruthSeal(truth, expected); err != nil {
		return nil, err
	}
	return truth, nil
}

// VerifyGroundTruthAgainstManifest checks a label set
// (typically hand-carried in a truth file) against the
// labels derived from the sealed manifest itself.
// This catches the edit a recomputed seal cannot: a
// flipped label, a reclassed case, an added or dropped
// case. Class must equal the manifest access type,
// so a truth file that omits classes reports every
// case as reclassed rather than passing loosely.
// Differing case IDs are named (they passed the
// strict ID charset); label values are not echoed
// beyond the category counts.
func VerifyGroundTruthAgainstManifest(truth []GroundTruth, m benchmanifest.Manifest) error {
	if err := validateGroundTruth(truth); err != nil {
		return err
	}
	sealed, err := GroundTruthFromManifest(m)
	if err != nil {
		return err
	}
	sealedByID := make(map[string]GroundTruth, len(sealed))
	for _, g := range sealed {
		sealedByID[g.CaseID] = g
	}
	truthByID := make(map[string]GroundTruth, len(truth))
	for _, g := range truth {
		truthByID[g.CaseID] = g
	}
	var missing, extra, flipped, reclassed []string
	for _, g := range sealed {
		t, ok := truthByID[g.CaseID]
		if !ok {
			missing = append(missing, g.CaseID)
			continue
		}
		if t.Vulnerable != g.Vulnerable {
			flipped = append(flipped, g.CaseID)
		}
		if t.Class != g.Class {
			reclassed = append(reclassed, g.CaseID)
		}
	}
	for _, g := range truth {
		if _, ok := sealedByID[g.CaseID]; !ok {
			extra = append(extra, g.CaseID)
		}
	}
	if len(missing)+len(extra)+len(flipped)+len(reclassed) == 0 {
		return nil
	}
	for _, ids := range [][]string{missing, extra, flipped, reclassed} {
		sort.Strings(ids)
	}
	// Cap each ID list: the counts carry the scale, a
	// sample carries the diagnosis, and a wholesale
	// wrong file must not flood the log.
	sample := func(ids []string) string {
		if len(ids) == 0 {
			return "-"
		}
		shown := ids
		suffix := ""
		if len(shown) > 8 {
			shown = shown[:8]
			suffix = fmt.Sprintf(", +%d more", len(ids)-8)
		}
		return strings.Join(shown, ", ") + suffix
	}
	return fmt.Errorf("%w: truth differs from sealed manifest: %d missing (%s), %d extra (%s), %d label-flipped (%s), %d reclassed (%s)",
		ErrSealMismatch,
		len(missing), sample(missing),
		len(extra), sample(extra),
		len(flipped), sample(flipped),
		len(reclassed), sample(reclassed))
}
