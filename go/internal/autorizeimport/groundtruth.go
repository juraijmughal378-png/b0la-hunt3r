package autorizeimport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
