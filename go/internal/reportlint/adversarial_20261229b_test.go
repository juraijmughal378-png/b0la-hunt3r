package reportlint

import (
	"math"
	"testing"
)

// Lane Y second pass (2026-12-29): arithmetic overflow in
// the hand-built summary claim. Three case spellings of
// "high" carrying MaxInt, MaxInt and 3 wrap the canonical
// aggregate to exactly 1, so the counts gate passed a
// summary claiming ~1.8e19 high findings beside one listed
// finding. claimedTotal overflowed the same way.
func TestBySeverityOverflowCannotPassGate20261229b(t *testing.T) {
	maxInt := math.MaxInt // runtime value, not a const fold
	doc := cleanDoc()
	doc.Summary.BySeverity = map[string]int{
		"high": maxInt, "HIGH": maxInt, "High": 3,
	}
	r := Lint(doc)
	if r.Pass() || !r.HasCode(CodeCountsMismatch) {
		t.Errorf("overflowed severity claim passed gate: %v", codes(r))
	}
	if got := claimedTotal(doc.Summary); got != maxInt {
		t.Errorf("claimedTotal overflowed to %d, want saturated %d", got, maxInt)
	}
	// Control: the honest claim still passes clean.
	if r := Lint(cleanDoc()); !r.Pass() || len(r.Issues) != 0 {
		t.Errorf("clean control broke: %v", codes(r))
	}
}
