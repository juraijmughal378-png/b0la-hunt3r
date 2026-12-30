package globalid

import "testing"

// Review 2026-12-30 (lane Z wave3): a victim global ID
// naming the same local ID under a confusion type is the
// same probe as that type's confusion variant — one
// candidate value, never two identical replays.
func TestReview20261230GenerateSwapsNoDuplicateValue(t *testing.T) {
	// Original User:42, victim Order:42, confusion types
	// include Order: both routes mint Order:42.
	cands := GenerateSwaps("VXNlcjo0Mg==", b64("Order:42"),
		[]string{"Order", "Note"})
	seen := map[string]bool{}
	for _, c := range cands {
		if seen[c.Value] {
			t.Fatalf("duplicate candidate value %q in %+v", c.Value, cands)
		}
		seen[c.Value] = true
	}
	if len(cands) != 2 {
		t.Fatalf("cands = %+v, want Order:42 once + Note:42", cands)
	}
	// Positive control: a victim under the confusion type
	// with a different local ID is a distinct probe and
	// both candidates stay.
	cands = GenerateSwaps("VXNlcjo0Mg==", b64("Order:99"),
		[]string{"Order"})
	if len(cands) != 2 || cands[0].Value == cands[1].Value {
		t.Fatalf("distinct probes collapsed: %+v", cands)
	}
}
