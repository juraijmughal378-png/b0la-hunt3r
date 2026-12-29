package mlrank

import (
	"math"
	"testing"
)

// Third pass 2026-12-29c: Generate/GenerateV2 with a
// runtime-huge n allocated make([]Row, 0, n) and panicked
// / OOMed instead of refusing like negative n does.
func TestGenerateHugeNRefused20261229c(t *testing.T) {
	huge := math.MaxInt // runtime value, not a const fold
	if got := Generate(1, huge); len(got) != 0 {
		t.Errorf("Generate(MaxInt) returned %d rows", len(got))
	}
	if got := GenerateV2(1, huge); len(got) != 0 {
		t.Errorf("GenerateV2(MaxInt) returned %d rows", len(got))
	}
	// Controls: ordinary sizes still generate.
	if got := Generate(1, 10); len(got) != 10 {
		t.Errorf("Generate(10) = %d rows", len(got))
	}
	if got := GenerateV2(1, 10); len(got) != 10 {
		t.Errorf("GenerateV2(10) = %d rows", len(got))
	}
}
