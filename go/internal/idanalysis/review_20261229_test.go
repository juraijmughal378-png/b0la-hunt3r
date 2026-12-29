package idanalysis

import (
	"strings"
	"testing"
)

// Review 2026-12-29: integers past int64 are excluded
// from the density subset, so three dense small IDs
// beside a huge one manufactured a sequential verdict
// from the parseable subset alone. The family is
// numeric, never predictable, while the dense family
// without the huge value stays sequential.
func TestReview20261229HugeIntegerBreaksSequentialSubset(t *testing.T) {
	huge := strings.Repeat("9", 25)
	p := ProfileFamily("GET /api/things/{id}",
		[]string{"41", "42", "43", huge})
	if p.Kind != "numeric" || p.Predictable {
		t.Fatalf("huge beside dense subset = %q predictable=%v, want numeric/false",
			p.Kind, p.Predictable)
	}
	if p.MinID != "41" || p.MaxID != "43" {
		t.Fatalf("min/max = %q/%q, want historic subset 41/43",
			p.MinID, p.MaxID)
	}
	// Prefixed spelling of the same shape.
	p = ProfileFamily("GET /api/users/{id}", []string{
		"usr_41", "usr_42", "usr_43", "usr_" + huge,
	})
	if p.Kind != "numeric" || p.Predictable {
		t.Fatalf("prefixed huge beside dense subset = %q predictable=%v, want numeric/false",
			p.Kind, p.Predictable)
	}
	// Positive controls: dense families stay sequential.
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"41", "42", "43"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Fatalf("dense control = %q predictable=%v, want sequential/true",
			p.Kind, p.Predictable)
	}
	p = ProfileFamily("GET /api/users/{id}",
		[]string{"usr_41", "usr_42", "usr_43"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Fatalf("prefixed dense control = %q predictable=%v, want sequential/true",
			p.Kind, p.Predictable)
	}
}
