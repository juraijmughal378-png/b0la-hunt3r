package canary

import (
	"testing"
)

// Lane M review, 2026-12-23.

// MintFor must hand out distinct markers and surface a bad
// owner label at once (the collision re-mint loop must not
// swallow validation errors or spin on them). Marker file
// persistence is not this package's job — it does no file
// I/O at all; canaryfile owns that surface.
func TestLaneMMintForDistinctAndValidation(t *testing.T) {
	r := NewRegistry()
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c, err := r.MintFor("alice")
		if err != nil {
			t.Fatal(err)
		}
		if seen[c.Marker] {
			t.Fatalf("duplicate marker minted: %s", Hash(c.Marker))
		}
		seen[c.Marker] = true
		if !Valid(c.Marker) {
			t.Fatalf("minted marker invalid: %s", Hash(c.Marker))
		}
	}
	if r.Len() != 200 {
		t.Fatalf("registry Len = %d, want 200", r.Len())
	}
	if _, err := r.MintFor("  "); err == nil {
		t.Fatal("MintFor with blank owner accepted")
	}
	if r.Len() != 200 {
		t.Fatalf("failed MintFor stored a canary: Len = %d", r.Len())
	}
}
