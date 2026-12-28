package scope

import "testing"

// Review 2026-12-28 second pass (wave AJ): Clone made
// an explicit deny win over a variant-spelling allow,
// but Check on a hand-built Scope never consulted the
// deny entry at all.
func TestReview20261228cCheckDenyVariantWins(t *testing.T) {
	s := &Scope{AllowedHosts: map[string]bool{
		"localhost": true, "LOCALHOST": false,
	}}
	if _, err := s.Check("http://localhost:3000/"); err == nil {
		t.Fatal("Check approved host with explicit variant deny")
	}
	s = &Scope{AllowedHosts: map[string]bool{
		"127.0.0.1": true, " 127.0.0.1 ": false,
	}}
	if _, err := s.Check("http://127.0.0.1:8888/"); err == nil {
		t.Fatal("Check approved host with padded deny entry")
	}
	// Positive controls: plain allow passes, deny of a
	// different host does not block.
	s = &Scope{AllowedHosts: map[string]bool{
		"localhost": true, "evil.example": false,
	}}
	if _, err := s.Check("http://localhost:3000/"); err != nil {
		t.Fatalf("allowed host refused: %v", err)
	}
	if _, err := DefaultScope().Check("http://127.0.0.1:8888/"); err != nil {
		t.Fatalf("default lab host refused: %v", err)
	}
}
