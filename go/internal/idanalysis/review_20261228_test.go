package idanalysis

import (
	"strings"
	"testing"
)

// 2026-12-28 wave I: ULIDs are time-ordered (48-bit
// timestamp + 80 random bits), not fully unguessable
// opaque tokens, and case spellings of one ULID are one
// observation.
func TestReview20261228ULIDTimeOrdered(t *testing.T) {
	ids := []string{
		"01ARZ3NDEKTSV4RRFFQ69G5FAV",
		"01BX5ZZKBKACTAV9WEVGEMMVRZ",
		"01D78XYFJ1PRM1WPBCBT3VHMNV",
		"01F8MECHZX3TBDSZ7XRADM79XE",
	}
	p := ProfileFamily("GET /api/things/{id}", ids)
	if p.Kind != "token" {
		t.Fatalf("kind = %q, want token", p.Kind)
	}
	if p.EntropyBits > 80 {
		t.Fatalf("entropy = %v, want capped at 80 random bits", p.EntropyBits)
	}
	if !strings.Contains(p.Note, "ULID") ||
		!strings.Contains(p.Note, "timestamp") {
		t.Fatalf("note does not name ULID time order: %q", p.Note)
	}
	// Case spelling of the same ULID is one observation.
	p = ProfileFamily("GET /api/things/{id}",
		[]string{ids[0], strings.ToLower(ids[0]), ids[1]})
	if p.Count != 2 {
		t.Fatalf("count = %d, want 2 distinct ULIDs", p.Count)
	}
	// Positive control: a 26-char token outside the ULID
	// alphabet (contains I/L/O/U) keeps the plain token note.
	p = ProfileFamily("GET /api/things/{id}", []string{
		"ILOUKx9mQ2wZ8vN4bR7tY3sP6d",
		"UOLIx7kM3nB9vC2xZ5qW8eR4tY",
		"LOUIp4sD7fG1hJ6kL9mN2bV5cX",
	})
	if strings.Contains(p.Note, "ULID") {
		t.Fatalf("non-ULID token claimed ULID: %q", p.Note)
	}
}
