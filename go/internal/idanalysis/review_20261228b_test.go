package idanalysis

import (
	"strings"
	"testing"
)

// 2026-12-28 wave AN: snowflake-style 17-19 digit IDs embed
// a millisecond timestamp; pooled-digit entropy overstates
// them and the sparse-numeric note hides the time order.
func TestReview20261228bSnowflakeTimeOrdered(t *testing.T) {
	p := ProfileFamily("GET /api/messages/{id}", []string{
		"175928847299117063",
		"266241948824764416",
		"403891207391002624",
		"580595736496799744",
	})
	if p.Kind != "numeric" || p.Predictable {
		t.Fatalf("kind/predictable = %q/%v", p.Kind, p.Predictable)
	}
	if !strings.Contains(p.Note, "Snowflake") ||
		!strings.Contains(p.Note, "timestamp") {
		t.Fatalf("note does not name snowflake time order: %q", p.Note)
	}
	if p.EntropyBits > 22 {
		t.Fatalf("entropy = %v, want capped at worker+sequence bits", p.EntropyBits)
	}
	// Positive controls: small sparse numerics keep the
	// plain note; dense small numerics stay sequential.
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"101", "250", "900", "4000"})
	if strings.Contains(p.Note, "Snowflake") {
		t.Fatalf("small numerics claimed snowflake: %q", p.Note)
	}
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"1", "2", "3", "4"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Fatalf("sequential control broke: %+v", p)
	}
}
