package idanalysis

import "testing"

// Review 2026-12-29 third pass: a plus-signed integer ID
// (+41) is the same enumerable integer servers parse as
// 41, but it profiled as an opaque short shape, so a dense
// family spelled that way never read as sequential. The
// plus and plain spellings are one observation, and plain
// dense IDs stay sequential (positive control).
func TestReview20261229cPlusSignedIDs(t *testing.T) {
	p := ProfileFamily("GET /api/things/{id}",
		[]string{"+41", "+42", "+43"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Fatalf("plus-signed dense = %q predictable=%v, want sequential/true",
			p.Kind, p.Predictable)
	}
	if p.MinID != "41" || p.MaxID != "43" {
		t.Fatalf("min/max = %q/%q, want 41/43", p.MinID, p.MaxID)
	}
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"41", "+41", "42"})
	if p.Count != 2 {
		t.Fatalf("plus/plain duplicate count = %d, want 2", p.Count)
	}
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"41", "42", "43"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Fatalf("plain dense control = %q predictable=%v", p.Kind, p.Predictable)
	}
}
