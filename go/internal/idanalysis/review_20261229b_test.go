package idanalysis

import "testing"

// Review 2026-12-29 second pass: an ID recorded in its
// percent-encoded URL spelling (%34%31 is "41") profiled
// as an opaque "other" shape, so a dense sequential
// family spelled that way never read as enumerable. One
// encoding layer decodes; a double-encoded spelling
// (%2534%2531) is a different recorded value and stays
// undecoded, and plain dense IDs stay sequential.
func TestReview20261229bPercentEncodedIDs(t *testing.T) {
	p := ProfileFamily("GET /api/things/{id}",
		[]string{"%34%31", "%34%32", "%34%33"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Fatalf("percent-encoded dense = %q predictable=%v, want sequential/true",
			p.Kind, p.Predictable)
	}
	if p.MinID != "41" || p.MaxID != "43" {
		t.Fatalf("min/max = %q/%q, want 41/43", p.MinID, p.MaxID)
	}
	// The encoded and plain spellings of one ID are one
	// observation, not two.
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"41", "%34%31", "42"})
	if p.Count != 2 {
		t.Fatalf("encoded/plain duplicate count = %d, want 2", p.Count)
	}
	// Double-encoded stays encoded: not sequential.
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"%2534%2531", "%2534%2532", "%2534%2533"})
	if p.Kind == "sequential" || p.Predictable {
		t.Fatalf("double-encoded = %q predictable=%v, want not sequential",
			p.Kind, p.Predictable)
	}
	// Positive control: plain dense family unchanged.
	p = ProfileFamily("GET /api/things/{id}",
		[]string{"41", "42", "43"})
	if p.Kind != "sequential" || !p.Predictable {
		t.Fatalf("plain dense control = %q predictable=%v", p.Kind, p.Predictable)
	}
}
