package methodoverride

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (second pass): x-original-method and
// x-method are override headers the replay engine,
// stateverify and bfla already honour as turning the
// recorded verb into a different effective verb, but this
// inventory's header list omitted both — an override
// riding either header on a safe verb was invisible here.
func TestReviewOriginalMethodHeaders(t *testing.T) {
	hdr := func(name string) []models.HeaderRecord {
		return []models.HeaderRecord{{Name: name, Present: true}}
	}
	for _, name := range []string{
		"x-original-method", "x-method", "X-Original-Method",
		"x_original_method",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx("alice", "GET", "https://h.test/notes/1",
				200, hdr(name), "")})
		if len(entries) != 1 || entries[0].Verdict != VerdictHeaderOnSafe ||
			!entries[0].Loud {
			t.Errorf("%s on GET: got %+v, want one loud header-on-safe",
				name, entries)
		}
	}
	// Positive control: the same header on POST is the
	// quiet REST-tunnelling shape, not loud.
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://h.test/notes/1",
			200, hdr("x-original-method"), "")})
	if len(entries) != 1 || entries[0].Verdict != VerdictHeaderOnPost ||
		entries[0].Loud {
		t.Errorf("x-original-method on POST control: %+v", entries)
	}
	// Negative control: lookalike non-override headers
	// (x-original-url is a real, unrelated header) carry
	// no override and invent no entry.
	for _, name := range []string{"x-original-url", "x-methodology", "method"} {
		if entries := Analyze([]models.Exchange{
			reviewEx("alice", "GET", "https://h.test/notes/1",
				200, hdr(name), "")}); len(entries) != 0 {
			t.Errorf("%s judged an override header: %+v", name, entries)
		}
	}
}
