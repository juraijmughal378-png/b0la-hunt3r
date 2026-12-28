package methodoverride

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: method_override is a tunnelling
// carrier other inventories already honour (grants reads
// it as the effective verb), but this inventory only read
// _method spellings — the tunnel was invisible here.
func TestReviewMethodOverrideCarrier(t *testing.T) {
	cases := []struct {
		name string
		ex   models.Exchange
	}{
		{"query", reviewEx("alice", "GET",
			"https://h.test/notes/1?method_override=DELETE", 200, nil, "")},
		{"form", reviewEx("alice", "POST", "https://h.test/notes/1",
			200, nil, "method_override=DELETE")},
		{"json", reviewEx("alice", "POST", "https://h.test/notes/1",
			200, nil, `{"method_override":"DELETE"}`)},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{tc.ex})
		if len(entries) != 1 || entries[0].Verdict != VerdictMutatingTunnel ||
			!entries[0].Loud {
			t.Errorf("%s carrier: got %+v, want loud mutating tunnel",
				tc.name, entries)
		}
	}
	// Positive controls: a safe target stays quiet, and a
	// bare method= filter parameter is not a carrier.
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "POST",
			"https://h.test/notes/1?method_override=GET", 200, nil, "")})
	if len(entries) != 1 || entries[0].Verdict != VerdictSafeTunnel || entries[0].Loud {
		t.Errorf("safe method_override control: %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET",
			"https://h.test/notes/1?method=DELETE", 200, nil, "")}); len(entries) != 0 {
		t.Errorf("bare method= judged a carrier: %+v", entries)
	}
}
