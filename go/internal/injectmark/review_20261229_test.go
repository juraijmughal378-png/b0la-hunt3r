package injectmark

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a token split into short chunks by
// an encoded slash (%2F, or double-encoded %252F) is
// still one token value. The template must not print it
// chunk by chunk, while ordinary route words and the
// soft-error verdict stay.
func TestReview20261229EncodedSlashTokenChunksDoNotPrint(t *testing.T) {
	chunks := []string{"Ab3dEf", "Gh7jKl", "Mn9pQr", "St2vWx", "Yz4aBc"}
	for _, sep := range []string{"%2F", "%252F"} {
		entries := Analyze([]models.Exchange{
			h19Ex(200, "https://api.example.test/reset/"+
				strings.Join(chunks, sep), "", "sqlstate 42P01"),
		})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictSoftError {
			t.Fatalf("sep %s: entries = %+v, want one soft error",
				sep, entries)
		}
		rendered := entries[0].Template + " " + entries[0].Detail()
		for _, chunk := range chunks {
			if strings.Contains(rendered, chunk) {
				t.Fatalf("sep %s: token chunk %q printed in %q",
					sep, chunk, rendered)
			}
		}
	}
	// Positive control: ordinary route structure prints.
	entries := Analyze([]models.Exchange{
		h19Ex(200, "https://api.example.test/api/search",
			"", "sqlstate 42P01"),
	})
	if len(entries) != 1 || entries[0].Template != "/api/search" {
		t.Fatalf("ordinary template broke: %+v", entries)
	}
}
