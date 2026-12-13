package dirlisting

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-13 (Gemini): a 403 whose body
// still carries Index-of markers proves autoindex is
// enabled behind the refusal.
func TestBlockedButEnabled(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 403,
			URL:          "https://app.example.test/files/",
			ResponseBody: `<html><head><title>Index of /files</title></head></html>`},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBlocked || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}
