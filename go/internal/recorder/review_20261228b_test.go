package recorder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave AB: toRecord normalised the
// label and scrubbed URL/bodies/headers, but exported a
// hand-built Method verbatim — a secret-shaped or
// newline-carrying method leaked into the export file
// (and then failed LoadExchanges' own token check, so
// the export could not even round-trip).
func TestReview20261228bExportMethodScrubbed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rec.json")
	secret := "sk-live-abcdef0123456789"
	err := DumpExchanges([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET\n" + secret,
			URL: "https://lab.example/api/notes/7", Status: 200},
		{IdentityLabel: "alice", Method: "QUERY",
			URL: "https://lab.example/api/notes/8", Status: 200},
	}, path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Errorf("export leaked method secret: %s", raw)
	}
	loaded, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: a real method round-trips; the
	// forged one is dropped or neutralised, never kept.
	foundQuery := false
	for _, e := range loaded {
		if strings.Contains(e.Method, secret) || strings.Contains(e.Method, "\n") {
			t.Errorf("loaded method kept forgery: %q", e.Method)
		}
		if e.Method == "QUERY" {
			foundQuery = true
		}
	}
	if !foundQuery {
		t.Errorf("QUERY exchange lost in round-trip: %v", loaded)
	}
}
