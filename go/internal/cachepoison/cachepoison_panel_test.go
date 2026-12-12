package cachepoison

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-12: X-Forwarded-For alone is CDN
// plumbing, not a poisoning vector.
func TestForwardedForAloneQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:            "https://api.example.test/home",
		RequestHeaders: []models.HeaderRecord{hdr("x-forwarded-for", "")},
		ResponseHeaders: []models.HeaderRecord{
			hdr("cache-control", "public, max-age=300")},
	}})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("x-forwarded-for alone must stay quiet: %+v", e)
		}
	}
	if len(entries) == 0 {
		t.Fatal("quiet inventory entry expected")
	}
}
