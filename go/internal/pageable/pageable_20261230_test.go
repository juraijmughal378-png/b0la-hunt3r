package pageable

// Lane AL wave5 (2026-12-30): secret leakage probe.
// A short provider key riding as a path segment printed
// verbatim in Template (foldSegment had no secret-shape
// check at all), and dop_v1_/shpat_/AKIA-shaped identity
// labels printed verbatim.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave5SecretTemplateAndIdentity(t *testing.T) {
	awsKey := "AKIA" + strings.Repeat("Z", 16)
	for _, u := range []string{
		"https://api.example.test/sk-zz9/items?limit=5000",
		"https://api.example.test/ghp_zz9/items?limit=5000",
		"https://api.example.test/shpat_abcdef/items?limit=5000",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, "[]")})
		if len(entries) != 1 || entries[0].Verdict != VerdictLargePage {
			t.Fatalf("url %s entries=%+v", u, entries)
		}
		if strings.Contains(entries[0].Template+entries[0].Detail(), "zz9") ||
			strings.Contains(entries[0].Template, "shpat_") {
			t.Errorf("LEAK template %s -> %q", u, entries[0].Template)
		}
	}
	for _, id := range []string{"dop_v1_zz9", "shpat_zz9", awsKey} {
		entries := Analyze([]models.Exchange{
			ex(id, "GET", "https://api.example.test/items?limit=5000", 200, "[]")})
		if len(entries) != 1 {
			t.Fatalf("id %q entries=%+v", id, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		if strings.Contains(joined, "zz9") || strings.Contains(joined, awsKey) {
			t.Errorf("LEAK identity %q -> %+v", id, entries[0])
		}
	}
	// Positive controls: route structure and ordinary
	// labels still print; risk-management merely contains
	// "sk-" mid-word and is not a key.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/risk-management/items?limit=5000", 200, "[]")})
	if len(entries) != 1 || entries[0].Template != "/risk-management/items" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Errorf("positive control: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("asia-team", "GET", "https://api.example.test/items?limit=5000", 200, "[]")})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "asia-team" {
		t.Errorf("positive control identity: %+v", entries)
	}
}
