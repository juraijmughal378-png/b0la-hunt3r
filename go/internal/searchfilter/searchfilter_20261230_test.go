package searchfilter

// Lane AL wave5 (2026-12-30): secret leakage probe.
// A short provider key riding as a filter key printed
// verbatim in Entry.Param (foldParam only applied the
// token-shape folder, which lets short keys through),
// and dop_v1_/shpat_/AKIA-shaped identity labels
// printed verbatim (the prefix list lacked them).

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave5SecretParamAndIdentity(t *testing.T) {
	awsKey := "AKIA" + strings.Repeat("Z", 16)
	for _, u := range []string{
		"https://api.example.test/v1/search?filter[sk-zz9][b][c]=1",
		"https://api.example.test/v1/search?filter.ghp_zz9.b.c=1",
		"https://api.example.test/v1/search?filter[dop_v1_zz9][b][c]=1",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		found := false
		for _, e := range entries {
			if strings.Contains(e.Param+e.Detail()+e.Template, "zz9") {
				t.Errorf("LEAK param %s -> %+v", u, e)
			}
			if e.Verdict == VerdictDeepFilter {
				found = true
			}
		}
		if !found {
			t.Errorf("deep filter lost for %s: %+v", u, entries)
		}
	}
	for _, id := range []string{"dop_v1_zz9", "shpat_zz9", awsKey} {
		entries := Analyze([]models.Exchange{
			ex(id, "GET", "https://api.example.test/v1/search?q=x", 200)})
		if len(entries) != 1 {
			t.Fatalf("id %q entries=%+v", id, entries)
		}
		if strings.Contains(strings.Join(entries[0].Identities, ",")+entries[0].Detail(), "zz9") ||
			strings.Contains(strings.Join(entries[0].Identities, ",")+entries[0].Detail(), awsKey) {
			t.Errorf("LEAK identity %q -> %+v", id, entries[0])
		}
	}
	// Positive controls: ordinary schema keys and labels
	// still print, and a route word merely containing a
	// provider substring mid-word is not a secret.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/search?filter[spec][weight][gt]=1", 200)})
	for _, e := range entries {
		if e.Verdict == VerdictDeepFilter && e.Param != "filter[spec][weight][gt]" {
			t.Errorf("positive control param = %q", e.Param)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("asia-team", "GET", "https://api.example.test/v1/search?q=x", 200)})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "asia-team" {
		t.Errorf("positive control identity: %+v", entries)
	}
}
