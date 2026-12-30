package jslib

// Lane AL wave5 (2026-12-30): secret leakage probe.
// dop_v1_/shpat_ identity labels already redacted, but
// a full-length AKIA-shaped label printed verbatim in
// Identities and Detail (no AWS key shape in the
// secret check).

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave5AWSKeyIdentity(t *testing.T) {
	awsKey := "AKIA" + strings.Repeat("Z", 16)
	body := script("https://cdn.example.test/jquery-1.0.0.min.js")
	entries := Analyze([]models.Exchange{{
		IdentityLabel: awsKey, Method: "GET", Status: 200,
		URL: "https://app.example.test/dashboard", ResponseBody: body}})
	if len(entries) != 1 || entries[0].Verdict != VerdictOutdatedVulnerable {
		t.Fatalf("entries=%+v", entries)
	}
	joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
	if strings.Contains(joined, awsKey) {
		t.Errorf("LEAK identity -> %+v", entries[0])
	}
	// Hand-built Detail is a printing boundary too.
	d := Entry{Verdict: VerdictVersioned, Hits: 1,
		Libraries: []string{awsKey}}.Detail()
	if strings.Contains(d, awsKey) {
		t.Errorf("LEAK hand-built detail %q", d)
	}
	// Positive controls: ordinary label prints, and a
	// route word starting with the letters asia is not
	// a key.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "asia-team", Method: "GET", Status: 200,
		URL: "https://app.example.test/asia-pacific/dashboard", ResponseBody: body}})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "asia-team" ||
		entries[0].Template != "/asia-pacific/dashboard" {
		t.Errorf("positive control: %+v", entries)
	}
}
