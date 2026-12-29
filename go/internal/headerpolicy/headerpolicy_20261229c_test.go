package headerpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: host folding in CORS
// origins. Ideographic/halfwidth dots are label
// separators under UTS46: the own origin spelled with
// them is not external, and an external origin spelled
// with them reflected in plain dots is still the
// credentialed reflection.
func TestLaneAXIdeographicCORSOrigin20261229c(t *testing.T) {
	mk := func(origin, acao string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/account", Status: 200,
			RequestHeaders: []models.HeaderRecord{
				{Name: "origin", Present: true, Value: origin},
			},
			ResponseHeaders: []models.HeaderRecord{
				{Name: "access-control-allow-origin", Present: true, Value: acao},
				{Name: "access-control-allow-credentials", Present: true, Value: "true"},
			},
		}})
	}
	for _, host := range []string{"app\u3002example\u3002test", "app\uff61example\uff61test"} {
		for _, e := range mk("https://"+host, "https://"+host) {
			if e.Verdict == VerdictCORSCredentialedExt {
				t.Errorf("own origin %s: got %v, want no %s", host, e, VerdictCORSCredentialedExt)
			}
		}
	}
	found := false
	for _, e := range mk("https://evil\u3002example", "https://evil.example") {
		found = found || e.Verdict == VerdictCORSCredentialedExt
	}
	if !found {
		t.Errorf("external ideographic origin: want %s", VerdictCORSCredentialedExt)
	}
	// Positive control: the plain external reflection
	// still counts.
	found = false
	for _, e := range mk("https://evil.example", "https://evil.example") {
		found = found || e.Verdict == VerdictCORSCredentialedExt
	}
	if !found {
		t.Errorf("plain external origin: want %s", VerdictCORSCredentialedExt)
	}
}
