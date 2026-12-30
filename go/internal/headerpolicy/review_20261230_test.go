package headerpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane T wave3 2026-12-30: duplicate-header false signals.
// A duplicate Origin was judged by its first record alone
// (duplicate ACAO/ACAC already suppress the CORS verdict
// for the same reason), and HSTS was judged by the first
// RECORDED value, so a value-dropped first STS record let
// a weak second record claim hsts_weak although browsers
// process only the first STS header (RFC 6797).
func TestReview20261230DuplicateOriginAndHSTS(t *testing.T) {
	corsResp := []models.HeaderRecord{
		hdr("access-control-allow-origin", "https://evil.example.com"),
		hdr("access-control-allow-credentials", "true"),
	}
	dup := Analyze([]models.Exchange{exchange("GET",
		"https://api.example.test/me", 200,
		[]models.HeaderRecord{
			hdr("origin", "https://evil.example.com"),
			hdr("origin", "https://other.example.com"),
		}, corsResp)})
	for _, e := range dup {
		if e.Verdict == VerdictCORSCredentialedExt {
			t.Errorf("duplicate Origin claimed credentialed CORS: %+v", dup)
		}
	}
	// Positive control: a single reflected Origin still fires.
	single := Analyze([]models.Exchange{exchange("GET",
		"https://api.example.test/me", 200,
		[]models.HeaderRecord{hdr("origin", "https://evil.example.com")},
		corsResp)})
	found := false
	for _, e := range single {
		found = found || e.Verdict == VerdictCORSCredentialedExt
	}
	if !found {
		t.Errorf("single reflected Origin: %+v, want credentialed-external", single)
	}

	droppedFirst := Analyze([]models.Exchange{rawExchange("GET",
		"https://api.example.test/me", 200, nil,
		[]models.HeaderRecord{
			{Name: "strict-transport-security", Present: true},
			hdr("strict-transport-security", "max-age=10"),
		})})
	for _, e := range droppedFirst {
		if e.Verdict == VerdictHSTSWeak {
			t.Errorf("value-dropped first STS let second claim weak: %+v", droppedFirst)
		}
	}
	// Positive controls: weak first still weak, strong
	// first still clean however weak the second is.
	weakFirst := Analyze([]models.Exchange{rawExchange("GET",
		"https://api.example.test/me", 200, nil,
		[]models.HeaderRecord{
			hdr("strict-transport-security", "max-age=10"),
			hdr("strict-transport-security", "max-age=63072000"),
		})})
	found = false
	for _, e := range weakFirst {
		found = found || e.Verdict == VerdictHSTSWeak
	}
	if !found {
		t.Errorf("weak first STS: %+v, want hsts_weak", weakFirst)
	}
}
