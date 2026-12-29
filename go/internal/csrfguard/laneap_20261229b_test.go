package csrfguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AP second pass (2026-12-29): a dangerous action
// carried in a matrix parameter (;action=delete-user)
// was dropped with the rest of the matrix parameters
// before the low-risk judgement, so a beacon-shaped
// path with a matrix action read as a beacon. Duplicate
// matrix keys are all judged, like duplicate query keys.
func TestLaneAP20261229bMatrixParamActionDefeatsLowRisk(t *testing.T) {
	for _, url := range []string{
		"https://api.example.test/analytics;action=delete-user",
		"https://api.example.test/beacon;op=view;op=transfer",
		"https://api.example.test/telemetry;x=1;ACTION=DeleteUser",
		"https://api.example.test/account/logout;do=delete",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", url, 200)})
		if got := byVerdict(entries, VerdictNoDefence); len(got) != 1 ||
			!got[0].Loud {
			t.Errorf("matrix action not loud %s: %+v", url, entries)
		}
	}
	// Positive controls: a plain beacon, a benign matrix
	// parameter (session id, view action) and a benign
	// query action stay low-risk quiet.
	for _, url := range []string{
		"https://api.example.test/analytics",
		"https://api.example.test/analytics;jsessionid=abc123",
		"https://api.example.test/beacon;action=view",
		"https://api.example.test/beacon?action=view",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", url, 200)})
		if got := byVerdict(entries, VerdictNoDefence); len(got) != 0 {
			t.Errorf("benign beacon loud %s: %+v", url, entries)
		}
		if got := byVerdict(entries, VerdictDefence); len(got) != 1 {
			t.Errorf("benign beacon not quiet-defended %s: %+v", url, entries)
		}
	}
}
