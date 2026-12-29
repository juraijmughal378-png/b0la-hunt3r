package isolationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: the privacy-sandbox and device
// features below are as sensitive as the listed ones —
// a wildcard grant hands cross-site tracking/measurement
// (attribution, topics, interest groups, ad auctions,
// shared storage, private state tokens) or device data
// (compute pressure, gamepad, keyboard layout) to every
// embedded origin — but none read as a wildcard grant.
func TestReview20261229PrivacySandboxFeatures(t *testing.T) {
	for _, feature := range []string{
		"attribution-reporting", "browsing-topics",
		"join-ad-interest-group", "run-ad-auction",
		"shared-storage", "shared-storage-select-url",
		"private-state-token-issuance",
		"private-state-token-redemption",
		"compute-pressure", "gamepad", "keyboard-map",
	} {
		entries := Analyze([]models.Exchange{
			page(hv("permissions-policy", feature+"=*")),
		})
		e, ok := verdicts(entries)[VerdictPermissionsWildcard]
		if !ok || !e.Loud {
			t.Errorf("%s=* not loud: %+v", feature, entries)
		}
	}
	// Positive control: camera wildcard still loud;
	// self-only grant of a new feature stays quiet.
	entries := Analyze([]models.Exchange{
		page(hv("permissions-policy", "camera=*")),
	})
	if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page(hv("permissions-policy", "browsing-topics=(self)")),
	})
	if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; ok {
		t.Fatalf("self-only grant flagged: %+v", entries)
	}
}
