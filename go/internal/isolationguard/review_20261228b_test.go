package isolationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b wave AZ: storage-access, screen
// capture, speaker selection and captured-surface
// control are powerful features; wildcard is loud.
func TestReview20261228bPowerfulFeatures(t *testing.T) {
	for _, feature := range []string{
		"storage-access", "all-screens-capture",
		"speaker-selection", "captured-surface-control",
	} {
		entries := Analyze([]models.Exchange{
			page(hv("permissions-policy", feature+"=*")),
		})
		e, ok := verdicts(entries)[VerdictPermissionsWildcard]
		if !ok || !e.Loud {
			t.Errorf("%s=* not loud: %+v", feature, entries)
		}
	}
	// Positive control: camera still loud; self quiet.
	entries := Analyze([]models.Exchange{
		page(hv("permissions-policy", "camera=*")),
	})
	if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page(hv("permissions-policy", "storage-access=(self)")),
	})
	if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; ok {
		t.Fatalf("self-only grant flagged: %+v", entries)
	}
}
