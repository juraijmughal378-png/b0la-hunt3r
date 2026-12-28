package isolationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave S: credential-creation and
// federated/digital credential features are as sensitive
// as publickey-credentials-get; a wildcard grant is loud.
func TestReview20261228CredentialFeatures(t *testing.T) {
	for _, feature := range []string{
		"publickey-credentials-create",
		"identity-credentials-get",
		"digital-credentials-get",
		"clipboard-write",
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
	// self-only grant stays quiet.
	entries := Analyze([]models.Exchange{
		page(hv("permissions-policy", "camera=*")),
	})
	if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page(hv("permissions-policy", "publickey-credentials-create=(self)")),
	})
	if _, ok := verdicts(entries)[VerdictPermissionsWildcard]; ok {
		t.Fatalf("self-only grant flagged: %+v", entries)
	}
}
