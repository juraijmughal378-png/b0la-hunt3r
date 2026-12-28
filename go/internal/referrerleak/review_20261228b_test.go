package referrerleak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b wave AZ: magic-link, recovery
// and backup code parameters are capability
// credentials a cross-origin load leaks via Referer.
func TestReview20261228bSensitiveParams(t *testing.T) {
	for _, param := range []string{
		"magic_link", "recovery_code", "backup_code",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx("alice", "GET",
				"https://app.example.test/x?"+param+"=value9", reviewBody),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("param %s not loud: %+v", param, entries)
		}
	}
	// Positive control: token still loud; ordinary
	// params stay quiet.
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET",
			"https://app.example.test/x?token=<redacted>", reviewBody),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		reviewEx("alice", "GET",
			"https://app.example.test/x?page=2", reviewBody),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("ordinary param loud: %+v", entries)
		}
	}
}
