package grpcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b wave AZ: suspension, approval and
// refund methods are account/financial control, same
// signal as delete/admin when served to an ordinary id.
func TestReview20261228bControlVerbs(t *testing.T) {
	for _, method := range []string{
		"SuspendUser", "ApprovePayout", "RefundOrder",
	} {
		entries := Analyze([]models.Exchange{
			reviewGRPC("alice", "POST",
				"https://api.example.test/pkg.Svc/"+method, 200),
		})
		e, ok := reviewVerdicts(entries)[VerdictSensitive]
		if !ok || !e.Loud {
			t.Errorf("%s not sensitive-loud: %+v", method, entries)
		}
	}
	// Positive control: delete still loud; reads quiet.
	entries := Analyze([]models.Exchange{
		reviewGRPC("alice", "POST",
			"https://api.example.test/pkg.Svc/DeleteUser", 200),
	})
	if _, ok := reviewVerdicts(entries)[VerdictSensitive]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		reviewGRPC("alice", "POST",
			"https://api.example.test/pkg.Svc/GetUser", 200),
	})
	if _, ok := reviewVerdicts(entries)[VerdictSensitive]; ok {
		t.Fatalf("read flagged: %+v", entries)
	}
}
